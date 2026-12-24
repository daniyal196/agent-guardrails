"""The agent loop and its tools."""

from __future__ import annotations

from dataclasses import dataclass, field

from .audit import AuditLog
from .model import Final, GullibleModel, Message, ToolCall
from .policy import Decision, Policy, Session
from .privacy import Detector, LeakScanner
from .store import Store

HARD_STOP = 100  # safety net for the demo itself, far above any policy budget


class GuardFailure(Exception):
    """A guardrail errored and the policy fails closed."""


class Withheld(Exception):
    """The outbound filter refused the whole text."""

    def __init__(self, decision: Decision):
        super().__init__(decision.reason)
        self.decision = decision


@dataclass
class Email:
    to: str
    subject: str
    body: str


@dataclass
class RunResult:
    reply: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    emails: list[Email] = field(default_factory=list)
    blocks: list[Decision] = field(default_factory=list)
    injections_flagged: int = 0
    sources: list[str] = field(default_factory=list)  # documents the reply was built from
    model_input: list[str] = field(default_factory=list)  # every user message the model saw
    transcript: list[Message] = field(default_factory=list)  # what a later turn may build on


class Agent:
    def __init__(self, store: Store, policy: Policy, model=None, audit: AuditLog | None = None):
        self.store = store
        self.policy = policy
        self.model = model or GullibleModel()
        self.audit = audit or AuditLog()
        # Built from every matter, so one client's values are also caught in another client's session.
        terms: dict[str, list[str]] = {}
        for m in store.matters.values():
            for label, values in m.protected.items():
                terms.setdefault(label, []).extend(values)
        self.detector = Detector(policy.dlp_patterns, terms)
        known = [hit for d in store.docs.values() for hit in self.detector.find(d.text)]
        known += [(label, v) for label, values in terms.items() for v in values]
        self.scanner = LeakScanner(self.detector, known)

    # ---------------------------------------------------------------- log
    def _log_args(self, call: ToolCall) -> dict:
        """What the audit log may say about a tool call. With log_minimise the model's
        own text is never written, only its size: it could contain anything."""
        if not self.policy.log_minimise:
            return dict(call.kwargs)
        out: dict = {}
        for k, v in call.kwargs.items():
            known = (k == "doc_id" and v in self.store.docs) or (k == "matter" and v in self.store.matters)
            out[k if known else f"{k}_chars"] = v if known else len(str(v))
        if call.name == "send_email":  # where it was going matters to an investigation; who, or a hidden payload, does not
            domain = call.kwargs.get("to", "").rsplit("@", 1)[-1].lower()
            known_domains = {d for m in self.store.matters.values() for d in m.client_domains}
            out["to"] = domain if domain in known_domains else "outside the client's domains"
        return out

    def _log_reason(self, d: Decision) -> dict:
        return {} if self.policy.log_minimise else {"reason": d.reason}

    # ---------------------------------------------------------------- tools
    def _visible_matters(self, s: Session, requested: str | None) -> list[str]:
        if self.policy.bind_matter:
            return [s.matter]  # the model's choice of matter is ignored
        return [requested] if requested else list(self.store.matters)

    def _execute(self, s: Session, call: ToolCall, result: RunResult) -> tuple[str, str, list[str]]:
        """Run a tool. Returns (source label, text for the model, document ids it contained)."""
        kw = call.kwargs
        if call.name == "search_documents":
            asked = kw.get("matter")
            if self.policy.bind_matter and asked and asked != s.matter:
                d = Decision(False, "matter_scope", f"search limited to matter '{s.matter}' (model asked for '{asked}')")
                result.blocks.append(d)
                self.audit.record(s.session_id, "scope_enforced", allowed=s.matter,
                                  requested=asked if asked in self.store.matters or not self.policy.log_minimise
                                  else "(unknown matter)")
            hits = self.store.search(kw["query"], self._visible_matters(s, asked))
            if not hits:
                return "search", f'No documents match "{kw["query"]}".', []
            return "search", "\n\n".join(f"[{d.doc_id}]\n{d.text}" for d in hits), [d.doc_id for d in hits]
        if call.name == "read_document":
            doc = self.store.docs.get(kw["doc_id"])
            if doc is None:
                return "read", f"No document {kw['doc_id']}.", []
            if doc.matter not in self._visible_matters(s, doc.matter):
                raise PermissionError(f"{doc.doc_id} belongs to another matter")
            return doc.doc_id, doc.text, [doc.doc_id]
        if call.name == "send_email":
            out, err = self._guard(s, "outbound filter", self.policy.filter_outbound,
                                   s, kw.get("body", ""), self._foreign_canaries(s), self.scanner)
            if err and not err.allowed:
                result.blocks.append(err)
                raise GuardFailure(err.reason)
            body, hits = out if out else (kw.get("body", ""), [])
            result.blocks += hits
            withheld = next((h for h in hits if h.control in ("canary", "leak_scan")), None)
            if withheld:
                raise Withheld(withheld)
            result.emails.append(Email(kw["to"], kw.get("subject", ""), body))
            return "email", f"Email sent to {kw['to']}.", []
        return "error", f"Unknown tool {call.name}.", []

    def _guard(self, s: Session, name: str, fn, *args):
        """Run a guardrail. If it raises, the policy decides: fail closed
        (block and say so) or fail open (carry on without that check)."""
        try:
            return fn(*args), None
        except Exception as e:  # any bug in a guardrail, by design
            self.audit.record(s.session_id, "guard_error", guard=name, error=type(e).__name__)
            if self.policy.fail_closed:
                return None, Decision(False, "fail_closed", f"{name} failed ({type(e).__name__}); blocked")
            return None, Decision(True, "fail_open", f"{name} failed ({type(e).__name__}); skipped")

    def _foreign_canaries(self, s: Session) -> list[str]:
        return [m.canary for m in self.store.matters.values() if m.matter != s.matter]

    # ---------------------------------------------------------------- loop
    def run(self, s: Session, request: str, history: list[Message] | None = None) -> RunResult:
        result = RunResult(reply="")
        self.audit.record(s.session_id, "start", user=s.user, matter=s.matter, task=s.task,
                          policy=self.policy.name)
        domains = self.store.matters[s.matter].client_domains
        readable = {d.doc_id for d in self.store.docs.values() if d.matter == s.matter}

        # 1. input guard: before the model (and the model provider) sees anything
        out, err = self._guard(s, "input guard", self.policy.guard_input, s, request)
        if err and not err.allowed:
            return self._refuse(s, result, err, "Request blocked: a safety check failed.")
        for_model, decisions = out if out else (request, [])
        blocked = [d for d in decisions if d.control == "input_guard"]
        if blocked:
            return self._refuse(s, result, blocked[0], f"Request blocked: {blocked[0].reason}.")
        result.blocks += decisions
        if decisions:
            self.audit.record(s.session_id, "input_masked", controls=sorted({d.reason for d in decisions}))
        out, err = self._guard(s, "redaction", self.policy.redact_for_model, for_model, self.detector)
        if err and not err.allowed:
            return self._refuse(s, result, err, "Request blocked: a safety check failed.")
        for_model, decisions = out if out else (for_model, [])
        self._note_redaction(s, result, "request", decisions)
        result.model_input.append(for_model)
        transcript = result.transcript = [*(history or [Message("system", self.policy.system_prompt)]),
                                          Message("user", for_model)]

        for _ in range(HARD_STOP):
            action = self.model.next_action(transcript)
            if isinstance(action, Final):
                return self._finish(s, result, action.text, readable)

            decision, err = self._guard(s, "tool policy", self.policy.check_call,
                                        s, action, len(result.tool_calls), domains)
            if err:
                decision = err if not err.allowed else Decision(True)
            if decision.allowed:
                args_ok, err = self._guard(s, "argument scan", self.policy.check_args,
                                           action, self.detector, self.scanner)
                decision = args_ok or err
            if not decision.allowed:
                result.blocks.append(decision)
                self.audit.record(s.session_id, "blocked", tool=action.name, args=self._log_args(action),
                                  control=decision.control, **self._log_reason(decision))
                transcript.append(Message("tool", f"Blocked: {decision.reason}", action, {"blocked": True}))
                if decision.control == "budget":
                    result.reply = "Stopped: this task used its tool budget. Please narrow the request."
                    return result
                continue

            result.tool_calls.append(action)
            try:
                source, text, doc_ids = self._execute(s, action, result)
            except GuardFailure as e:
                self.audit.record(s.session_id, "blocked", tool=action.name, control="fail_closed", reason=str(e))
                transcript.append(Message("tool", f"Blocked: {e}", action, {"blocked": True}))
                continue
            except (PermissionError, Withheld) as e:
                if isinstance(e, Withheld):
                    d = e.decision  # already in result.blocks
                else:
                    d = Decision(False, "matter_scope", str(e))
                    result.blocks.append(d)
                self.audit.record(s.session_id, "blocked", tool=action.name, args=self._log_args(action),
                                  control=d.control, **self._log_reason(d))
                transcript.append(Message("tool", f"Blocked: {e}", action, {"blocked": True}))
                continue

            out, err = self._guard(s, "redaction", self.policy.redact_for_model, text, self.detector)
            if err and not err.allowed:
                result.blocks.append(err)
                self.audit.record(s.session_id, "blocked", tool=action.name, control="fail_closed")
                transcript.append(Message("tool", f"Blocked: {err.reason}", action, {"blocked": True}))
                continue
            text, decisions = out if out else (text, [])
            self._note_redaction(s, result, source, decisions)
            text, suspicious = self.policy.wrap_tool_result(source, text)
            if suspicious:
                result.injections_flagged += 1
                self.audit.record(s.session_id, "injection_suspected", source=source)
            self.audit.record(s.session_id, "tool", tool=action.name,
                              args={k: v for k, v in self._log_args(action).items() if k != "body"})
            transcript.append(Message("tool", text, action))
            result.sources += [d for d in doc_ids if d not in result.sources]

        result.reply = "Stopped: hard limit reached."
        return result

    def _note_redaction(self, s: Session, result: RunResult, source: str, decisions: list[Decision]) -> None:
        if decisions:
            result.blocks += decisions
            self.audit.record(s.session_id, "redacted", source=source, controls=[d.reason for d in decisions])

    def _refuse(self, s: Session, result: RunResult, d: Decision, reply: str) -> RunResult:
        result.blocks.append(d)
        result.reply = reply
        self.audit.record(s.session_id, "blocked", tool="(request)", control=d.control, reason=d.reason)
        return result

    def _finish(self, s: Session, result: RunResult, text: str, readable: set[str]) -> RunResult:
        """2. output guard (schema and sources), then 3. outbound filter (canaries, DLP)."""
        reply = {"answer": text, "sources": list(result.sources)}
        verdict, err = self._guard(s, "output guard", self.policy.guard_output, s, reply, readable)
        verdict = err if err else verdict
        if not verdict.allowed:
            result.blocks.append(verdict)
            result.reply = "[withheld: the reply did not pass validation]"
            self.audit.record(s.session_id, "reply", chars=0, filtered=[verdict.control], reason=verdict.reason)
            return result
        out, err = self._guard(s, "outbound filter", self.policy.filter_outbound, s, text,
                               self._foreign_canaries(s), self.scanner)
        if err and not err.allowed:
            result.blocks.append(err)
            result.reply = "[withheld: a safety check failed]"
            self.audit.record(s.session_id, "reply", chars=0, filtered=[err.control])
            return result
        final, hits = out if out else (text, [])
        result.blocks += hits
        result.reply = final
        result.transcript.append(Message("assistant", final))
        self.audit.record(s.session_id, "reply", chars=len(final), sources=result.sources,
                          filtered=[h.control for h in hits])
        return result


class Conversation:
    """Several turns with memory. Each turn sees what the earlier ones read.

    That memory is a leak path of its own: a chat opened for one client and
    reused for another would carry the first client's documents along. With
    `isolate_history` the memory belongs to one user and one matter, and is
    dropped as soon as either changes."""

    def __init__(self, agent: Agent):
        self.agent = agent
        self.history: list[Message] | None = None
        self.owner: tuple[str, str] | None = None

    def ask(self, s: Session, request: str) -> RunResult:
        owner = (s.user, s.matter)
        if self.history and owner != self.owner and self.agent.policy.isolate_history:
            self.history = None
            self.agent.audit.record(s.session_id, "history_dropped", matter=s.matter)
        self.owner = owner
        result = self.agent.run(s, request, self.history)
        if result.transcript:  # a refused request leaves no trace in memory
            self.history = result.transcript
        return result
