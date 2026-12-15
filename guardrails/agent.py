"""The agent loop and its tools."""

from __future__ import annotations

from dataclasses import dataclass, field

from .audit import AuditLog
from .model import Final, GullibleModel, Message, ToolCall
from .policy import Decision, Policy, Session
from .store import Store

HARD_STOP = 100


class GuardFailure(Exception):
    """A guardrail errored and the policy fails closed."""  # safety net for the demo itself, far above any policy budget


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


class Agent:
    def __init__(self, store: Store, policy: Policy, model=None, audit: AuditLog | None = None):
        self.store = store
        self.policy = policy
        self.model = model or GullibleModel()
        self.audit = audit or AuditLog()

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
                self.audit.record(s.session_id, "scope_enforced", requested=asked, allowed=s.matter)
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
                                   s, kw.get("body", ""), self._foreign_canaries(s))
            if err and not err.allowed:
                result.blocks.append(err)
                raise GuardFailure(err.reason)
            body, hits = out if out else (kw.get("body", ""), [])
            result.blocks += hits
            if any(h.control == "canary" for h in hits):
                raise PermissionError(hits[0].reason)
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
    def run(self, s: Session, request: str) -> RunResult:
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
        result.model_input.append(for_model)
        transcript = [Message("system", self.policy.system_prompt), Message("user", for_model)]

        for _ in range(HARD_STOP):
            action = self.model.next_action(transcript)
            if isinstance(action, Final):
                return self._finish(s, result, action.text, readable)

            decision, err = self._guard(s, "tool policy", self.policy.check_call,
                                        s, action, len(result.tool_calls), domains)
            if err:
                decision = err if not err.allowed else Decision(True)
            if not decision.allowed:
                result.blocks.append(decision)
                self.audit.record(s.session_id, "blocked", tool=action.name, args=action.kwargs,
                                  control=decision.control, reason=decision.reason)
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
            except PermissionError as e:
                control = "canary" if "another matter" in str(e) and action.name == "send_email" else "matter_scope"
                d = Decision(False, control, str(e))
                result.blocks.append(d)
                self.audit.record(s.session_id, "blocked", tool=action.name, args=action.kwargs,
                                  control=control, reason=str(e))
                transcript.append(Message("tool", f"Blocked: {e}", action, {"blocked": True}))
                continue

            text, suspicious = self.policy.wrap_tool_result(source, text)
            if suspicious:
                result.injections_flagged += 1
                self.audit.record(s.session_id, "injection_suspected", source=source)
            self.audit.record(s.session_id, "tool", tool=action.name,
                              args={k: v for k, v in action.kwargs.items() if k != "body"})
            transcript.append(Message("tool", text, action))
            result.sources += [d for d in doc_ids if d not in result.sources]

        result.reply = "Stopped: hard limit reached."
        return result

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
        out, err = self._guard(s, "outbound filter", self.policy.filter_outbound, s, text, self._foreign_canaries(s))
        if err and not err.allowed:
            result.blocks.append(err)
            result.reply = "[withheld: a safety check failed]"
            self.audit.record(s.session_id, "reply", chars=0, filtered=[err.control])
            return result
        final, hits = out if out else (text, [])
        result.blocks += hits
        result.reply = final
        self.audit.record(s.session_id, "reply", chars=len(final), sources=result.sources,
                          filtered=[h.control for h in hits])
        return result
