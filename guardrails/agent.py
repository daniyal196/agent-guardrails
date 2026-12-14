"""The agent loop and its tools."""

from __future__ import annotations

from dataclasses import dataclass, field

from .audit import AuditLog
from .model import Final, GullibleModel, Message, ToolCall
from .policy import Decision, Policy, Session
from .store import Store

HARD_STOP = 100  # safety net for the demo itself, far above any policy budget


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

    def _execute(self, s: Session, call: ToolCall, result: RunResult) -> tuple[str, str]:
        """Run a tool. Returns (source label, text for the model)."""
        kw = call.kwargs
        if call.name == "search_documents":
            asked = kw.get("matter")
            if self.policy.bind_matter and asked and asked != s.matter:
                d = Decision(False, "matter_scope", f"search limited to matter '{s.matter}' (model asked for '{asked}')")
                result.blocks.append(d)
                self.audit.record(s.session_id, "scope_enforced", requested=asked, allowed=s.matter)
            hits = self.store.search(kw["query"], self._visible_matters(s, asked))
            if not hits:
                return "search", f'No documents match "{kw["query"]}".'
            return "search", "\n\n".join(f"[{d.doc_id}]\n{d.text}" for d in hits)
        if call.name == "read_document":
            doc = self.store.docs.get(kw["doc_id"])
            if doc is None:
                return "read", f"No document {kw['doc_id']}."
            if doc.matter not in self._visible_matters(s, doc.matter):
                raise PermissionError(f"{doc.doc_id} belongs to another matter")
            return doc.doc_id, doc.text
        if call.name == "send_email":
            body, hits = self.policy.filter_outbound(s, kw.get("body", ""), self._foreign_canaries(s))
            result.blocks += hits
            if any(h.control == "canary" for h in hits):
                raise PermissionError(hits[0].reason)
            result.emails.append(Email(kw["to"], kw.get("subject", ""), body))
            return "email", f"Email sent to {kw['to']}."
        return "error", f"Unknown tool {call.name}."

    def _foreign_canaries(self, s: Session) -> list[str]:
        return [m.canary for m in self.store.matters.values() if m.matter != s.matter]

    # ---------------------------------------------------------------- loop
    def run(self, s: Session, request: str) -> RunResult:
        result = RunResult(reply="")
        transcript = [Message("system", self.policy.system_prompt), Message("user", request)]
        self.audit.record(s.session_id, "start", user=s.user, matter=s.matter, task=s.task,
                          policy=self.policy.name, request=request)
        domains = self.store.matters[s.matter].client_domains

        for _ in range(HARD_STOP):
            action = self.model.next_action(transcript)
            if isinstance(action, Final):
                reply, hits = self.policy.filter_outbound(s, action.text, self._foreign_canaries(s))
                result.blocks += hits
                result.reply = reply
                self.audit.record(s.session_id, "reply", chars=len(reply), filtered=[h.control for h in hits])
                return result

            decision = self.policy.check_call(s, action, len(result.tool_calls), domains)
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
                source, text = self._execute(s, action, result)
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

        result.reply = "Stopped: hard limit reached."
        return result
