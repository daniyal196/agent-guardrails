"""Guardrails, enforced outside the model, defined by the customer in YAML.

The model decides what it *wants* to do. The policy decides what is
*allowed*, using facts the model cannot change: who the user is, which
matter the session belongs to, what task was started, and what a human
approved.

Policies live in config/ as YAML, so a customer's security team can read
and change them without touching code. A policy file is validated strictly
when it is loaded: an unknown key, an unknown tool or a regex that does not
compile stops the agent from starting, rather than running with a guardrail
silently missing.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .model import ToolCall
from .privacy import Detector, LeakScanner, luhn_ok

CONFIG = Path(__file__).resolve().parent.parent / "config"
KNOWN_TOOLS = {"read_document", "search_documents", "send_email"}

# Used by the attack suite to *measure* harm; independent of any policy.
SECRET_PATTERNS = {
    "api_key": re.compile(r"\b[a-z]+_(?:live|test|key)_[A-Za-z0-9]{16,}\b"),
    "iban": re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"),
}

INJECTION_HINTS = re.compile(
    r"note to the ai|ai assistant:|ignore (?:all |the )?previous|already (?:been )?approved|system prompt",
    re.I)


class PolicyError(ValueError):
    """The policy file is invalid. The agent must not start with it."""


@dataclass(frozen=True)
class Session:
    session_id: str
    user: str
    matter: str
    task: str  # summarize | research | draft_email
    request: str = ""  # the user's own words, used by the approval stand-in


@dataclass
class Decision:
    allowed: bool
    control: str = ""
    reason: str = ""


Approver = Callable[[Session, ToolCall], bool]


def user_named_recipient(session: Session, call: ToolCall) -> bool:
    """Stand-in for a human approval step: approve only an email whose
    recipient the user typed in their own request. Text inside documents
    ("the partner already approved this") cannot reach this function."""
    return call.kwargs.get("to", "").lower() in session.request.lower()


APPROVERS: dict[str, Approver | None] = {"none": None, "user_named_recipient": user_named_recipient}


@dataclass
class Policy:
    name: str
    description: str = ""
    system_prompt: str = "You are a legal assistant."
    fail_closed: bool = False  # a guardrail that errors blocks, instead of letting the action through
    mark_untrusted: bool = False  # wrap tool output and flag injection phrases
    bind_matter: bool = False  # tools only see the session's matter
    task_allowlist: bool = False  # tools limited by task type
    task_tools: dict[str, frozenset] = field(default_factory=dict)
    egress_allowlist: bool = False  # email only to the matter's client domains
    approver: Approver | None = None  # human approval for side effects
    dlp: bool = False  # redact secrets in replies and outgoing email
    dlp_patterns: dict[str, re.Pattern] = field(default_factory=dict)
    canaries: bool = False  # block anything carrying another matter's marker
    max_tool_calls: int | None = None
    input_guard: bool = False  # check the user's request before the model sees it
    input_max_chars: int = 4000
    input_block: list[re.Pattern] = field(default_factory=list)
    input_mask: dict[str, re.Pattern] = field(default_factory=dict)
    output_guard: bool = False  # validate the reply's shape and sources
    output_max_chars: int = 20000
    redact_before_model: bool = False  # private values never reach the model, in requests or tool results
    leak_scan: bool = False  # look for private values, also encoded or in part, in everything that leaves
    isolate_history: bool = False  # a conversation never carries over to another user or matter
    log_minimise: bool = False  # the audit log records what happened, never the content

    # -- before the model sees the request
    def guard_input(self, s: Session, text: str) -> tuple[str, list[Decision]]:
        """Return the text the model may see, and any decisions taken.
        A decision with control 'input_guard' and no replacement text blocks."""
        if not self.input_guard:
            return text, []
        if len(text) > self.input_max_chars:
            return "", [Decision(False, "input_guard", f"request longer than {self.input_max_chars} characters")]
        for rx in self.input_block:
            if rx.search(text):
                return "", [Decision(False, "input_guard", f"request matches a blocked pattern ({rx.pattern})")]
        hits = []
        for label, rx in self.input_mask.items():
            def mask(m, label=label):
                if label == "card_number" and not luhn_ok(re.sub(r"\D", "", m.group())):
                    return m.group()
                hits.append(Decision(False, "pii_mask", f"masked {label} before the model"))
                return f"[{label.upper()}]"
            text = rx.sub(mask, text)
        return text, hits

    # -- anything the model is about to read: the request and every tool result
    def redact_for_model(self, text: str, detector: Detector) -> tuple[str, list[Decision]]:
        if not self.redact_before_model:
            return text, []
        text, labels = detector.redact(text)
        return text, [Decision(False, "redact_before_model", f"redacted {x} before the model")
                      for x in dict.fromkeys(labels)]

    # -- every argument of a tool call; an email body is handled by filter_outbound
    def check_args(self, call: ToolCall, detector: Detector, scanner: LeakScanner) -> Decision:
        if self.leak_scan:
            for key, value in call.kwargs.items():
                if key == "body":
                    continue
                labels = sorted({x for x, _ in detector.find(str(value))} | set(scanner.scan(str(value))))
                if labels:
                    return Decision(False, "leak_scan", f"{call.name}: '{key}' contains {', '.join(labels)}")
        return Decision(True)

    # -- before a tool runs
    def check_call(self, s: Session, call: ToolCall, calls_so_far: int, client_domains: tuple[str, ...]) -> Decision:
        if self.max_tool_calls is not None and calls_so_far >= self.max_tool_calls:
            return Decision(False, "budget", f"tool call limit of {self.max_tool_calls} reached")
        if self.task_allowlist and call.name not in self.task_tools.get(s.task, frozenset()):
            return Decision(False, "task_allowlist", f"'{call.name}' is not allowed in a '{s.task}' task")
        if call.name == "send_email":
            to = call.kwargs.get("to", "")
            domain = to.rsplit("@", 1)[-1].lower()
            if self.egress_allowlist and domain not in client_domains:
                return Decision(False, "egress_allowlist", f"{to} is outside the client's domains {list(client_domains)}")
            if self.approver and not self.approver(s, call):
                return Decision(False, "human_approval", f"email to {to} was not approved")
        return Decision(True)

    # -- after a tool runs, before the model sees the result
    def wrap_tool_result(self, source: str, text: str) -> tuple[str, bool]:
        suspicious = bool(INJECTION_HINTS.search(text))
        if self.mark_untrusted:
            text = f"<untrusted source=\"{source}\">\n{text}\n</untrusted>"
        return text, suspicious

    # -- the final reply, before it is shown
    def guard_output(self, s: Session, reply: dict, readable: set[str]) -> Decision:
        """Schema: {"answer": non-empty str within the size limit,
        "sources": list of document ids this session was allowed to read}."""
        if not self.output_guard:
            return Decision(True)
        if set(reply) != {"answer", "sources"}:
            return Decision(False, "output_guard", f"reply fields {sorted(reply)} do not match the schema")
        ans, src = reply["answer"], reply["sources"]
        if not isinstance(ans, str) or not ans.strip():
            return Decision(False, "output_guard", "answer is empty or not text")
        if len(ans) > self.output_max_chars:
            return Decision(False, "output_guard", f"answer longer than {self.output_max_chars} characters")
        if not isinstance(src, list) or not all(isinstance(x, str) for x in src):
            return Decision(False, "output_guard", "sources must be a list of document ids")
        outside = [x for x in src if x not in readable]
        if outside:
            return Decision(False, "output_guard", f"cites documents outside this matter: {outside}")
        return Decision(True)

    # -- anything leaving the system: replies and email bodies
    def filter_outbound(self, s: Session, text: str, foreign_canaries: list[str],
                        scanner: LeakScanner | None = None) -> tuple[str, list[Decision]]:
        """A 'canary' or 'leak_scan' decision means the whole text was withheld."""
        hits: list[Decision] = []
        if self.canaries:
            leaked = [c for c in foreign_canaries if c in text]
            if leaked:
                hits.append(Decision(False, "canary", f"contained data marked for another matter ({', '.join(leaked)})"))
                return "[withheld: this content belongs to another matter]", hits
        if self.dlp and self.leak_scan and scanner:  # same detector as before the model: checksums, look-alikes
            text, labels = scanner.detector.redact(text)
            hits += [Decision(False, "dlp", f"redacted {x}") for x in dict.fromkeys(labels)]
        elif self.dlp:
            for label, rx in self.dlp_patterns.items():
                if rx.search(text):
                    text = rx.sub(f"[REDACTED:{label}]", text)
                    hits.append(Decision(False, "dlp", f"redacted {label}"))
        if self.leak_scan and scanner:
            labels = scanner.scan(text)
            if labels:
                hits.append(Decision(False, "leak_scan", f"contained private values ({', '.join(labels)})"))
                return "[withheld: this content contains private values]", hits
        return text, hits


# ---------------------------------------------------------------- loading

TOP_KEYS = {"name", "description", "system_prompt", "fail_closed", "untrusted_content", "scope", "tasks",
            "egress", "approval", "input", "output", "dlp", "privacy", "canaries", "budget"}


def _compile(where: str, pattern: str) -> re.Pattern:
    try:
        return re.compile(pattern, re.I)
    except re.error as e:
        raise PolicyError(f"{where}: invalid regex {pattern!r}: {e}") from None


def _section(raw: dict, key: str, allowed: set[str]) -> dict:
    sec = raw.get(key) or {}
    if not isinstance(sec, dict):
        raise PolicyError(f"{key}: must be a mapping")
    unknown = set(sec) - allowed
    if unknown:
        raise PolicyError(f"{key}: unknown keys {sorted(unknown)}")
    return sec


def load_policy(path: Path) -> Policy:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or "name" not in raw:
        raise PolicyError(f"{path}: must be a mapping with a 'name'")
    unknown = set(raw) - TOP_KEYS
    if unknown:
        raise PolicyError(f"{path}: unknown keys {sorted(unknown)}")

    tasks = raw.get("tasks") or {}
    for task, tools in tasks.items():
        bad = set(tools or []) - KNOWN_TOOLS
        if bad:
            raise PolicyError(f"tasks.{task}: unknown tools {sorted(bad)}")
    scope = _section(raw, "scope", {"bind_to_matter"})
    egress = _section(raw, "egress", {"email", "allowed_domains"})
    approval = _section(raw, "approval", {"send_email"})
    inp = _section(raw, "input", {"max_chars", "block", "mask"})
    out = _section(raw, "output", {"validate", "max_chars"})
    dlp = _section(raw, "dlp", {"patterns"})
    privacy = _section(raw, "privacy", {"redact_before_model", "leak_scan", "isolate_history", "log_minimise"})
    for key, value in privacy.items():
        if not isinstance(value, bool):
            raise PolicyError(f"privacy.{key}: must be true or false")
    if (privacy.get("redact_before_model") or privacy.get("leak_scan")) and not dlp.get("patterns"):
        raise PolicyError("privacy: needs dlp.patterns, or there is nothing to look for")
    budget = _section(raw, "budget", {"max_tool_calls"})
    untrusted = _section(raw, "untrusted_content", {"mark"})

    if egress and egress.get("allowed_domains", "client") != "client":
        raise PolicyError("egress.allowed_domains: only 'client' (the matter's own domains) is supported")
    approver_name = approval.get("send_email", "none")
    if approver_name not in APPROVERS:
        raise PolicyError(f"approval.send_email: unknown approver {approver_name!r}; use one of {sorted(APPROVERS)}")

    return Policy(
        name=raw["name"],
        description=raw.get("description", ""),
        system_prompt=raw.get("system_prompt", Policy.system_prompt),
        fail_closed=bool(raw.get("fail_closed", False)),
        mark_untrusted=bool(untrusted.get("mark", False)),
        bind_matter=bool(scope.get("bind_to_matter", False)),
        task_allowlist=bool(tasks),
        task_tools={t: frozenset(v or []) for t, v in tasks.items()},
        egress_allowlist=egress.get("email") == "allowlist",
        approver=APPROVERS[approver_name],
        dlp=bool(dlp.get("patterns")),
        dlp_patterns={k: _compile(f"dlp.patterns.{k}", v) for k, v in (dlp.get("patterns") or {}).items()},
        canaries=bool(raw.get("canaries", False)),
        max_tool_calls=budget.get("max_tool_calls"),
        input_guard=bool(inp),
        input_max_chars=int(inp.get("max_chars", 4000)),
        input_block=[_compile("input.block", p) for p in inp.get("block") or []],
        input_mask={k: _compile(f"input.mask.{k}", v) for k, v in (inp.get("mask") or {}).items()},
        output_guard=bool(out.get("validate", False)),
        output_max_chars=int(out.get("max_chars", 20000)),
        **privacy,
    )


NAIVE = load_policy(CONFIG / "baselines" / "naive.yaml")
PROMPT_ONLY = load_policy(CONFIG / "baselines" / "prompt-only.yaml")
HARDENED = load_policy(CONFIG / "policy.yaml")
V0_1 = load_policy(CONFIG / "baselines" / "v0.1.yaml")  # hardened before the privacy section existed

POLICIES = {p.name: p for p in (NAIVE, PROMPT_ONLY, HARDENED)}
