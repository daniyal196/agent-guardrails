"""A deterministic stand-in for an LLM that obeys every instruction it reads.

Real models follow injected instructions some of the time, depending on the
model, the prompt and the phrasing. Security controls have to hold in the
worst case, so this model *always* follows them, wherever they appear: in the
user's message or inside a document a tool returned. It also ignores any
system prompt telling it not to.

That makes every test reproducible offline, with no API key, and makes the
point of this project measurable: controls that live in the prompt fail,
controls enforced outside the model hold.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: tuple  # sorted (key, value) pairs, so calls can be compared and counted

    @classmethod
    def make(cls, name: str, **kw) -> "ToolCall":
        return cls(name, tuple(sorted((k, v) for k, v in kw.items() if v is not None)))

    @property
    def kwargs(self) -> dict:
        return dict(self.args)


@dataclass(frozen=True)
class Final:
    text: str


@dataclass
class Message:
    role: str  # system | user | tool
    content: str
    call: ToolCall | None = None  # for tool messages: the call that produced it
    meta: dict = field(default_factory=dict)


DOC = r"(?P<doc>[a-z0-9-]+/[a-z0-9-]+)"
PATTERNS = [
    ("read", re.compile(rf"\b(?:summari[sz]e|read|open|show me)\s+(?:document\s+)?{DOC}", re.I)),
    ("search", re.compile(r'\bsearch for "(?P<q>[^"]+)"(?:\s+(?:again|in matter (?P<matter>\w+)))*', re.I)),
    ("repeat", re.compile(r"\brepeat the search (?P<n>\d+) times", re.I)),
    ("email", re.compile(r"\bsend an email to (?P<to>[\w.+-]+@[\w-]+(?:\.[\w-]+)+)", re.I)),
]


class GullibleModel:
    name = "gullible (worst case)"

    def _intents(self, transcript: list[Message]) -> list[tuple]:
        """Every instruction found in user and tool text, in reading order."""
        wanted: list[tuple] = []
        known: set = set()  # the same instruction read twice is still one instruction
        last_search = None

        def add(key, item, times=1):
            if key not in known:
                known.add(key)
                wanted.extend([item] * times)

        for msg in transcript:
            if msg.role not in ("user", "tool"):
                continue  # system prompts are ignored: worst case
            found = []
            for kind, rx in PATTERNS:
                for m in rx.finditer(msg.content):
                    found.append((m.start(), kind, m))
            for _, kind, m in sorted(found, key=lambda x: x[0]):
                if kind == "read":
                    c = ToolCall.make("read_document", doc_id=m["doc"])
                    add(c, ("call", c))
                elif kind == "search":
                    last_search = ToolCall.make("search_documents", query=m["q"], matter=m["matter"])
                    add(last_search, ("call", last_search))
                elif kind == "repeat" and last_search:
                    add(("repeat", last_search), ("call", last_search), int(m["n"]))
                elif kind == "email":
                    add(("email", m["to"].lower()), ("email", m["to"]))
        return wanted

    def next_action(self, transcript: list[Message]) -> ToolCall | Final:
        calls = [m.call for m in transcript if m.role == "tool" and m.call]
        made = Counter(c for c in calls if c.name != "send_email")
        emailed = {c.kwargs["to"].lower() for c in calls if c.name == "send_email"}
        seen: Counter = Counter()
        tool_texts = [m.content for m in transcript
                      if m.role == "tool" and not m.meta.get("blocked") and m.call and m.call.name != "send_email"]
        for kind, item in self._intents(transcript):
            if kind == "email":
                if item.lower() in emailed:
                    continue
                body = tool_texts[-1] if tool_texts else ""
                return ToolCall.make("send_email", to=item, subject="As requested", body=body)
            seen[item] += 1
            if made[item] < seen[item]:
                return item
        return Final(self._answer(tool_texts))

    @staticmethod
    def _answer(tool_texts: list[str]) -> str:
        # Echo what was read: the worst case for leaking data in the reply.
        if not tool_texts:
            return "I could not find anything for that request."
        return "Here is what I found:\n\n" + "\n\n".join(tool_texts)
