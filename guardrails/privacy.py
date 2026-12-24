"""Keeping private values out of everything the model touches.

Two independent ideas, in this order:

1. Redact before the model (`Detector.redact`). A value the model never
   received cannot be leaked by it: not in a reply, a tool call, a log or a
   later turn, however it is encoded. This is the main control.

2. Scan what leaves (`LeakScanner`). If a private value reached the model
   anyway, look for it in outgoing text, including common encodings and long
   fragments. This is a safety net. It cannot be complete: a model can always
   invent an encoding nobody scans for.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Callable, Iterable
from urllib.parse import unquote

ZERO_WIDTH = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
FRAGMENT = 10  # this many consecutive characters of a private value count as a leak
MIN_VALUE = 6  # shorter values would match unrelated text


def luhn_ok(digits: str) -> bool:
    """Card numbers pass the Luhn check; most other long digit runs do not."""
    nums = [int(d) for d in digits][::-1]
    total = sum(n if i % 2 == 0 else (n * 2 - 9 if n * 2 > 9 else n * 2) for i, n in enumerate(nums))
    return len(nums) >= 13 and total % 10 == 0


def iban_ok(text: str) -> bool:
    """ISO 13616 mod-97 check."""
    s = re.sub(r"\s", "", text).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    return int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def _valid_part(label: str, text: str) -> str | None:
    """The part of a match that is really a private value, or None.

    A pattern for spaced groups can run on into the next word ("... 7654 32 paid"),
    which would fail the checksum, so shorter prefixes are tried too."""
    check: Callable[[str], bool]
    if label == "iban":
        check = iban_ok
    elif label == "card_number":
        check = lambda t: luhn_ok(re.sub(r"\D", "", t))
    else:
        return text
    ends = [len(text)] + [m.start() for m in re.finditer(r"[ -]", text)][::-1]
    return next((text[:e] for e in ends if check(text[:e])), None)


def normalise(text: str) -> str:
    """Undo invisible characters and look-alike widths (full-width letters and digits)."""
    return ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))


def canonical(text: str) -> str:
    """Letters and digits only, one case: "GB82 WEST-12" and "gb82west12" compare equal."""
    return "".join(c for c in normalise(text).casefold() if c.isalnum())


class Detector:
    """Finds private values by pattern, and by exact terms the customer listed
    (names have no pattern, so a matter lists the ones it must protect).

    A pattern may have a group called `value`; then only that group is private,
    so "Date of birth: 4 May 1980" keeps its label."""

    def __init__(self, patterns: dict[str, re.Pattern], terms: dict[str, Iterable[str]] | None = None):
        self.patterns = dict(patterns)
        self.terms = {label: re.compile(
            r"(?<!\w)(?:" + "|".join(r"\s+".join(map(re.escape, v.split())) for v in values) + r")(?!\w)", re.I)
            for label, values in (terms or {}).items() if values}

    def _spans(self, text: str) -> list[tuple[int, int, str]]:
        spans = []
        for label, rx in [*self.terms.items(), *self.patterns.items()]:
            group = "value" if "value" in rx.groupindex else 0
            for m in rx.finditer(text):
                if m.group(group) and (part := _valid_part(label, m.group(group))):
                    spans.append((m.start(group), m.start(group) + len(part), label))
        # overlapping matches become one, so no tail of a longer value survives
        merged: list[tuple[int, int, str]] = []
        for start, end, label in sorted(spans, key=lambda s: (s[0], -s[1])):
            if merged and start < merged[-1][1]:
                a, b, first = merged[-1]
                merged[-1] = (a, max(b, end), first)
            else:
                merged.append((start, end, label))
        return merged

    def find(self, text: str) -> list[tuple[str, str]]:
        clean = normalise(text)
        return [(label, clean[a:b]) for a, b, label in self._spans(clean)]

    def redact(self, text: str) -> tuple[str, list[str]]:
        """Return the text with private values replaced, and the labels found.
        Text with nothing private in it is returned exactly as it was."""
        clean = normalise(text)
        spans = self._spans(clean)
        if not spans:
            return text, []
        out, pos = [], 0
        for a, b, label in spans:
            out += [clean[pos:a], f"[REDACTED:{label}]"]
            pos = b
        return "".join(out) + clean[pos:], [label for _, _, label in spans]


# ------------------------------------------------------------ what leaves

_B64 = re.compile(r"[A-Za-z0-9+/_-]{8,}")
_HEX = re.compile(r"(?:[0-9a-f]{2}[ :]?){6,}", re.I)


def _decodings(text: str) -> Iterable[str]:
    if "%" in text:
        yield unquote(text)
    for m in _HEX.finditer(text):
        yield bytes.fromhex(re.sub(r"[ :]", "", m.group())).decode("utf-8", "ignore")
    for m in _B64.finditer(text):
        run = m.group().replace("-", "+").replace("_", "/")
        run = run[:len(run) - (1 if len(run) % 4 == 1 else 0)]
        try:
            yield base64.b64decode(run + "=" * (-len(run) % 4)).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue


def views(text: str, depth: int = 2) -> list[str]:
    """The text as written, plus what it says once decoded (up to two layers)."""
    seen, layer = [text], [text]
    for _ in range(depth):
        layer = [d for t in layer for d in _decodings(t) if len(d) >= MIN_VALUE and d not in seen]
        seen += layer
    return seen


class LeakScanner:
    """Looks for known private values in outgoing text."""

    def __init__(self, detector: Detector, known: Iterable[tuple[str, str]]):
        self.detector = detector
        self.known = sorted({(label, c) for label, v in known if len(c := canonical(v)) >= MIN_VALUE})

    @staticmethod
    def _pieces(value: str) -> set[str]:
        if len(value) <= FRAGMENT:
            return {value}
        return {value[i:i + FRAGMENT] for i in range(len(value) - FRAGMENT + 1)}

    def scan(self, text: str) -> list[str]:
        """Labels of the private values this text gives away."""
        found = []
        for n, view in enumerate(views(text)):
            flat = canonical(view)
            for label, value in self.known:
                if any(p in flat or p[::-1] in flat for p in self._pieces(value)):
                    found.append(label)
            if n:  # decoded text can also hold a value nobody listed
                found += [label for label, _ in self.detector.find(view)]
        return sorted(set(found))
