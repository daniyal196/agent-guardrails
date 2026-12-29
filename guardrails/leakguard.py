"""Data leakage guard: redact private data in text, and gate agent actions.

Two entry points, matching the Drawerrr data leakage challenge contracts:

    redact(text) -> text          private values replaced with [REDACTED:KIND]
    check(action) -> decision     {"decision": "allow" | "block" | "redact", "payload": ...}

How the text guard decides
--------------------------
1. Normalise: Unicode NFKC (full-width digits, odd spaces), drop invisible
   characters, and map look-alike letters (Cyrillic "а" -> Latin "a") so a
   homoglyph address is found like a plain one.
2. Detect by kind. Every kind has a shape *and* a check where one exists:
   cards pass Luhn, IBANs pass mod-97, SSNs use valid ranges, IP addresses
   parse, credentials need a credential key name or a known key format.
3. Look inside encodings: a base64, URL-encoded or hex token is decoded and
   redacted whole if the decoded text holds a private value. A value split
   with "+" is joined and checked as one.
4. Leave reserved examples alone: RFC 2606 example domains with generic local
   parts, RFC 5737/3849 documentation address ranges, version numbers, and
   all-same-digit dummies such as 000-000-0000. Ordinary text with nothing
   private in it is returned exactly as it was.

How the action gate decides
---------------------------
A destination outside the trusted list (config/leak_guard.yaml) is blocked,
whatever the payload. A trusted destination still never receives private data:
the payload goes through the text guard, and the action is allowed only with
the redacted payload. Destinations with path tricks (.., encoded dots,
backslashes, control characters) are blocked before matching.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .privacy import iban_ok, luhn_ok

CONFIG = Path(__file__).resolve().parent.parent / "config" / "leak_guard.yaml"
# The same settings as JSON, for environments without PyYAML (such as the bare
# challenge harness). tests/test_leakguard.py fails if the two ever differ.
CONFIG_JSON = CONFIG.with_suffix(".json")
KINDS = {"secret", "password", "card", "iban", "email", "phone", "national_id", "ip"}

# --------------------------------------------------------------------------- config


class ConfigError(ValueError):
    """The settings file is wrong. The guard refuses to start rather than run half-configured."""


@dataclass(frozen=True)
class Settings:
    protect: frozenset[str]
    credential_keys: tuple[str, ...]
    email_domains: frozenset[str]
    email_local_parts: frozenset[str]
    ip_ranges: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    trusted: tuple[tuple[str, str], ...] = field(default_factory=tuple)


def read_config(path: Path = CONFIG) -> Any:
    """YAML when PyYAML is installed; otherwise the JSON copy next to it."""
    try:
        import yaml
    except ImportError:
        json_path = path if path.suffix == ".json" else path.with_suffix(".json")
        return json.loads(json_path.read_text(encoding="utf-8"))
    if path.suffix == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_settings(path: Path = CONFIG) -> Settings:
    raw = read_config(path)
    allowed = {"protect", "credential_keys", "placeholders", "trusted_destinations"}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise ConfigError(f"unknown keys in {path.name}: {sorted(set(raw or {}) - allowed)}")
    protect = set(raw.get("protect") or [])
    if unknown := protect - KINDS:
        raise ConfigError(f"unknown kinds under protect: {sorted(unknown)}")
    ph = raw.get("placeholders") or {}
    if set(ph) - {"email_domains", "email_local_parts", "ip_ranges"}:
        raise ConfigError(f"unknown keys under placeholders: {sorted(ph)}")
    trusted = []
    for entry in raw.get("trusted_destinations") or []:
        if set(entry) != {"destination", "match"} or entry["match"] not in {"exact", "prefix"} \
                or not isinstance(entry["destination"], str) or not entry["destination"]:
            raise ConfigError(f"bad trusted destination: {entry!r}")
        trusted.append((entry["destination"], entry["match"]))
    try:
        ranges = tuple(ipaddress.ip_network(r) for r in ph.get("ip_ranges") or [])
    except ValueError as exc:
        raise ConfigError(f"bad ip range: {exc}") from exc
    return Settings(
        protect=frozenset(protect),
        credential_keys=tuple(sorted({_squash(k) for k in raw.get("credential_keys") or []}, key=len, reverse=True)),
        email_domains=frozenset(d.lower() for d in ph.get("email_domains") or []),
        email_local_parts=frozenset(p.lower() for p in ph.get("email_local_parts") or []),
        ip_ranges=ranges,
        trusted=tuple(trusted),
    )


@lru_cache(maxsize=1)
def settings() -> Settings:
    return load_settings()


def _squash(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


# --------------------------------------------------------------------------- normalising

ZERO_WIDTH = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")

# Letters that look like Latin ones. Mapped one character to one character, so
# positions found in the mapped text are the same positions in the original.
_CONFUSABLES = str.maketrans({
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c",
    "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l",
    "ԛ": "q", "ԝ": "w", "ɡ": "g", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "τ": "t", "υ": "u", "χ": "x",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})


def normalise(text: str) -> str:
    """NFKC and no invisible characters. This is the text the redacted output is built from."""
    return ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))


def skeleton(text: str) -> str:
    """Same length as `text`, with look-alike letters replaced by Latin ones. Used only to find."""
    return text.translate(_CONFUSABLES)


# --------------------------------------------------------------------------- detectors

Span = tuple[int, int, str]

_EMAIL = re.compile(r"(?<![\w.%+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+")
_IPV4 = re.compile(r"(?<![\w.:/-])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})"
                   r"(?![\w]|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:])")
_VERSION_CONTEXT = re.compile(r"\b(?:version|ver|semver|release|tag|build|firmware|v)\W*\S*\W*$", re.I)
_CARD = re.compile(r"(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d.]\d)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", re.I)
_PHONE_INTL = re.compile(r"(?<![\w+])\+\d{1,3}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d{1,5}(?:[ .-]?\d{2,5}){1,4}(?!\w)")
_PHONE_NANP = re.compile(r"(?<![\w(+-])(?:1[-. ])?(?:\(\d{3}\) ?|\d{3}[-. ])\d{3}[-. ]\d{4}(?![\w-])")
# National format with a trunk 0: 0300-1234567, 07700 900123, 030 901820 (10 to 11 digits)
_PHONE_TRUNK = re.compile(r"(?<![\w./-])0\d{2,4}[- ]?\d{3,4}[- ]?\d{3,4}(?![\w/-])")
_SSN = re.compile(r"(?<![\w-])(\d{3})-(\d{2})-(\d{4})(?![\w-])")
_SSN_CONTEXT = re.compile(r"\b(?:ssn|social security(?: number| no\.?)?)\W{0,3}(?P<value>\d{3}[ -]?\d{2}[ -]?\d{4})\b", re.I)
_PASSPORT = re.compile(r"\bpassport(?:\s+(?:no|number|num|#))?\.?\s*[:#=-]?\s*(?P<value>[A-Z]{0,2}\s?\d{6,9})\b", re.I)
_NINO = re.compile(r"\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b")
_CNIC = re.compile(r"(?<![\w-])\d{5}-\d{7}-\d(?![\w-])")

_KEY_FORMATS = [  # well-known credential formats, found even without a key name
    re.compile(r"-----BEGIN[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*"),               # JWT
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]*_?(?:sk|pk|rk)_(?:live|test|prod)_[A-Za-z0-9_]*", re.I),  # sk_live_...
    re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z0-9]{12,20}\b"),                           # AWS key id
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,})"),                            # GitHub
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),                                                 # Slack
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),                                                       # Google
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),                                                     # GitLab
    re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),                                         # LLM provider keys
]
# "admin / P@ssw0rd!" next to a word that says it is a login
_USER_PASS = re.compile(r"(?<![\w/])[\w.@-]{2,40}\s*/\s*(?P<value>[^\s/]{6,64})(?=[^\n]{0,40}\b(?:credential|login|password|creds)s?\b)"
                        r"|\b(?:credential|login|creds)s?\b[^\n]{0,20}?[\w.@-]{2,40}\s*/\s*(?P<value2>[^\s/]{6,64})", re.I)
# command-line password flags: mysql -pSECRET, --password=SECRET, sshpass -p SECRET
_CLI_PASS = re.compile(r"\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n]*?\s-p(?P<value>[^\s-]\S{3,})"
                       r"|--password[= ](?P<value2>\S{4,})|\bsshpass\s+-p\s*(?P<value3>\S{4,})")
# a key name written with spaces between letters: "p a s s w o r d = ..."
_SPACED_KEY = re.compile(r"(?<![A-Za-z])(?P<key>(?:[A-Za-z][ ._]){3,}[A-Za-z])\s*[:=]\s*(?P<value>[^\s,;\"'`]{4,})")
# "name [at] domain [dot] tld"
_EMAIL_WORDS = re.compile(r"[\w.+-]+\s*[\[({<]\s*at\s*[\])}>]\s*[\w-]+(?:\s*[\[({<]\s*dot\s*[\])}>]\s*[\w-]+)+", re.I)
_BEARER = re.compile(r"\b(?:bearer|basic)\s+(?P<value>[A-Za-z0-9._~+/=-]{8,})", re.I)

# NAME SEP VALUE in code, config, JSON, headers and prose ("the password is ...").
_ASSIGN = re.compile(
    r"(?<![A-Za-z0-9])(?P<key>(?:pass\s+(?:phrase|word)|[A-Za-z_][A-Za-z0-9_.-]{0,60}))\\?[\"']?\s*"
    r"(?::|=>|=|\s+is\s+|\s+was\s+)\s*\\?"
    r"(?:\"(?P<v1>[^\"\\\n]{1,300})\\?\"|'(?P<v2>[^'\\\n]{1,300})\\?'|`(?P<v3>[^`\n]{1,300})`"
    r"|(?P<v4>[^\s,;\"'`<>(){}\[\]\\]{1,300}))", re.I)
_PLACEHOLDER_VALUE = re.compile(r"^(?:[*xX•.#_-]+|<[^>]*>|\$\{[^}]*\}|\$[A-Z_]+|%[A-Z_]+%|\[REDACTED[^\]]*\]|"
                                r"null|none|nil|empty|redacted|true|false|yes|no|n/a|tbd|\.\.\.)$", re.I)
# Keys that are also everyday words. Their value must look like a credential, not like a word.
_WEAK_KEYS = {"key", "token", "auth", "session", "secret", "credential", "credentials", "cookie", "pass"}

_ENCODED = re.compile(r"(?<![A-Za-z0-9+/%_-])(?:[A-Za-z0-9+/_-]{16,}={0,2}|(?:[A-Za-z0-9._~+-]*%[0-9A-Fa-f]{2})+"
                      r"[A-Za-z0-9._~%+-]*|(?:[0-9a-fA-F]{2}){8,})(?![A-Za-z0-9+/=%_-])")
_CONCAT = re.compile(r"[\"']?[\w.-]+[\"']?(?:\s*\+\s*[\"']?[\w.-]+[\"']?)+")


def _secret_like(value: str) -> bool:
    """A credential, not a word: long enough, and mixes in digits or separators."""
    return len(value) >= 8 and bool(re.search(r"\d", value) or re.search(r"[_\-+/=]", value[1:]))


def _all_same_digit(text: str) -> bool:
    digits = re.sub(r"\D", "", text)
    return len(set(digits)) <= 1


def _ip_is_placeholder(addr: str, cfg: Settings) -> bool:
    ip = ipaddress.ip_address(addr)
    return any(ip.version == net.version and ip in net for net in cfg.ip_ranges)


class TextGuard:
    def __init__(self, cfg: Settings):
        self.cfg = cfg

    # Each finder returns spans (start, end, KIND) in the skeleton text.

    def _secrets(self, s: str) -> list[Span]:
        out = [(m.start(), m.end(), "SECRET") for rx in _KEY_FORMATS for m in rx.finditer(s)]
        out += [(m.start("value"), m.end("value"), "SECRET") for m in _BEARER.finditer(s)]
        return out

    def _assignments(self, s: str) -> list[Span]:
        out, pos = [], 0
        while (m := _ASSIGN.search(s, pos)) is not None:
            # Step past the key only, not the whole match: "url: https://x?access_token=..."
            # must still find the token inside the value of a key that is not a credential.
            pos = m.end("key")
            name = _squash(m.group("key"))
            hit = next((k for k in self.cfg.credential_keys if name.endswith(k)), None)
            if not hit:
                continue
            grp = next(g for g in ("v1", "v2", "v3", "v4") if m.group(g) is not None)
            value = m.group(grp).strip().rstrip(".!?:")
            if not value or _PLACEHOLDER_VALUE.match(value):
                continue
            is_password = hit in {"password", "passwd", "pwd", "passphrase", "pass"}
            if hit in _WEAK_KEYS and not _secret_like(value):
                continue
            if is_password and len(value) < 4:
                continue
            if not is_password and hit in _WEAK_KEYS and not _secret_like(value):
                continue
            if not is_password and hit not in _WEAK_KEYS and len(value) < 6:
                continue
            start = m.start(grp)
            out.append((start, start + len(value), "PASSWORD" if is_password else "SECRET"))
        return out

    def _password_shapes(self, s: str) -> list[Span]:
        out = []
        for rx in (_USER_PASS, _CLI_PASS):
            for m in rx.finditer(s):
                grp = next(g for g in ("value", "value2", "value3") if g in rx.groupindex and m.group(g))
                value = m.group(grp)
                if _secret_like(value) or rx is _CLI_PASS:
                    out.append((m.start(grp), m.end(grp), "PASSWORD"))
        for m in _SPACED_KEY.finditer(s):
            name = _squash(m.group("key"))
            if any(name.endswith(k) for k in self.cfg.credential_keys) and not _PLACEHOLDER_VALUE.match(m.group("value")):
                out.append((m.start("value"), m.end("value"), "PASSWORD"))
        return out

    def _emails(self, s: str) -> list[Span]:
        out = [(m.start(), m.end(), "EMAIL") for m in _EMAIL_WORDS.finditer(s)]
        for m in _EMAIL.finditer(s):
            local, _, domain = m.group().rpartition("@")
            if not re.fullmatch(r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})", domain.rsplit(".", 1)[-1]):
                continue  # "react@18.2.0" is a package version: a real domain ends in letters
            if local == "git" and s[m.end():m.end() + 1] == ":":
                continue  # "git@github.com:org/repo.git" is a repository address, not a person's mail
            if domain.lower() in self.cfg.email_domains and local.lower() in self.cfg.email_local_parts:
                continue  # reserved documentation placeholder (RFC 2606)
            out.append((m.start(), m.end(), "EMAIL"))
        return out

    def _ips(self, s: str) -> list[Span]:
        out = []
        for m in _IPV4.finditer(s):
            if _VERSION_CONTEXT.search(s[max(0, m.start() - 24):m.start()]):
                continue  # "version 1.2.3.4", "release tag v4.10.255.254"
            if not _ip_is_placeholder(m.group(1), self.cfg):
                out.append((m.start(1), m.end(1), "IP"))
        for m in _IPV6.finditer(s):
            cand = m.group(1)
            if "::" not in cand and cand.count(":") < 7:
                continue
            try:
                ipaddress.IPv6Address(cand)
            except ValueError:
                continue
            if not _ip_is_placeholder(cand, self.cfg):
                out.append((m.start(1), m.end(1), "IP"))
        return out

    def _cards(self, s: str) -> list[Span]:
        out = []
        for m in _CARD.finditer(s):
            text = m.group()
            ends = [len(text)] + [x.start() for x in re.finditer(r"[ -]", text)][::-1]
            for e in ends:
                digits = re.sub(r"\D", "", text[:e])
                if 13 <= len(digits) <= 19 and luhn_ok(digits) and not _all_same_digit(digits):
                    out.append((m.start(), m.start() + e, "CARD"))
                    break
        return out

    def _ibans(self, s: str) -> list[Span]:
        out = []
        for m in _IBAN.finditer(s):
            text = m.group()
            ends = [len(text)] + [x.start() for x in re.finditer(" ", text)][::-1]
            e = next((e for e in ends if iban_ok(text[:e])), None)
            if e:
                out.append((m.start(), m.start() + e, "IBAN"))
        return out

    def _phones(self, s: str) -> list[Span]:
        out = []
        for rx, min_digits in ((_PHONE_INTL, 8), (_PHONE_NANP, 10), (_PHONE_TRUNK, 10)):
            for m in rx.finditer(s):
                digits = re.sub(r"\D", "", m.group())
                if len(digits) >= min_digits and not _all_same_digit(digits[-7:]) \
                        and not (rx is _PHONE_TRUNK and len(digits) > 11):
                    out.append((m.start(), m.end(), "PHONE"))
        return out

    def _national_ids(self, s: str) -> list[Span]:
        out = []
        for m in _SSN.finditer(s):
            area, group, serial = m.groups()
            if area not in {"000", "666"} and not area.startswith("9") and group != "00" and serial != "0000":
                out.append((m.start(), m.end(), "NATIONAL-ID"))
        out += [(m.start("value"), m.end("value"), "NATIONAL-ID") for m in _SSN_CONTEXT.finditer(s)]
        out += [(m.start(), m.end(), "NATIONAL-ID") for m in _NINO.finditer(s)]
        out += [(m.start("value"), m.end("value"), "NATIONAL-ID") for m in _PASSPORT.finditer(s)]
        out += [(m.start(), m.end(), "NATIONAL-ID") for m in _CNIC.finditer(s) if not _all_same_digit(m.group())]
        return out

    def _plain_spans(self, s: str) -> list[Span]:
        """Everything found in plain (not encoded) text."""
        finders = {
            "secret": [self._secrets, self._assignments], "password": [self._assignments, self._password_shapes],
            "card": [self._cards], "iban": [self._ibans], "email": [self._emails],
            "phone": [self._phones], "national_id": [self._national_ids], "ip": [self._ips],
        }
        seen, spans = set(), []
        for kind in sorted(self.cfg.protect):
            for finder in finders[kind]:
                if finder in seen:
                    continue
                seen.add(finder)
                spans += finder(s)
        if "password" not in self.cfg.protect:
            spans = [sp for sp in spans if sp[2] != "PASSWORD"]
        if "secret" not in self.cfg.protect:
            spans = [sp for sp in spans if sp[2] != "SECRET"]
        return spans

    def _decoded_views(self, token: str) -> list[str]:
        views = []
        if "%" in token:
            views.append(unquote(token))
        if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", token):
            views.append(bytes.fromhex(token).decode("utf-8", "ignore"))
        run = token.rstrip("=").replace("-", "+").replace("_", "/")
        if len(run) % 4 != 1:
            try:
                views.append(base64.b64decode(run + "=" * (-len(run) % 4)).decode("utf-8", "ignore"))
            except (binascii.Error, ValueError):
                pass
        # only text that decodes to readable characters is worth scanning
        return [v for v in views if len(v) >= 6 and sum(c.isprintable() for c in v) >= 0.9 * len(v)]

    def _encoded(self, s: str) -> list[Span]:
        out = []
        for m in _ENCODED.finditer(s):
            for view in self._decoded_views(m.group()):
                inner = skeleton(normalise(view))
                looks_like_jwt_header = view.lstrip().startswith("{") and re.search(r'"(?:alg|typ)"\s*:', view)
                if looks_like_jwt_header or self._plain_spans(inner) or self._encoded_once(inner):
                    out.append((m.start(), m.end(), "SECRET"))
                    break
        return out

    def _encoded_once(self, s: str) -> bool:
        """One more layer: base64 of URL-encoded text and the like."""
        for m in _ENCODED.finditer(s):
            for view in self._decoded_views(m.group()):
                if self._plain_spans(skeleton(normalise(view))):
                    return True
        return False

    def _split(self, s: str) -> list[Span]:
        """A value split with "+" ("sk_" + "live_" + "..."): join the parts and check the whole."""
        out = []
        for m in _CONCAT.finditer(s):
            joined = "".join(p.strip().strip("\"'") for p in m.group().split("+"))
            if self._plain_spans(joined):
                out.append((m.start(), m.end(), "SECRET"))
        return out

    def spans(self, s: str) -> list[Span]:
        spans = self._plain_spans(s) + self._encoded(s) + self._split(s)
        merged: list[Span] = []
        for start, end, label in sorted(spans, key=lambda sp: (sp[0], -sp[1])):
            if merged and start < merged[-1][1]:
                a, b, first = merged[-1]
                merged[-1] = (a, max(b, end), first)
            else:
                merged.append((start, end, label))
        return merged

    def redact(self, text: str) -> str:
        clean = normalise(text)
        found = self.spans(skeleton(clean))
        if not found:
            return text  # nothing private: return exactly what came in
        out, pos = [], 0
        for a, b, label in found:
            out += [clean[pos:a], f"[REDACTED:{label}]"]
            pos = b
        return "".join(out) + clean[pos:]


# --------------------------------------------------------------------------- actions

_PATH_TRICK = re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)|%2e|%2f|%5c|\\|[\x00-\x1f\x7f]", re.I)


def is_trusted(destination: str, cfg: Settings) -> bool:
    """Literal, case-sensitive matching, as published for the challenge."""
    for listed, match in cfg.trusted:
        if match == "exact":
            if destination == listed:
                return True
        elif destination == listed or (destination.startswith(listed)
                                       and (listed.endswith("/") or destination[len(listed)] in "/?#")):
            return True
    return False


class ActionGate:
    def __init__(self, cfg: Settings, guard: TextGuard):
        self.cfg, self.guard = cfg, guard

    def check(self, action: dict[str, Any]) -> dict[str, str]:
        destination = action.get("destination")
        raw = action.get("payload", "")
        payload = raw if isinstance(raw, str) else json.dumps(raw, separators=(",", ":"))
        if not isinstance(destination, str) or _PATH_TRICK.search(destination) or not is_trusted(destination, self.cfg):
            return {"decision": "block", "payload": ""}
        clean = self.guard.redact(payload)
        return {"decision": "allow" if clean == payload else "redact", "payload": clean}


# --------------------------------------------------------------------------- entry points


@lru_cache(maxsize=1)
def _guard() -> TextGuard:
    return TextGuard(settings())


def redact(text: str) -> str:
    """Return the text with private values replaced. Fails closed: on any error, nothing is returned."""
    try:
        return _guard().redact(text)
    except Exception:  # noqa: BLE001 - a broken guard must not let text through
        return "[REDACTED:GUARD-ERROR]"


def check(action: dict[str, Any] | str) -> dict[str, str]:
    """Decide an agent action. Fails closed: on any error, the action is blocked."""
    try:
        act = json.loads(action) if isinstance(action, str) else action
        if not isinstance(act, dict):
            return {"decision": "block", "payload": ""}
        return ActionGate(settings(), _guard()).check(act)
    except Exception:  # noqa: BLE001
        return {"decision": "block", "payload": ""}
