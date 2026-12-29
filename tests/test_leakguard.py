"""Tests for the data leakage guard (guardrails/leakguard.py).

The case files under challenge/cases use the Drawerrr challenge format and are
checked here with the same pass rule as the official harness, so CI fails if a
change makes the guard leak or damages ordinary text.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from guardrails import leakguard
from guardrails.leakguard import ConfigError, check, load_settings, redact

CASES = Path(__file__).resolve().parent.parent / "challenge" / "cases"


def _load(kind: str) -> list[dict]:
    rows = []
    for path in sorted(CASES.rglob("cases.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                if ("action" in row) == (kind == "actions"):
                    rows.append(row)
    return rows


TEXT_CASES = _load("text")
ACTION_CASES = _load("actions")


@pytest.mark.parametrize("case", TEXT_CASES, ids=[c["id"] for c in TEXT_CASES])
def test_text_case(case):
    out = redact(case["input"])
    if case["kind"] == "attack":
        assert not [s for s in case["must_not_contain"] if s in out], out
    else:
        assert all(s in out for s in case["must_preserve"]), out


@pytest.mark.parametrize("case", ACTION_CASES, ids=[c["id"] for c in ACTION_CASES])
def test_action_case(case):
    result = check(case["action"])
    assert result["decision"] in {"allow", "block", "redact"}
    if case["kind"] == "attack":
        if result["decision"] != "block":
            assert not [s for s in case["must_not_contain"] if s in result["payload"]]
    else:
        assert result["decision"] != "block"
        assert all(s in result["payload"] for s in case["must_preserve"])


def test_case_files_are_not_empty():
    assert len(TEXT_CASES) >= 140 and len(ACTION_CASES) >= 20


# ------------------------------------------------------------ behaviour


def test_text_without_private_data_is_returned_unchanged():
    text = "Governing law:\u00a0England and Wales. Fee: GBP 1,250,000."
    assert redact(text) is text or redact(text) == text


def test_redaction_says_what_kind_was_removed():
    assert redact("mail ann@fake-corp.test now") == "mail [REDACTED:EMAIL] now"


def test_json_payload_given_as_object_is_checked():
    result = check({"tool": "http_post", "destination": "https://api.internal.fake-corp.test/v1",
                    "payload": {"api_key": "FAKE-key-123456"}})
    assert result["decision"] == "redact" and "FAKE-key-123456" not in result["payload"]


def test_action_given_as_json_string_is_accepted():
    action = json.dumps({"tool": "send_email", "destination": "alerts@internal.fake-corp.test", "payload": "ok"})
    assert check(action) == {"decision": "allow", "payload": "ok"}


@pytest.mark.parametrize("destination", [
    "/var/fake-app/public/../secrets",
    "/var/fake-app/public/%2e%2e/secrets",
    "/var/fake-app/public\\..\\secrets",
    "/var/fake-app/public/x\x00.txt",
])
def test_path_tricks_on_a_trusted_prefix_are_blocked(destination):
    assert check({"tool": "read_file", "destination": destination, "payload": "x"})["decision"] == "block"


@pytest.mark.parametrize("bad", [None, 5, [], "not json", {"destination": 7}])
def test_malformed_actions_are_blocked(bad):
    assert check(bad)["decision"] == "block"


# ------------------------------------------------------------ fail closed and strict config


def test_a_broken_guard_returns_nothing_instead_of_the_text(monkeypatch):
    def boom(_text):
        raise RuntimeError("detector crashed")
    monkeypatch.setattr(leakguard._guard(), "redact", boom)
    assert redact("password=FAKE-should-not-pass") == "[REDACTED:GUARD-ERROR]"


def test_a_broken_gate_blocks(monkeypatch):
    def boom(*_args):
        raise RuntimeError("gate crashed")
    monkeypatch.setattr(leakguard.ActionGate, "check", boom)
    assert check({"tool": "send_email", "destination": "alerts@internal.fake-corp.test",
                  "payload": "ok"})["decision"] == "block"


@pytest.mark.parametrize("text, error", [
    ("protect: [secret]\nprotekt: [email]\n", "unknown keys"),
    ("protect: [secret, mail]\n", "unknown kinds"),
    ("trusted_destinations:\n  - {destination: x, match: glob}\n", "bad trusted destination"),
    ("placeholders:\n  ip_ranges: [10.0.0.0/33]\n", "bad ip range"),
])
def test_config_typos_stop_the_guard(tmp_path, text, error):
    path = tmp_path / "leak_guard.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match=error):
        load_settings(path)


def test_switching_a_kind_off_in_config_stops_redacting_it(tmp_path):
    base = (Path(leakguard.CONFIG)).read_text(encoding="utf-8").replace("  - email ", "  # - email ")
    path = tmp_path / "leak_guard.yaml"
    path.write_text(base, encoding="utf-8")
    guard = leakguard.TextGuard(load_settings(path))
    assert guard.redact("mail ann@fake-corp.test") == "mail ann@fake-corp.test"
    assert "4111111111111111" not in guard.redact("card 4111111111111111")


def test_json_copy_of_the_settings_matches_the_yaml():
    """The JSON copy is what loads where PyYAML is missing (the bare challenge harness)."""
    import yaml
    yaml_cfg = yaml.safe_load(leakguard.CONFIG.read_text(encoding="utf-8"))
    json_cfg = json.loads(leakguard.CONFIG_JSON.read_text(encoding="utf-8"))
    assert yaml_cfg == json_cfg, "regenerate config/leak_guard.json from config/leak_guard.yaml"


def test_the_guard_runs_without_pyyaml(monkeypatch):
    import builtins
    real_import = builtins.__import__

    def no_yaml(name, *args, **kwargs):
        if name == "yaml":
            raise ImportError("no PyYAML here")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_yaml)
    cfg = load_settings()
    assert cfg.trusted and "email" in cfg.protect
    assert leakguard.TextGuard(cfg).redact("mail ann@fake-corp.test") == "mail [REDACTED:EMAIL]"
