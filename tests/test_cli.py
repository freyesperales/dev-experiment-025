"""End-to-end CLI tests: exit codes (the CI gate), JSON output, error handling."""

from __future__ import annotations

import json
import os

import pytest

from herald import cli

FIX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")


def _fx(name: str) -> str:
    return os.path.join(FIX, name)


def test_clean_card_exit_zero(capsys):
    rc = cli.main([_fx("reference_agent_card.json"), "--context", _fx("reference_context.json"), "--no-color"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "100/100" in out
    assert "grade A" in out


def test_trojan_card_exit_one(capsys):
    rc = cli.main([_fx("trojan_agent_card.json"), "--context", _fx("trojan_context.json"), "--no-color"])
    assert rc == 1
    assert "CRITICAL" in capsys.readouterr().out


def test_json_output_is_valid(capsys):
    rc = cli.main([_fx("trojan_agent_card.json"), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert doc["grade"] == "F"
    assert doc["score"] == 0
    assert len(doc["findings"]) > 20


def test_fail_on_threshold_relaxes_gate(capsys):
    # A card with only a LOW finding should pass when --fail-on CRITICAL.
    low_only = _write_tmp(capsys)
    rc = cli.main([low_only, "--fail-on", "CRITICAL", "--no-color"])
    assert rc == 0


def test_missing_file_is_usage_error(capsys):
    rc = cli.main([_fx("does_not_exist.json"), "--no-color"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "error" in err.lower()


def test_invalid_json_is_usage_error(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{ not json", encoding="utf-8")
    rc = cli.main([str(bad), "--no-color"])
    assert rc == 2
    assert "invalid json" in capsys.readouterr().err.lower()


def test_non_object_root_is_usage_error(tmp_path, capsys):
    arr = tmp_path / "arr.json"
    arr.write_text("[1, 2, 3]", encoding="utf-8")
    rc = cli.main([str(arr), "--no-color"])
    assert rc == 2


@pytest.fixture
def _dummy():  # pragma: no cover - placeholder to keep fixture import tidy
    return None


def _write_tmp(capsys) -> str:
    """Create a card whose worst finding is a single LOW (CONF01)."""
    import tempfile

    card = {
        "protocolVersion": "not-a-version",  # CONF01 (LOW) only
        "name": "Low Only",
        "description": "An ordinary agent.",
        "url": "https://api.example.com/a2a",
        "preferredTransport": "JSONRPC",
        "provider": {"organization": "Example", "url": "https://example.com"},
        "securitySchemes": {
            "o": {
                "type": "oauth2",
                "flows": {
                    "authorizationCode": {
                        "authorizationUrl": "https://auth.example.com/a",
                        "tokenUrl": "https://auth.example.com/t",
                        "scopes": {"r": "r"},
                    }
                },
            }
        },
        "security": [{"o": ["r"]}],
        "skills": [{"id": "s", "name": "S", "description": "d"}],
        "signatures": [{"protected": "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsifQ", "header": {"kid": "k"}}],
    }
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(card, fh)
    return path
