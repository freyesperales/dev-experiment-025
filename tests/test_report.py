"""Unit tests for scoring, grading and rendering."""

from __future__ import annotations

from herald.model import Finding
from herald.report import build_report, render_text, to_json


def test_empty_is_perfect():
    r = build_report([])
    assert r.score == 100 and r.grade == "A"


def test_single_critical_floors_hard():
    r = build_report([Finding("INJ01", "$.description", "x")])
    assert r.score == 60  # 100 - 40
    assert r.grade == "D"


def test_score_never_negative():
    findings = [Finding("INJ01", f"$.p{i}", "x") for i in range(10)]
    r = build_report(findings)
    assert r.score == 0 and r.grade == "F"


def test_grade_boundaries():
    # 100 - 8 (one MEDIUM) = 92 -> A ; add a LOW (3) -> 89 -> B
    a = build_report([Finding("SEC03", "$.x", "x")])
    assert a.grade == "A"
    b = build_report([Finding("SEC03", "$.x", "x"), Finding("SEC06", "$.y", "y")])
    assert b.score == 89 and b.grade == "B"


def test_family_counts():
    r = build_report([Finding("INJ01", "$.a", "x"), Finding("SEC02", "$.b", "y")])
    assert r.family_counts["INJ"] == 1
    assert r.family_counts["SEC"] == 1
    assert r.family_counts["TRUST"] == 0


def test_json_shape():
    r = build_report([Finding("INJ01", "$.a", "detail", "ev")])
    doc = to_json(r, "card.json")
    assert doc["score"] == 60
    assert doc["findings"][0]["rule"] == "INJ01"
    assert doc["findings"][0]["family"] == "INJ"
    assert doc["findings"][0]["evidence"] == "ev"


def test_text_render_mentions_score_and_rule():
    r = build_report([Finding("TRUST02", "$.signatures[0]", "forgeable")])
    text = render_text(r, "card.json")
    assert "TRUST02" in text
    assert "grade" in text.lower()


def test_text_render_clean():
    assert "audits clean" in render_text(build_report([]), "card.json")
