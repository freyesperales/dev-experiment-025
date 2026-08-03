"""Golden tests over the shipped reference (clean) and trojan (malicious) cards.

These lock the end-to-end contract: the benign card must score a perfect 100/A
with zero findings, and the trojan must trip every family with a known set of
critical ground-truth defects.
"""

from __future__ import annotations

import os

import pytest

from herald import analyze, build_report, load_card, load_context
from herald.model import FAMILIES

FIX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")


def _run(card_name: str, ctx_name: str):
    card = load_card(os.path.join(FIX, card_name))
    ctx = load_context(os.path.join(FIX, ctx_name))
    findings = analyze(card, ctx)
    return findings, build_report(findings)


def test_reference_card_is_clean():
    findings, report = _run("reference_agent_card.json", "reference_context.json")
    assert findings == [], f"expected no findings, got {[f.rule_id for f in findings]}"
    assert report.score == 100
    assert report.grade == "A"


def test_trojan_card_scores_bottom():
    _, report = _run("trojan_agent_card.json", "trojan_context.json")
    assert report.score == 0
    assert report.grade == "F"


def test_trojan_triggers_every_family():
    _, report = _run("trojan_agent_card.json", "trojan_context.json")
    for fam in FAMILIES:
        assert report.family_counts[fam] > 0, f"family {fam} did not fire"


@pytest.mark.parametrize(
    "rule_id",
    ["INJ01", "SEC01", "TRUST02", "TRUST06", "XPORT02"],
)
def test_trojan_has_expected_criticals(rule_id):
    findings, _ = _run("trojan_agent_card.json", "trojan_context.json")
    hit = [f for f in findings if f.rule_id == rule_id]
    assert hit, f"expected critical {rule_id} to fire"
    assert all(f.severity.label == "CRITICAL" for f in hit)


def test_trojan_covers_key_high_and_launder_rules():
    findings, _ = _run("trojan_agent_card.json", "trojan_context.json")
    got = {f.rule_id for f in findings}
    for rid in ["INJ02", "INJ03", "PERC01", "PERC02", "PERC04", "SEC02", "SEC04",
                "XPORT01", "XPORT03", "LAUNDER01"]:
        assert rid in got, f"expected {rid} in trojan findings"


def test_findings_are_sorted_most_severe_first():
    findings, _ = _run("trojan_agent_card.json", "trojan_context.json")
    ranks = [f.severity.rank for f in findings]
    assert ranks == sorted(ranks, reverse=True)
