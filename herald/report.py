"""Scoring, grading and human-readable / JSON reporting over a finding list.

Pure functions; no I/O beyond returning strings. The CLI decides where to print.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .model import FAMILIES, Finding, Severity


@dataclass(frozen=True)
class Report:
    findings: list[Finding]
    score: int
    grade: str
    severity_counts: dict[str, int]
    family_counts: dict[str, int]

    @property
    def worst(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def build_report(findings: list[Finding]) -> Report:
    penalty = sum(f.severity.weight for f in findings)
    score = max(0, 100 - penalty)
    sev_counts = {s.label: 0 for s in Severity}
    for f in findings:
        sev_counts[f.severity.label] += 1
    fam_counts = {fam: 0 for fam in FAMILIES}
    for f in findings:
        fam_counts[f.rule.family] = fam_counts.get(f.rule.family, 0) + 1
    return Report(findings, score, _grade(score), sev_counts, fam_counts)


def to_json(report: Report, source: str) -> dict[str, Any]:
    return {
        "source": source,
        "score": report.score,
        "grade": report.grade,
        "severity_counts": report.severity_counts,
        "family_counts": report.family_counts,
        "findings": [
            {
                "rule": f.rule_id,
                "family": f.rule.family,
                "severity": f.severity.label,
                "title": f.rule.title,
                "path": f.path,
                "detail": f.detail,
                "evidence": f.evidence,
            }
            for f in report.findings
        ],
    }


def render_text(report: Report, source: str, use_color: bool = False) -> str:
    def color(sev: Severity, text: str) -> str:
        if not use_color:
            return text
        code = {
            Severity.CRITICAL: "1;31",
            Severity.HIGH: "31",
            Severity.MEDIUM: "33",
            Severity.LOW: "36",
            Severity.INFO: "2",
        }[sev]
        return f"\033[{code}m{text}\033[0m"

    lines: list[str] = []
    lines.append("herald — A2A AgentCard trust & safety audit")
    lines.append("=" * 52)
    lines.append(f"source : {source}")
    lines.append(f"score  : {report.score}/100   grade {report.grade}")
    counts = "  ".join(
        f"{s.label}={report.severity_counts[s.label]}"
        for s in sorted(Severity, key=lambda x: -x.rank)
        if report.severity_counts[s.label]
    )
    lines.append(f"levels : {counts or 'none'}")
    fam = "  ".join(
        f"{fam}={report.family_counts[fam]}" for fam in FAMILIES if report.family_counts[fam]
    )
    lines.append(f"family : {fam or 'none'}")
    lines.append("-" * 52)

    if not report.findings:
        lines.append("No findings. Card audits clean.")
    for f in report.findings:
        tag = color(f.severity, f"[{f.severity.label:^8}] {f.rule_id}")
        lines.append(f"{tag}  {f.rule.title}")
        lines.append(f"           at {f.path}")
        lines.append(f"           {f.detail}")
        if f.evidence:
            lines.append(f"           evidence: {f.evidence}")
    lines.append("-" * 52)
    lines.append(f"{len(report.findings)} finding(s).")
    return "\n".join(lines)
