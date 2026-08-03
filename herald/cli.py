"""herald command-line entry point.

Usage:
    python -m herald CARD.json [--context CTX.json] [--json] [--fail-on LEVEL]

Exit codes:
    0  audit ran; no finding at or above the --fail-on threshold
    1  audit ran; at least one finding at or above the threshold (CI gate)
    2  usage / input error (unreadable file, bad JSON, ...)
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .analyzer import analyze
from .loader import HeraldInputError, load_card, load_context
from .model import Severity
from .report import build_report, render_text, to_json

_LEVELS = {s.label: s for s in Severity}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="herald",
        description="Offline, LLM-free trust & safety auditor for A2A AgentCards.",
    )
    p.add_argument("card", help="path to an AgentCard JSON document")
    p.add_argument("--context", help="optional transport-context JSON sidecar", default=None)
    p.add_argument("--json", action="store_true", help="emit a JSON report instead of text")
    p.add_argument(
        "--fail-on",
        choices=list(_LEVELS),
        default="HIGH",
        help="minimum severity that makes the CI gate fail (default: HIGH)",
    )
    p.add_argument("--no-color", action="store_true", help="disable ANSI color in text output")
    p.add_argument("--version", action="version", version=f"herald {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        card = load_card(args.card)
        context = load_context(args.context)
    except HeraldInputError as exc:
        print(f"herald: error: {exc}", file=sys.stderr)
        return 2

    findings = analyze(card, context)
    report = build_report(findings)

    if args.json:
        print(json.dumps(to_json(report, args.card), indent=2))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(render_text(report, args.card, use_color=use_color))

    threshold = _LEVELS[args.fail_on].rank
    gate_fail = any(f.severity.rank >= threshold for f in findings)
    return 1 if gate_fail else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
