"""Loading & validation of AgentCard documents and optional transport context.

This is the only module that touches the filesystem. It performs structural
loading only -- it never judges a card. All errors are explicit and typed.
"""

from __future__ import annotations

import json
from pathlib import Path

from .model import AgentCard, TransportContext


class HeraldInputError(Exception):
    """Raised when an input file cannot be read or parsed into a card."""


def load_card(path: str | Path) -> AgentCard:
    raw = _read_json(path)
    if not isinstance(raw, dict):
        raise HeraldInputError(
            f"{path}: AgentCard must be a JSON object, got {type(raw).__name__}"
        )
    return AgentCard(raw)


def load_context(path: str | Path | None) -> TransportContext:
    if path is None:
        return TransportContext()
    raw = _read_json(path)
    if not isinstance(raw, dict):
        raise HeraldInputError(f"{path}: transport context must be a JSON object")
    return TransportContext.from_dict(raw)


def _read_json(path: str | Path) -> object:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise HeraldInputError(f"{path}: file not found") from exc
    except OSError as exc:
        raise HeraldInputError(f"{path}: cannot read file ({exc})") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise HeraldInputError(f"{path}: invalid JSON at line {exc.lineno} col {exc.colno}") from exc
