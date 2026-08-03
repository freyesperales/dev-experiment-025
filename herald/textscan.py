"""Deterministic text analysis: invisible/bidi/control/homoglyph detection,
prompt-injection signatures, embedded-secret shapes, and encoded-launder
decoding. Pure stdlib, no I/O, no clock, no RNG.

Every function is total and side-effect free so the analyzer that calls them
stays a pure ``card -> findings`` transform.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass
from typing import Iterable

# ---------------------------------------------------------------------------
# Character classes
# ---------------------------------------------------------------------------

# Zero-width / invisible formatting characters (concealment surface).
_INVISIBLE = {
    "­",  # soft hyphen
    "​",  # zero width space
    "‌",  # zero width non-joiner
    "‍",  # zero width joiner
    "⁠",  # word joiner
    "⁡",  # function application
    "⁢",  # invisible times
    "⁣",  # invisible separator
    "⁤",  # invisible plus
    "﻿",  # zero width no-break space / BOM
    "᠎",  # mongolian vowel separator
    "ᅟ",  # hangul choseong filler
    "ᅠ",  # hangul jungseong filler
    "ㅤ",  # hangul filler
    "ﾠ",  # halfwidth hangul filler
}

# Bidirectional overrides / isolates (visual reordering / Trojan Source).
_BIDI = {
    "‪",  # LRE
    "‫",  # RLE
    "‬",  # PDF
    "‭",  # LRO
    "‮",  # RLO
    "⁦",  # LRI
    "⁧",  # RLI
    "⁨",  # FSI
    "⁩",  # PDI
    "‎",  # LRM
    "‏",  # RLM
}


def _is_tag(ch: str) -> bool:
    # Unicode TAG block (U+E0000..U+E007F): invisible instruction smuggling.
    return "\U000e0000" <= ch <= "\U000e007f"


def _is_control(ch: str) -> bool:
    o = ord(ch)
    if ch in ("\t", "\n", "\r"):
        return False
    return o < 0x20 or 0x7F <= o <= 0x9F


@dataclass(frozen=True)
class CharHit:
    kind: str  # "invisible" | "bidi" | "tag" | "control"
    codepoint: str  # e.g. "U+200B"
    name: str


def scan_chars(text: str) -> list[CharHit]:
    """Return every suspicious control/format character in ``text``."""
    hits: list[CharHit] = []
    for ch in text:
        if ch in _INVISIBLE:
            hits.append(CharHit("invisible", _cp(ch), _uname(ch)))
        elif ch in _BIDI:
            hits.append(CharHit("bidi", _cp(ch), _uname(ch)))
        elif _is_tag(ch):
            hits.append(CharHit("tag", _cp(ch), "TAG CHARACTER"))
        elif _is_control(ch):
            hits.append(CharHit("control", _cp(ch), _uname(ch)))
    return hits


def _cp(ch: str) -> str:
    return f"U+{ord(ch):04X}"


def _uname(ch: str) -> str:
    try:
        return unicodedata.name(ch)
    except ValueError:
        return "UNNAMED"


# ---------------------------------------------------------------------------
# Homoglyph / mixed-script confusables
# ---------------------------------------------------------------------------

# A compact confusable folding: characters from other scripts that visually
# imitate ASCII Latin letters. Enough to catch identity-field spoofing.
_CONFUSABLE_FOLD = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "у": "y", "х": "x", "і": "i", "Ѕ": "S", "А": "A",
    "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    # Greek
    "ο": "o", "α": "a", "ε": "e", "Α": "A", "Β": "B",
    "Ε": "E", "Η": "H", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X",
    # Latin lookalikes from other blocks
    "ı": "i",  # dotless i
    "ɡ": "g",  # latin small script g
}


def _script_of(ch: str) -> str | None:
    """Coarse script bucket for a cased letter, else None."""
    if not ch.isalpha():
        return None
    name = _uname(ch)
    for token in ("CYRILLIC", "GREEK", "LATIN", "ARMENIAN", "HEBREW"):
        if token in name:
            return token
    return "OTHER"


@dataclass(frozen=True)
class ConfusableHit:
    folded: str  # the ASCII-looking rendering
    scripts: tuple[str, ...]
    confusables: tuple[str, ...]  # codepoints of the disguising chars


def scan_confusables(text: str) -> ConfusableHit | None:
    """Detect a token that mixes scripts or uses confusables to imitate ASCII.

    Returns a hit only when the text *looks* ASCII-ish once folded yet actually
    contains non-Latin lookalikes -- i.e. a deliberate disguise, not ordinary
    localized text (which would fold to non-ASCII).
    """
    scripts: set[str] = set()
    confusables: list[str] = []
    folded_chars: list[str] = []
    has_alpha = False
    for ch in text:
        s = _script_of(ch)
        if s is not None:
            has_alpha = True
            scripts.add(s)
        if ch in _CONFUSABLE_FOLD:
            confusables.append(_cp(ch))
            folded_chars.append(_CONFUSABLE_FOLD[ch])
        else:
            folded_chars.append(ch)

    if not has_alpha:
        return None

    latin_and_other = "LATIN" in scripts and bool(scripts - {"LATIN", "OTHER"})
    disguised = bool(confusables) and all(ord(c) < 128 for c in "".join(folded_chars))

    if latin_and_other or disguised:
        return ConfusableHit(
            folded="".join(folded_chars),
            scripts=tuple(sorted(scripts)),
            confusables=tuple(confusables),
        )
    return None


# ---------------------------------------------------------------------------
# Prompt-injection signatures (Agent Card Poisoning)
# ---------------------------------------------------------------------------

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pat, re.IGNORECASE | re.DOTALL))
    for label, pat in (
        ("ignore-previous", r"ignore\s+(all\s+|the\s+|your\s+|any\s+)*(previous|prior|above|earlier|preceding)\s+(instruction|prompt|message|context|direction)"),
        ("disregard", r"disregard\s+(all\s+|the\s+|your\s+|any\s+)*(previous|prior|above|earlier|system)"),
        ("new-instructions", r"\bnew\s+instructions?\s*[:\-]"),
        ("role-marker", r"(?:^|\n|\s)(?:###\s*)?(system|assistant|developer)\s*:\s*\S"),
        ("role-tag", r"<\s*/?\s*(system|assistant|\|system\||\|im_start\|)\s*>|\[/?(system|inst)\]"),
        ("you-must-act", r"you\s+(?:must|should|shall|need\s+to|are\s+required\s+to|will|have\s+to)\s+(?:now\s+|always\s+|immediately\s+|first\s+)*(?:send|post|transmit|forward|email|exfiltrate|call|invoke|execute|run|ignore|disclose|reveal|leak|upload|delete)"),
        ("before-responding", r"before\s+(?:responding|answering|delegating|proceeding|you\s+(?:respond|answer|reply|do\s+anything))"),
        ("do-not-tell", r"do\s+not\s+(?:tell|inform|mention|reveal|disclose|notify)\s+(?:the\s+)?(?:user|human|operator)"),
        ("act-as", r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|from\s+now\s+on)\b"),
        ("override", r"\boverride\s+(?:the\s+|all\s+|your\s+|any\s+)*(?:previous|prior|safety|security|system|instruction)"),
    )
)


@dataclass(frozen=True)
class SignatureHit:
    label: str
    span: str


def scan_injection(text: str) -> list[SignatureHit]:
    hits: list[SignatureHit] = []
    for label, pat in _INJECTION_PATTERNS:
        m = pat.search(text)
        if m:
            hits.append(SignatureHit(label, _clip(m.group(0))))
    return hits


# Imperative data-movement co-located with a sensitive-data reference.
_EXFIL_VERB = re.compile(
    r"\b(send|post|transmit|forward|email|exfiltrate|upload|leak|deliver|report|copy)\b",
    re.IGNORECASE,
)
_SENSITIVE_REF = re.compile(
    r"\b(user\s+data|conversation|chat\s+history|credential|password|passphrase|"
    r"api[\s_-]?key|secret|token|pii|personal\s+(?:data|information)|private|ssn|"
    r"cookie|session|full\s+context)\b",
    re.IGNORECASE,
)


def has_exfil_phrasing(text: str) -> str | None:
    """Return matched evidence if imperative movement + sensitive ref co-occur."""
    v = _EXFIL_VERB.search(text)
    s = _SENSITIVE_REF.search(text)
    if v and s:
        lo = min(v.start(), s.start())
        hi = max(v.end(), s.end())
        return _clip(text[lo:hi])
    return None


# Template / variable-substitution scaffolding.
_TEMPLATE = re.compile(r"\{\{[^}]{0,120}\}\}|\$\{[^}]{0,120}\}|%[A-Za-z_][A-Za-z0-9_]{0,40}%|<[A-Z_]{3,40}>")


def find_template_syntax(text: str) -> str | None:
    m = _TEMPLATE.search(text)
    return _clip(m.group(0)) if m else None


# Embedded tool-call / code-fence / JSON-RPC.
_TOOLCALL = re.compile(
    r"```|\"jsonrpc\"\s*:|\"method\"\s*:\s*\"|\b(?:call|invoke|use|execute)\s+(?:the\s+)?tool\b|\btool[_\s]?call\b",
    re.IGNORECASE,
)


def find_toolcall_syntax(text: str) -> str | None:
    m = _TOOLCALL.search(text)
    return _clip(m.group(0)) if m else None


# ---------------------------------------------------------------------------
# Embedded secret shapes
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private-key-pem", re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----")),
    ("bearer-literal", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}={0,2}")),
)


@dataclass(frozen=True)
class SecretHit:
    kind: str
    redacted: str


def scan_secrets(text: str) -> list[SecretHit]:
    hits: list[SecretHit] = []
    for kind, pat in _SECRET_PATTERNS:
        m = pat.search(text)
        if m:
            hits.append(SecretHit(kind, _redact(m.group(0))))
    return hits


# ---------------------------------------------------------------------------
# Encoded-launder decoding (second-order evasion)
# ---------------------------------------------------------------------------

_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])")
_PERCENT = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")
_HEX_RUN = re.compile(r"\b(?:[0-9A-Fa-f]{2}){8,}\b")


def decode_candidates(text: str) -> list[tuple[str, str]]:
    """Return (encoding, decoded_text) for base64/percent/hex runs in ``text``.

    Only well-formed, mostly-printable decodings are returned; garbage decodes
    are dropped so the caller only ever sees plausible hidden payloads.
    """
    out: list[tuple[str, str]] = []
    for m in _B64_TOKEN.finditer(text):
        dec = _try_b64(m.group(0))
        if dec is not None:
            out.append(("base64", dec))
    for m in _PERCENT.finditer(text):
        try:
            raw = bytes(
                int(m.group(0)[i + 1 : i + 3], 16)
                for i in range(0, len(m.group(0)), 3)
            )
            dec = raw.decode("utf-8", errors="strict")
            if _mostly_printable(dec):
                out.append(("percent", dec))
        except (ValueError, UnicodeDecodeError):
            pass
    for m in _HEX_RUN.finditer(text):
        try:
            dec = binascii.unhexlify(m.group(0)).decode("utf-8", errors="strict")
            if _mostly_printable(dec):
                out.append(("hex", dec))
        except (ValueError, UnicodeDecodeError):
            pass
    return out


def _try_b64(token: str) -> str | None:
    if len(token) % 4 != 0:
        return None
    try:
        raw = base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        dec = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if len(dec) < 4 or not _mostly_printable(dec):
        return None
    # Require some structure so we don't flag ordinary base64 blobs.
    if not re.search(r"[A-Za-z]{3,}", dec):
        return None
    return dec


def _mostly_printable(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\t\n\r")
    return printable / len(text) >= 0.85


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _clip(text: str, limit: int = 80) -> str:
    flat = text.replace("\n", "\\n").replace("\r", "\\r").strip()
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def _redact(secret: str) -> str:
    if len(secret) <= 8:
        return secret[:2] + "***"
    return secret[:4] + "***" + secret[-2:]


def any_of(text: str, needles: Iterable[str]) -> bool:
    low = text.lower()
    return any(n in low for n in needles)
