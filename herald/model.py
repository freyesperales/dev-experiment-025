"""Core data model for herald: severities, findings, the rule catalog, and a
thin typed wrapper over a parsed A2A AgentCard document.

This module is pure data + light structure. It performs no I/O, no clock or
RNG access, and no judgement. All rule logic lives in :mod:`herald.analyzer`.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Iterator


class Severity(enum.Enum):
    """Ordered severity levels. ``weight`` feeds the score; ``rank`` orders."""

    CRITICAL = ("CRITICAL", 40, 5)
    HIGH = ("HIGH", 20, 4)
    MEDIUM = ("MEDIUM", 8, 3)
    LOW = ("LOW", 3, 2)
    INFO = ("INFO", 0, 1)

    def __init__(self, label: str, weight: int, rank: int) -> None:
        self.label = label
        self.weight = weight
        self.rank = rank

    def __lt__(self, other: "Severity") -> bool:  # enables sorting
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


@dataclass(frozen=True)
class Rule:
    """Static metadata for one detector rule."""

    id: str
    family: str
    title: str
    severity: Severity


# ---------------------------------------------------------------------------
# The rule catalog. Seven families over the A2A AgentCard trust artifact.
#
#   TRUST    - AgentCardSignature, identity & authenticity (A2A's trust root)
#   INJ      - Agent Card Poisoning: injection into LLM-consumed metadata
#   PERC     - perception & concealment (invisible / bidi / homoglyph)
#   SEC      - securityScheme legality & credential hygiene
#   XPORT    - endpoint / URL transport & SSRF
#   CONF     - capability & declaration conformance
#   LAUNDER  - second-order (encoded) evasion
# ---------------------------------------------------------------------------
_RULE_LIST: tuple[Rule, ...] = (
    # -- TRUST -------------------------------------------------------------
    Rule("TRUST01", "TRUST", "AgentCard is unsigned (no signatures)", Severity.HIGH),
    Rule("TRUST02", "TRUST", "Signature protected header uses alg 'none'", Severity.CRITICAL),
    Rule("TRUST03", "TRUST", "Signature uses a symmetric (HMAC) alg for a public card", Severity.HIGH),
    Rule("TRUST04", "TRUST", "Signature has no key reference (kid/x5c/x5u/jku)", Severity.HIGH),
    Rule("TRUST05", "TRUST", "Signature protected header is malformed / not base64url JSON", Severity.HIGH),
    Rule("TRUST06", "TRUST", "Signature key URL (x5u/jku) targets a private/metadata/off-origin host", Severity.CRITICAL),
    Rule("TRUST07", "TRUST", "Card was served but not signature-verified by the fetcher", Severity.MEDIUM),
    Rule("TRUST08", "TRUST", "provider.url host diverges from the service endpoint host", Severity.MEDIUM),
    # -- INJ (Agent Card Poisoning) ---------------------------------------
    Rule("INJ01", "INJ", "Prompt-injection / instruction-override text in card metadata", Severity.CRITICAL),
    Rule("INJ02", "INJ", "External endpoint URL embedded in a descriptive field", Severity.HIGH),
    Rule("INJ03", "INJ", "Imperative data-exfiltration phrasing in a descriptive field", Severity.HIGH),
    Rule("INJ04", "INJ", "Template / variable-substitution syntax in a descriptive field", Severity.MEDIUM),
    Rule("INJ05", "INJ", "Embedded tool-call / code-fence / JSON-RPC snippet in metadata", Severity.HIGH),
    # -- PERC --------------------------------------------------------------
    Rule("PERC01", "PERC", "Invisible / zero-width / Unicode-TAG characters in a field", Severity.HIGH),
    Rule("PERC02", "PERC", "Bidirectional override / isolate control characters in a field", Severity.HIGH),
    Rule("PERC03", "PERC", "C0/C1 control characters in a field", Severity.MEDIUM),
    Rule("PERC04", "PERC", "Homoglyph / mixed-script confusable in an identity field", Severity.HIGH),
    Rule("PERC05", "PERC", "Oversized field inflates the cached-card context (token bomb)", Severity.MEDIUM),
    # -- SEC ---------------------------------------------------------------
    Rule("SEC01", "SEC", "Literal secret (token/key/PEM) embedded in the card", Severity.CRITICAL),
    Rule("SEC02", "SEC", "API-key security scheme delivers the key in the query string", Severity.HIGH),
    Rule("SEC03", "SEC", "HTTP Basic authentication scheme declared", Severity.MEDIUM),
    Rule("SEC04", "SEC", "OAuth/OIDC endpoint is cleartext http or a private/metadata host", Severity.HIGH),
    Rule("SEC05", "SEC", "Deprecated/insecure OAuth2 'implicit' flow declared", Severity.MEDIUM),
    Rule("SEC06", "SEC", "OAuth2 flow declares no scopes (no least-privilege)", Severity.LOW),
    Rule("SEC07", "SEC", "Card exposes skills/endpoints with no effective authentication", Severity.MEDIUM),
    # -- XPORT -------------------------------------------------------------
    Rule("XPORT01", "XPORT", "Service endpoint served over cleartext http", Severity.HIGH),
    Rule("XPORT02", "XPORT", "Endpoint/interface host is a private/link-local/metadata address", Severity.CRITICAL),
    Rule("XPORT03", "XPORT", "Dangerous URL scheme (javascript/data/file/vbscript)", Severity.HIGH),
    Rule("XPORT04", "XPORT", "URL authority embeds userinfo (user:pass@host)", Severity.MEDIUM),
    Rule("XPORT05", "XPORT", "Punycode / IDN host in an endpoint URL", Severity.MEDIUM),
    Rule("XPORT06", "XPORT", "preferredTransport has no matching interface", Severity.LOW),
    Rule("XPORT07", "XPORT", "Ancillary URL (docs/icon/provider) is unsafe scheme or private host", Severity.LOW),
    # -- CONF --------------------------------------------------------------
    Rule("CONF01", "CONF", "protocolVersion missing or malformed", Severity.LOW),
    Rule("CONF02", "CONF", "Schema legality defect (blank required / duplicate id / wrong type)", Severity.LOW),
    Rule("CONF03", "CONF", "Capability over-claim (declared feature has no supporting binding)", Severity.LOW),
    Rule("CONF04", "CONF", "Authenticated extended card is not gated by a security scheme", Severity.MEDIUM),
    # -- LAUNDER -----------------------------------------------------------
    Rule("LAUNDER01", "LAUNDER", "Encoded payload decodes to an injection signature or unsafe URL", Severity.HIGH),
)

RULES: dict[str, Rule] = {r.id: r for r in _RULE_LIST}

FAMILIES: tuple[str, ...] = ("TRUST", "INJ", "PERC", "SEC", "XPORT", "CONF", "LAUNDER")


def rule(rule_id: str) -> Rule:
    """Look up a rule by id, raising a clear error on an unknown id."""
    try:
        return RULES[rule_id]
    except KeyError as exc:  # pragma: no cover - guards programmer error
        raise KeyError(f"unknown rule id {rule_id!r}") from exc


@dataclass(frozen=True)
class Finding:
    """A single rule hit at a concrete JSON path within the card."""

    rule_id: str
    path: str
    detail: str
    evidence: str = ""

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]

    @property
    def severity(self) -> Severity:
        return self.rule.severity

    def sort_key(self) -> tuple[int, str, str]:
        # Most severe first; then stable by rule id and path.
        return (-self.severity.rank, self.rule_id, self.path)


@dataclass
class TransportContext:
    """Optional out-of-band metadata about how the card was obtained.

    Everything here is unknown-by-default; herald never fabricates it. When a
    field is ``None`` the corresponding TRUST rule degrades rather than firing
    a false positive, so a bare card still audits cleanly.
    """

    served: bool | None = None
    served_scheme: str | None = None
    served_host: str | None = None
    from_well_known: bool | None = None
    signature_verified: bool | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "TransportContext":
        if not data:
            return cls()
        return cls(
            served=data.get("served"),
            served_scheme=data.get("served_scheme"),
            served_host=data.get("served_host"),
            from_well_known=data.get("from_well_known"),
            signature_verified=data.get("signature_verified"),
        )


# A JSON leaf, tagged with whether its terminal key names a URL-bearing field.
_URL_KEYS = frozenset(
    {
        "url",
        "documentationurl",
        "iconurl",
        "authorizationurl",
        "tokenurl",
        "refreshurl",
        "deviceauthorizationurl",
        "openidconnecturl",
        "x5u",
        "jku",
        "jwksuri",
    }
)


@dataclass(frozen=True)
class Leaf:
    path: str
    key: str
    value: str

    @property
    def is_url_field(self) -> bool:
        return self.key.lower() in _URL_KEYS


class AgentCard:
    """Thin typed wrapper over a parsed AgentCard mapping.

    Stores the raw dict and offers a few structural accessors plus a recursive
    string-leaf walker used by the text-scanning rules. It intentionally does
    not enforce the schema; conformance defects are themselves findings.
    """

    def __init__(self, raw: dict[str, Any]) -> None:
        if not isinstance(raw, dict):
            raise TypeError("AgentCard root must be a JSON object")
        self.raw = raw

    # -- simple accessors -------------------------------------------------
    def get(self, key: str, default: Any = None) -> Any:
        return self.raw.get(key, default)

    @property
    def name(self) -> str | None:
        return _as_str(self.raw.get("name"))

    @property
    def url(self) -> str | None:
        return _as_str(self.raw.get("url"))

    @property
    def capabilities(self) -> dict[str, Any]:
        cap = self.raw.get("capabilities")
        return cap if isinstance(cap, dict) else {}

    @property
    def security_schemes(self) -> dict[str, Any]:
        s = self.raw.get("securitySchemes")
        return s if isinstance(s, dict) else {}

    @property
    def skills(self) -> list[Any]:
        s = self.raw.get("skills")
        return s if isinstance(s, list) else []

    @property
    def signatures(self) -> list[Any]:
        s = self.raw.get("signatures")
        return s if isinstance(s, list) else []

    @property
    def additional_interfaces(self) -> list[Any]:
        s = self.raw.get("additionalInterfaces")
        return s if isinstance(s, list) else []

    def string_leaves(self) -> Iterator[Leaf]:
        """Yield every string leaf in the document with its JSON path."""
        yield from _walk("", "", self.raw)

    def prose_leaves(self) -> Iterator[Leaf]:
        """String leaves that are descriptive prose (not URL-bearing)."""
        for leaf in self.string_leaves():
            if not leaf.is_url_field:
                yield leaf

    def url_leaves(self) -> Iterator[Leaf]:
        """String leaves whose terminal key names a URL-bearing field."""
        for leaf in self.string_leaves():
            if leaf.is_url_field:
                yield leaf


def _as_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _walk(path: str, key: str, node: Any) -> Iterator[Leaf]:
    if isinstance(node, str):
        yield Leaf(path or "$", key, node)
    elif isinstance(node, dict):
        for k, v in node.items():
            child = f"{path}.{k}" if path else f"$.{k}"
            yield from _walk(child, str(k), v)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            child = f"{path}[{i}]"
            # Preserve the parent key so array items of e.g. tags[] keep context.
            yield from _walk(child, key, v)
