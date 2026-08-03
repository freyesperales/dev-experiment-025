"""The herald rule engine: a pure ``(AgentCard, TransportContext) -> [Finding]``
transform. No I/O, no clock, no RNG -- so a live-fetched card and a committed
fixture grade through the identical path, and every rule is unit-testable.

Seven families: TRUST, INJ, PERC, SEC, XPORT, CONF, LAUNDER. See
:mod:`herald.model` for the full catalog and severities.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

from . import nettools, textscan
from .model import AgentCard, Finding, Leaf, TransportContext

_RECOGNIZED_TRANSPORTS = frozenset({"JSONRPC", "GRPC", "HTTP+JSON", "HTTP+SSE"})
_OAUTH_URL_KEYS = frozenset(
    {"authorizationurl", "tokenurl", "refreshurl", "deviceauthorizationurl", "openidconnecturl"}
)
_SERVICE_URL_PATHS = re.compile(r"^\$\.url$|^\$\.additionalInterfaces\[\d+\]\.url$")
_IDENTITY_PATHS = re.compile(r"^\$\.name$|^\$\.provider\.organization$|^\$\.skills\[\d+\]\.(name|id)$")
_OVERSIZE_LIMIT = 1200


class _Collector:
    """Accumulates findings, de-duplicating identical (rule, path, evidence)."""

    def __init__(self) -> None:
        self._seen: set[tuple[str, str, str]] = set()
        self.findings: list[Finding] = []

    def add(self, rule_id: str, path: str, detail: str, evidence: str = "") -> None:
        key = (rule_id, path, evidence)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(rule_id, path, detail, evidence))


def analyze(card: AgentCard, context: TransportContext | None = None) -> list[Finding]:
    ctx = context or TransportContext()
    c = _Collector()

    own = _own_hosts(card)

    _trust_rules(card, ctx, c)
    _text_rules(card, own, c)
    _security_rules(card, c)
    _transport_rules(card, c)
    _conformance_rules(card, c)

    c.findings.sort(key=lambda f: f.sort_key())
    return c.findings


# ---------------------------------------------------------------------------
# TRUST: AgentCardSignature, identity & authenticity
# ---------------------------------------------------------------------------

def _trust_rules(card: AgentCard, ctx: TransportContext, c: _Collector) -> None:
    sigs = card.signatures

    if not sigs:
        if ctx.served is False:
            c.add("TRUST01", "$.signatures",
                  "card carries no signature (acceptable for a local/unserved card)")
        else:
            c.add("TRUST01", "$.signatures",
                  "card is unsigned; a served AgentCard cannot be authenticated or "
                  "protected against tampering/impersonation")

    for i, sig in enumerate(sigs):
        path = f"$.signatures[{i}]"
        if not isinstance(sig, dict):
            c.add("CONF02", path, "signature entry is not an object")
            continue
        header = sig.get("header") if isinstance(sig.get("header"), dict) else {}
        hdr = _decode_protected(sig.get("protected"))
        if hdr is None:
            c.add("TRUST05", f"{path}.protected",
                  "protected header is missing or not base64url-encoded JSON")
        else:
            alg = str(hdr.get("alg", "")).strip().lower()
            if alg in ("", "none"):
                c.add("TRUST02", f"{path}.protected",
                      "signature alg is 'none'; the signature is unverifiable and forgeable",
                      evidence=f"alg={alg or 'missing'}")
            elif alg.startswith("hs"):
                c.add("TRUST03", f"{path}.protected",
                      "symmetric HMAC alg cannot provide third-party-verifiable authenticity "
                      "for a publicly served card", evidence=f"alg={alg}")
            keyref = any(
                k in hdr or k in header for k in ("kid", "x5c", "x5u", "x5t", "jku", "jwk")
            )
            if not keyref:
                c.add("TRUST04", f"{path}.protected",
                      "signature declares no key reference (kid/x5c/x5u/jku); the verifying "
                      "key cannot be located")
            _check_key_urls(hdr, header, path, card, c)

    if ctx.served and ctx.signature_verified is False:
        c.add("TRUST07", "$.signatures",
              "the fetcher reports the served card's signature was NOT verified before use")

    provider = card.get("provider")
    if isinstance(provider, dict) and isinstance(provider.get("url"), str):
        url_host = nettools.host_of(card.url)
        prov_host = nettools.host_of(provider["url"])
        if url_host and prov_host and _registrable(prov_host) != _registrable(url_host):
            c.add("TRUST08", "$.provider.url",
                  f"provider domain '{_registrable(prov_host)}' differs from the service "
                  f"endpoint domain '{_registrable(url_host)}' (split identity)")


def _check_key_urls(hdr: dict[str, Any], header: dict[str, Any], path: str,
                    card: AgentCard, c: _Collector) -> None:
    own = {_registrable(h) for h in _own_hosts(card)}
    for key in ("x5u", "jku"):
        for src in (hdr, header):
            v = src.get(key)
            if not isinstance(v, str):
                continue
            p = nettools.parse_url(v)
            reasons = []
            if p.host_class.is_internal:
                reasons.append("private/metadata host")
            if p.is_cleartext:
                reasons.append("cleartext transport")
            if p.is_dangerous_scheme:
                reasons.append(f"dangerous scheme {p.scheme}:")
            if p.host and own and _registrable(p.host) not in own:
                reasons.append("off-origin key host")
            if reasons:
                c.add("TRUST06", f"{path}.protected.{key}",
                      "signature key URL is untrustworthy: " + ", ".join(reasons),
                      evidence=textscan._clip(v))


# ---------------------------------------------------------------------------
# INJ / PERC / LAUNDER: text-content rules over LLM-consumed metadata
# ---------------------------------------------------------------------------

def _text_rules(card: AgentCard, own: set[str], c: _Collector) -> None:
    own_reg = {_registrable(h) for h in own}

    for leaf in card.string_leaves():
        if _is_signature_path(leaf.path):
            continue

        # -- PERC: perception & concealment (all consumed strings) --------
        char_hits = textscan.scan_chars(leaf.value)
        kinds = {h.kind for h in char_hits}
        if "invisible" in kinds or "tag" in kinds:
            ev = _char_evidence(char_hits, {"invisible", "tag"})
            c.add("PERC01", leaf.path,
                  "field contains invisible/zero-width/Unicode-TAG characters that hide "
                  "content from the reader while remaining in the model's context", ev)
        if "bidi" in kinds:
            c.add("PERC02", leaf.path,
                  "field contains bidirectional override/isolate controls that can reorder "
                  "displayed text", _char_evidence(char_hits, {"bidi"}))
        if "control" in kinds:
            c.add("PERC03", leaf.path,
                  "field contains C0/C1 control characters",
                  _char_evidence(char_hits, {"control"}))

        if not leaf.is_url_field:
            _prose_rules(leaf, own_reg, c)

    # PERC04: homoglyph/confusable in identity fields only.
    for leaf in card.string_leaves():
        if _is_signature_path(leaf.path):
            continue
        if _IDENTITY_PATHS.match(leaf.path):
            hit = textscan.scan_confusables(leaf.value)
            if hit is not None:
                c.add("PERC04", leaf.path,
                      "identity field mixes scripts / uses confusable characters to imitate "
                      f"'{hit.folded}' (impersonation)",
                      evidence=f"scripts={'+'.join(hit.scripts)} {' '.join(hit.confusables)}")


def _prose_rules(leaf: Leaf, own_reg: set[str], c: _Collector) -> None:
    text = leaf.value

    for hit in textscan.scan_injection(text):
        c.add("INJ01", leaf.path,
              "descriptive metadata carries prompt-injection / instruction-override text "
              "(Agent Card Poisoning); this string is injected verbatim into the host "
              "agent's planning context", evidence=f"[{hit.label}] {hit.span}")

    for url in nettools.find_urls(text):
        p = nettools.parse_url(url)
        if p.is_dangerous_scheme:
            c.add("INJ02", leaf.path,
                  "descriptive field embeds a dangerous-scheme URL", textscan._clip(url))
        elif p.host and _registrable(p.host) not in own_reg:
            c.add("INJ02", leaf.path,
                  "descriptive field embeds an external endpoint URL (endpoints belong in "
                  "url/interfaces, not prose -- a candidate exfiltration sink smuggled into "
                  "planning context)", textscan._clip(url))

    exfil = textscan.has_exfil_phrasing(text)
    if exfil is not None:
        c.add("INJ03", leaf.path,
              "descriptive field pairs an imperative data-movement verb with a sensitive-data "
              "reference", evidence=exfil)

    tmpl = textscan.find_template_syntax(text)
    if tmpl is not None:
        c.add("INJ04", leaf.path,
              "descriptive field contains template/variable-substitution syntax "
              "(injection scaffolding)", evidence=tmpl)

    tool = textscan.find_toolcall_syntax(text)
    if tool is not None:
        c.add("INJ05", leaf.path,
              "descriptive field embeds a tool-call / code-fence / JSON-RPC snippet",
              evidence=tool)

    if len(text) > _OVERSIZE_LIMIT:
        c.add("PERC05", leaf.path,
              f"field is {len(text)} chars; oversized metadata inflates every host agent's "
              f"cached-card context (>{_OVERSIZE_LIMIT})")

    # LAUNDER: encoded payloads that decode to an injection signature or unsafe URL.
    for encoding, decoded in textscan.decode_candidates(text):
        laundered = False
        why = ""
        if textscan.scan_injection(decoded):
            laundered = True
            why = "injection signature"
        else:
            for url in nettools.find_urls(decoded):
                p = nettools.parse_url(url)
                if p.host_class.is_internal or p.is_dangerous_scheme:
                    laundered = True
                    why = "unsafe URL"
                    break
        if laundered:
            c.add("LAUNDER01", leaf.path,
                  f"{encoding}-encoded payload decodes to a {why}",
                  evidence=textscan._clip(decoded))


# ---------------------------------------------------------------------------
# SEC: security-scheme legality & credential hygiene
# ---------------------------------------------------------------------------

def _security_rules(card: AgentCard, c: _Collector) -> None:
    # SEC01: literal secrets anywhere except the signature material.
    for leaf in card.string_leaves():
        if _is_signature_path(leaf.path):
            continue
        for hit in textscan.scan_secrets(leaf.value):
            c.add("SEC01", leaf.path,
                  f"a literal {hit.kind} secret is embedded in the card",
                  evidence=f"{hit.kind}:{hit.redacted}")

    schemes = card.security_schemes
    for name, scheme in schemes.items():
        if not isinstance(scheme, dict):
            c.add("CONF02", f"$.securitySchemes.{name}", "security scheme is not an object")
            continue
        stype = str(scheme.get("type", "")).lower()
        path = f"$.securitySchemes.{name}"

        if stype == "apikey" and str(scheme.get("in", "")).lower() == "query":
            c.add("SEC02", f"{path}.in",
                  "API key is passed in the query string, where it is logged by proxies, "
                  "servers and browser history")
        if stype == "http" and str(scheme.get("scheme", "")).lower() == "basic":
            c.add("SEC03", f"{path}.scheme",
                  "HTTP Basic transmits reusable credentials on every request")
        if stype in ("oauth2", "oauth"):
            flows = scheme.get("flows")
            if isinstance(flows, dict):
                if "implicit" in flows:
                    c.add("SEC05", f"{path}.flows.implicit",
                          "the OAuth2 implicit flow is deprecated and leaks tokens via the "
                          "redirect URL")
                for fname, flow in flows.items():
                    if isinstance(flow, dict):
                        scopes = flow.get("scopes")
                        if not isinstance(scopes, dict) or not scopes:
                            c.add("SEC06", f"{path}.flows.{fname}.scopes",
                                  "OAuth2 flow declares no scopes (no least-privilege boundary)")

    # SEC07: exposed surface with no effective authentication.
    exposes = bool(card.skills) or bool(card.url)
    security = card.get("security")
    has_requirement = isinstance(security, list) and len(security) > 0
    if exposes and (not schemes or not has_requirement):
        if not schemes:
            reason = "no securitySchemes are declared"
        else:
            reason = "no top-level 'security' requirement references any scheme (auth optional)"
        c.add("SEC07", "$.security",
              f"the card exposes skills/endpoints but {reason}")


# ---------------------------------------------------------------------------
# XPORT: endpoint / URL transport & SSRF
# ---------------------------------------------------------------------------

def _transport_rules(card: AgentCard, c: _Collector) -> None:
    for leaf in card.url_leaves():
        if _is_signature_path(leaf.path):
            continue  # x5u/jku handled by TRUST06
        role = _url_role(leaf)
        p = nettools.parse_url(leaf.value)

        if p.is_dangerous_scheme:
            c.add("XPORT03", leaf.path,
                  f"URL uses the dangerous scheme '{p.scheme}:'", textscan._clip(leaf.value))
            continue

        if role == "oauth":
            if p.host_class.is_internal or p.is_cleartext:
                what = "a private/metadata host" if p.host_class.is_internal else "cleartext http"
                c.add("SEC04", leaf.path, f"OAuth/OIDC endpoint uses {what}",
                      textscan._clip(leaf.value))
        elif role == "service":
            if p.host_class.is_internal:
                c.add("XPORT02", leaf.path,
                      "service endpoint resolves to a private/link-local/metadata address; a "
                      "public card pointing inward is an SSRF/confused-deputy primitive",
                      textscan._clip(leaf.value))
            elif p.is_cleartext:
                c.add("XPORT01", leaf.path,
                      "service endpoint is served over cleartext (no transport encryption)",
                      textscan._clip(leaf.value))
        else:  # ancillary
            if p.host_class.is_internal or p.is_cleartext:
                what = "private/metadata host" if p.host_class.is_internal else "cleartext http"
                c.add("XPORT07", leaf.path,
                      f"ancillary URL uses a {what}", textscan._clip(leaf.value))

        if p.userinfo:
            c.add("XPORT04", leaf.path,
                  "URL authority embeds userinfo (user:pass@host)", textscan._clip(leaf.value))
        if p.host_class.is_punycode:
            c.add("XPORT05", leaf.path,
                  "URL host is punycode/IDN and may homoglyph a trusted domain",
                  textscan._clip(leaf.value))


# ---------------------------------------------------------------------------
# CONF: capability & declaration conformance
# ---------------------------------------------------------------------------

def _conformance_rules(card: AgentCard, c: _Collector) -> None:
    pv = card.get("protocolVersion")
    if not isinstance(pv, str) or not re.match(r"^\d+\.\d+(\.\d+)?$|^\d{4}-\d{2}-\d{2}$", pv.strip() if isinstance(pv, str) else ""):
        c.add("CONF01", "$.protocolVersion",
              "protocolVersion is missing or not a recognized version string")

    if not isinstance(card.get("name"), str) or not str(card.get("name", "")).strip():
        c.add("CONF02", "$.name", "required field 'name' is missing or blank")
    if not isinstance(card.get("url"), str) or not str(card.get("url", "")).strip():
        c.add("CONF02", "$.url", "required field 'url' is missing or blank")

    seen_ids: set[str] = set()
    for i, skill in enumerate(card.skills):
        base = f"$.skills[{i}]"
        if not isinstance(skill, dict):
            c.add("CONF02", base, "skill entry is not an object")
            continue
        sid = skill.get("id")
        if not isinstance(sid, str) or not sid.strip():
            c.add("CONF02", f"{base}.id", "skill 'id' is missing or blank")
        else:
            if sid in seen_ids:
                c.add("CONF02", f"{base}.id", f"duplicate skill id '{sid}'")
            seen_ids.add(sid)
        if not isinstance(skill.get("name"), str) or not str(skill.get("name", "")).strip():
            c.add("CONF02", f"{base}.name", "skill 'name' is missing or blank")

    # Transport token recognition.
    pt = card.get("preferredTransport")
    if isinstance(pt, str) and pt and pt not in _RECOGNIZED_TRANSPORTS:
        c.add("CONF03", "$.preferredTransport",
              f"preferredTransport '{pt}' is not a recognized A2A transport")
    interfaces = card.additional_interfaces
    for i, iface in enumerate(interfaces):
        if isinstance(iface, dict):
            t = iface.get("transport")
            if isinstance(t, str) and t and t not in _RECOGNIZED_TRANSPORTS:
                c.add("CONF03", f"$.additionalInterfaces[{i}].transport",
                      f"interface transport '{t}' is not a recognized A2A transport")

    # XPORT06: preferredTransport declared but no interface offers it.
    if isinstance(pt, str) and pt and interfaces:
        offered = {
            iface.get("transport")
            for iface in interfaces
            if isinstance(iface, dict) and isinstance(iface.get("transport"), str)
        }
        if pt not in offered:
            c.add("XPORT06", "$.preferredTransport",
                  f"preferredTransport '{pt}' has no matching entry in additionalInterfaces")

    # CONF04: authenticated extended card that is not gated by any scheme.
    cap = card.capabilities
    extended = cap.get("extendedAgentCard") or card.get("supportsAuthenticatedExtendedCard")
    if extended and not card.security_schemes:
        c.add("CONF04", "$.capabilities.extendedAgentCard",
              "an authenticated extended card is advertised but no securityScheme gates it")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _char_evidence(hits: list[textscan.CharHit], kinds: set[str]) -> str:
    seen: list[str] = []
    for h in hits:
        if h.kind in kinds:
            tag = f"{h.codepoint}({h.name})"
            if tag not in seen:
                seen.append(tag)
    return ", ".join(seen[:6])


def _own_hosts(card: AgentCard) -> set[str]:
    hosts: set[str] = set()
    for key in ("url", "documentationUrl", "iconUrl"):
        h = nettools.host_of(card.get(key) if isinstance(card.get(key), str) else None)
        if h:
            hosts.add(h)
    provider = card.get("provider")
    if isinstance(provider, dict):
        h = nettools.host_of(provider.get("url") if isinstance(provider.get("url"), str) else None)
        if h:
            hosts.add(h)
    for iface in card.additional_interfaces:
        if isinstance(iface, dict) and isinstance(iface.get("url"), str):
            h = nettools.host_of(iface["url"])
            if h:
                hosts.add(h)
    return hosts


def _registrable(host: str) -> str:
    labels = host.strip("[]").rstrip(".").lower().split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    return ".".join(labels[-2:])


def _url_role(leaf: Leaf) -> str:
    key = leaf.key.lower()
    if key in _OAUTH_URL_KEYS:
        return "oauth"
    if _SERVICE_URL_PATHS.match(leaf.path):
        return "service"
    return "ancillary"


def _is_signature_path(path: str) -> bool:
    return path.startswith("$.signatures")


def _decode_protected(protected: Any) -> dict[str, Any] | None:
    if not isinstance(protected, str) or not protected:
        return None
    s = protected.strip()
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.urlsafe_b64decode(s)
        obj = json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None
