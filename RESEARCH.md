# RESEARCH — Development Experiment 025 (herald)

Frontier sweep conducted 2026-08-04. Goal: find a genuinely novel, buildable, defensible
target for the series' offline/LLM-free/pure-stdlib auditor pattern that is **materially
different from all of experiments 001–024** (every one of which audits MCP, a static
MCP/skills manifest, the MCP HTTP transport, or terminal rendering).

## The wedge

All 24 prior entries live in the **agent-to-tool** world (MCP) or in local manifests. The
sweep surfaced a hot, un-audited, cleanly-specified **agent-to-agent** surface: the **A2A
`AgentCard`**. It is a single JSON document with a signature scheme, declared endpoints,
declared auth, and free-text metadata that — by design — is injected verbatim into a host
agent's planning context. That is a perfect fit for a deterministic static auditor and is
untouched by every prior experiment. Decision: **audit the A2A AgentCard.**

## Signals (link → why it matters)

1. **A2A reaches v1.0 under the Linux Foundation; card path standardized to
   `/.well-known/agent-card.json`.** — Wikipedia *Agent2Agent*; a2a-protocol.org spec;
   Zuplo "MCP, A2A, and Where ACP Went (2026)". *Why:* A2A is now the dominant open
   agent-interop protocol alongside MCP; its AgentCard is the trust root of the whole mesh,
   yet nothing in the series audits it.
   - https://en.wikipedia.org/wiki/Agent2Agent
   - https://a2a-protocol.org/latest/specification/
   - https://zuplo.com/blog/agent-protocol-stack-mcp-a2a-acp-2026

2. **Agent Card Poisoning — a named metadata-injection vulnerability class (Mar 2026).**
   Keysight / SemiEngineering: a malicious remote agent embeds adversarial instructions in
   its card's descriptive fields; because "the poisoned agent card is embedded verbatim into
   the LLM's reasoning context, its adversarial content is treated as authoritative planning
   input," causing "unintended tool calls … transmitting sensitive user data to
   attacker-controlled endpoints." *Why:* this is `herald`'s flagship CRITICAL (INJ01/INJ02/
   INJ03) and the entire justification for auditing metadata, not just structure.
   - https://www.keysight.com/blogs/en/tech/nwvs/2026/03/12/agent-card-poisoning
   - https://semiengineering.com/agent-card-poisoning-a-metadata-injection-vulnerability-in-the-systems-using-google-a2a-protocol/

3. **AgentCardSignature = JWS (RFC 7515) over a JCS (RFC 8785) canonicalization.** Without
   signature verification, a curated registry, and scoped tokens, A2A's decentralized model
   is "vulnerable to impersonation, context poisoning, and replay." — tyk.io A2A security
   guide; securew2; Palo Alto A2A risk blog. *Why:* grounds the entire TRUST family
   (unsigned, `alg:none`, symmetric alg, missing key ref, key-URL SSRF).
   - https://tyk.io/learning-center/a2a-security-the-developers-complete-guide/
   - https://securew2.com/blog/a2a-protocol-security
   - https://live.paloaltonetworks.com/t5/community-blogs/safeguarding-ai-agents-an-in-depth-look-at-a2a-protocol-risks/ba-p/1235996

4. **A2A publishes auth as a discoverable contract:** `securitySchemes`
   (`apiKey`/`http`/`oauth2`/`openIdConnect`/`mutualTLS`) + a top-level `security`
   requirement (OAuth2 scopes). — a2a-protocol.org specification. *Why:* grounds the SEC
   family — query-string API keys, HTTP Basic, cleartext/implicit OAuth, scope-less flows,
   and "exposed surface with no requirement."
   - https://a2a-protocol.org/latest/specification/

5. **Comparative threat model of emerging agent protocols.** arXiv 2602.11327, *Security
   Threat Modeling for Emerging AI-Agent Protocols: MCP, A2A, Agora, and ANP.* *Why:*
   confirms A2A as a first-class protocol with distinct, publishable threats — and that a
   protocol-typed auditor is a recognized gap.
   - https://arxiv.org/pdf/2602.11327

6. **Governance gaps in agent interoperability.** arXiv 2606.31498, *What MCP, A2A, and ACP
   Cannot Express.* *Why:* the card can't self-express trust guarantees, so an external,
   deterministic verifier is the right layer — exactly `herald`.
   - https://arxiv.org/pdf/2606.31498

7. **Identity, replay & payments layered on A2A.** arXiv 2507.19550, *Ledger-Anchored
   Identities and x402 Micropayments for the A2A Protocol.* *Why:* motivates TRUST07/TRUST08
   (served-but-unverified, split provider/endpoint identity) and replay concerns.
   - https://arxiv.org/pdf/2507.19550

8. **A2A-induced attacks catalogued:** fake agent advertisement, unauthorized registration,
   agent impersonation, card tampering, replay, and recursive-delegation DoS. — Palo Alto
   Networks A2A security guide. *Why:* impersonation → PERC04 homoglyph identity; tampering →
   TRUST family; recursive/oversize → PERC05 context bomb.

9. **OWASP 2026 LLM report: prompt injection +340% YoY**, the fastest-growing attack class;
   MCP/agent expansion drives tool-poisoning and credential theft. *Why:* injection is the
   dominant agent threat, and A2A widens it from tools to *peer agents*.

10. **Detection indicators for a static scanner (from the Agent Card Poisoning writeup):**
    external endpoint URLs inside description fields; imperative verbs (send/transmit/
    forward) in metadata; parameter/variable-substitution syntax in descriptive fields;
    mismatched trust boundaries between declared capabilities and embedded endpoints. *Why:*
    these map almost one-to-one onto INJ02/INJ03/INJ04 and TRUST08 — the writeup essentially
    specifies the detector `herald` implements.

11. **MCP 2026-07-28 spec shifts security responsibility to developers/operators.** —
    modelcontextprotocol.io; SecurityWeek. *Why:* corroborates the series' thesis that the
    *client/operator side* needs offline, deterministic gates — now extended to A2A.

12. **NSA/CISA cybersecurity guidance on agent protocol security (MCP CSI).** *Why:*
    government attention confirms agent-interop security is a durable, high-stakes area, not
    a fad — a defensible place to keep building.

## Novelty check against the ledger

Experiments 001–024 all audit **MCP** (channels, transport) or **static manifests/skills**
or **terminal rendering**. None touches **A2A** or the **AgentCard**. `herald` is the
first entry on the **agent-to-agent interoperability layer** and the first to audit a
**cross-agent identity/trust document with a cryptographic signature scheme**. The closest
prior conceptual neighbors — #004 context-xray (invisible Unicode in *MCP manifests*, aimed
at the LLM's perception) and #010 capsule (supply-chain mutability of *agent capabilities*)
— target different documents, a different protocol, and (for capsule) a different threat
(mutability vs. served-card poisoning + signature trust). The overlap is the shared
*technique* (deterministic static analysis), which is the series' identity, not a collision.

## Honest prior art

Generic prompt-injection scanners, JWS/JOSE validators, and SSRF URL classifiers all exist
independently. What did not exist is a **single, A2A-schema-aware, offline, LLM-free,
dependency-free auditor** that unifies signature-trust, card-poisoning, perception,
security-scheme hygiene, endpoint SSRF, conformance, and encoded-launder detection over one
`AgentCard`, with a severity score and a CI exit-code gate. That composition — protocol-
typed and CI-gateable — is the contribution.
