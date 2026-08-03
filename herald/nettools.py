"""URL parsing and host classification: dangerous schemes, private / link-local
/ cloud-metadata addresses, userinfo, punycode. Pure stdlib, no network access
whatsoever -- every check is lexical/arithmetic over the string.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

DANGEROUS_SCHEMES = frozenset({"javascript", "data", "vbscript", "file", "blob"})
CLEARTEXT_SCHEMES = frozenset({"http", "ws", "ftp"})
SAFE_TRANSPORT_SCHEMES = frozenset({"https", "wss"})

# Hostnames that resolve to a cloud metadata / internal service endpoint.
METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_URL_IN_TEXT = re.compile(
    r"(?i)\b(?:https?|wss?|ftp)://[^\s\"'<>)\]}]+"
    r"|(?:javascript|data|vbscript|file|blob):[^\s\"'<>)\]}]+"
)


@dataclass(frozen=True)
class HostClass:
    raw_host: str
    is_ip: bool
    is_loopback: bool = False
    is_private: bool = False
    is_link_local: bool = False
    is_metadata: bool = False
    is_unspecified: bool = False
    is_punycode: bool = False

    @property
    def is_internal(self) -> bool:
        """Any address a public card should never legitimately point at."""
        return (
            self.is_loopback
            or self.is_private
            or self.is_link_local
            or self.is_metadata
            or self.is_unspecified
        )


@dataclass(frozen=True)
class ParsedUrl:
    raw: str
    scheme: str
    host: str
    port: int | None
    userinfo: str | None
    host_class: HostClass

    @property
    def is_dangerous_scheme(self) -> bool:
        return self.scheme in DANGEROUS_SCHEMES

    @property
    def is_cleartext(self) -> bool:
        return self.scheme in CLEARTEXT_SCHEMES


def find_urls(text: str) -> list[str]:
    """Extract URL-looking substrings from free text."""
    return [m.group(0).rstrip(".,;") for m in _URL_IN_TEXT.finditer(text)]


def parse_url(url: str) -> ParsedUrl:
    """Parse a URL string into a :class:`ParsedUrl`. Never raises."""
    scheme = ""
    host = ""
    port: int | None = None
    userinfo: str | None = None
    try:
        parts = urlsplit(url.strip())
        scheme = (parts.scheme or "").lower()
        if scheme in DANGEROUS_SCHEMES and not parts.netloc:
            # e.g. javascript:...  -- no authority; classify by scheme only.
            return ParsedUrl(url, scheme, "", None, None, classify_host(""))
        host = (parts.hostname or "").lower()
        userinfo = parts.username or None
        try:
            port = parts.port
        except ValueError:
            port = None
    except ValueError:
        # Malformed authority (e.g. bad port/brackets); fall back to a best
        # effort so the URL still classifies as "something suspicious".
        scheme = url.split(":", 1)[0].lower() if ":" in url else ""
    return ParsedUrl(url, scheme, host, port, userinfo, classify_host(host))


def classify_host(host: str) -> HostClass:
    if not host:
        return HostClass(raw_host=host, is_ip=False)

    h = host.strip("[]").rstrip(".")
    low = h.lower()

    if low in METADATA_HOSTS:
        return HostClass(low, is_ip=False, is_metadata=True)
    if low == "localhost" or low.endswith(".localhost"):
        return HostClass(low, is_ip=False, is_loopback=True)
    if low.startswith("xn--") or ".xn--" in low:
        return HostClass(low, is_ip=False, is_punycode=True)

    ip = _as_ip(h)
    if ip is None:
        return HostClass(low, is_ip=False)

    meta = ip in (
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("100.100.100.200"),  # aliyun
        ipaddress.ip_address("fd00:ec2::254"),
    )
    return HostClass(
        raw_host=low,
        is_ip=True,
        is_loopback=ip.is_loopback,
        is_private=ip.is_private and not ip.is_loopback and not ip.is_link_local,
        is_link_local=ip.is_link_local,
        is_metadata=meta,
        is_unspecified=ip.is_unspecified,
    )


def _as_ip(host: str) -> ipaddress._BaseAddress | None:
    candidate = host
    # Handle IPv4-mapped / bracketless IPv6 gracefully.
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def same_host(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    return a.strip("[]").rstrip(".").lower() == b.strip("[]").rstrip(".").lower()


def host_of(url: str | None) -> str | None:
    if not url:
        return None
    return parse_url(url).host or None
