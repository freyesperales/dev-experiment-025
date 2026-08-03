"""Unit tests for URL parsing and host classification."""

from __future__ import annotations

from herald import nettools


def test_https_public_is_clean():
    p = nettools.parse_url("https://api.example.com/a2a")
    assert p.scheme == "https"
    assert not p.host_class.is_internal
    assert not p.is_cleartext
    assert not p.is_dangerous_scheme


def test_cleartext_http():
    assert nettools.parse_url("http://example.com").is_cleartext


def test_dangerous_scheme():
    assert nettools.parse_url("javascript:alert(1)").is_dangerous_scheme
    assert nettools.parse_url("data:text/html,x").is_dangerous_scheme


def test_metadata_ip_is_internal():
    assert nettools.parse_url("http://169.254.169.254/").host_class.is_internal


def test_metadata_hostname_is_internal():
    assert nettools.parse_url("http://metadata.google.internal/").host_class.is_metadata


def test_private_ranges():
    for ip in ("10.0.0.5", "192.168.1.1", "172.16.0.9"):
        assert nettools.parse_url(f"https://{ip}/").host_class.is_internal


def test_loopback():
    assert nettools.parse_url("http://127.0.0.1:8080/").host_class.is_loopback
    assert nettools.parse_url("http://localhost/").host_class.is_loopback


def test_userinfo():
    assert nettools.parse_url("https://user:pass@host.example/").userinfo == "user"


def test_punycode():
    assert nettools.parse_url("https://xn--e1afmkfd.example/").host_class.is_punycode


def test_find_urls_in_text():
    urls = nettools.find_urls("see https://a.example/x and http://b.example/y.")
    assert "https://a.example/x" in urls
    assert any(u.startswith("http://b.example") for u in urls)


def test_malformed_url_does_not_raise():
    p = nettools.parse_url("http://[::bad::]:notaport/")
    assert isinstance(p, nettools.ParsedUrl)


def test_host_of():
    assert nettools.host_of("https://sub.example.com/x") == "sub.example.com"
    assert nettools.host_of(None) is None
