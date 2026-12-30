"""Unit tests for safe offline URL parsing and edge cases."""

import pytest

from app.core.security import sanitize_url_input
from app.services.feature_extractor import parse_url_safe


def test_parse_standard_https_url() -> None:
    parsed = parse_url_safe("https://Sub.Example.COM/a/b/c?x=1#section")
    assert parsed.scheme == "https"
    assert parsed.explicit_scheme is True
    assert parsed.hostname == "sub.example.com"
    assert parsed.registrable_domain == "example.com"
    assert parsed.domain_label == "example"
    assert parsed.subdomain == "sub"
    assert parsed.tld == "com"
    assert parsed.path == "/a/b/c"
    assert parsed.query == "x=1"
    assert parsed.fragment == "section"
    assert parsed.normalized_url == "https://sub.example.com/a/b/c?x=1"


def test_parse_multipart_tld() -> None:
    parsed = parse_url_safe("https://login.accounts.example.co.uk/verify")
    assert parsed.registrable_domain == "example.co.uk"
    assert parsed.domain_label == "example"
    assert parsed.subdomain == "login.accounts"
    assert parsed.tld == "co.uk"


def test_parse_missing_scheme_does_not_claim_https_or_http() -> None:
    parsed = parse_url_safe("example.com/login")
    assert parsed.explicit_scheme is False
    assert parsed.scheme == ""
    assert parsed.registrable_domain == "example.com"


def test_parse_protocol_relative_url() -> None:
    parsed = parse_url_safe("//cdn.example.org/app.js")
    assert parsed.explicit_scheme is False
    assert parsed.hostname == "cdn.example.org"
    assert parsed.path == "/app.js"


def test_parse_ipv4_and_ipv6_and_obfuscated_ips() -> None:
    assert parse_url_safe("http://192.168.1.10/login").has_ip is True
    assert parse_url_safe("http://[::1]:8080/admin").has_ip is True
    assert parse_url_safe("http://2130706433/verify").has_ip is True
    assert parse_url_safe("http://0x7f000001/index").has_ip is True
    assert parse_url_safe("https://example.com").has_ip is False


def test_parse_punycode_and_unicode_idn() -> None:
    puny = parse_url_safe("https://xn--pple-43d.com/signin")
    assert puny.has_punycode is True

    # Cyrillic 'а' (U+0430) homoglyph inside domain
    uni = parse_url_safe("https://p\u0430ypal.com/verify")
    assert uni.has_non_ascii is True
    assert uni.has_punycode is True
    assert uni.ascii_hostname.startswith("xn--")


def test_parse_malformed_ports_and_brackets_do_not_crash() -> None:
    bad_port = parse_url_safe("http://example.com:99999/test")
    assert bad_port.invalid_port is True
    assert bad_port.hostname == "example.com"

    alpha_port = parse_url_safe("http://example.com:abc/path")
    assert alpha_port.invalid_port is True

    bad_bracket = parse_url_safe("http://[invalid-ipv6/login")
    assert bad_bracket.invalid_port is True


def test_parse_rejects_empty_and_control_chars() -> None:
    with pytest.raises(ValueError):
        parse_url_safe("")
    with pytest.raises(ValueError):
        parse_url_safe("   ")
    with pytest.raises(ValueError):
        parse_url_safe("https://example.com/\x00evil")
    with pytest.raises(ValueError):
        sanitize_url_input("https://example.com/has space")
    with pytest.raises(ValueError):
        sanitize_url_input("https://example.com/" + "a" * 3000, max_length=2048)


def test_parse_truncates_extremely_long_urls_safely() -> None:
    huge = "https://example.com/" + "x" * 12000
    parsed = parse_url_safe(huge)
    assert parsed.hostname == "example.com"
    assert len(parsed.path) <= 8192
