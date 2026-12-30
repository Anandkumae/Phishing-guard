"""Offline, pure-lexical URL parser and ML feature extractor.

Security guarantee:
- This module NEVER performs DNS lookups, HTTP requests, or any network I/O.
- It must never visit or probe candidate phishing URLs.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlsplit

# Ordered feature list shared as the single source of truth between training & serving.
FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "path_depth",
    "query_length",
    "query_param_count",
    "subdomain_count",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "digit_ratio",
    "has_https",
    "has_http",
    "has_ip",
    "has_at_symbol",
    "has_double_slash_in_path",
    "has_port",
    "non_standard_port",
    "url_entropy",
    "hostname_entropy",
    "suspicious_token_count",
    "special_char_count",
    "has_punycode",
    "has_non_ascii",
    "tld_length",
    "tld_is_suspicious",
    "tld_is_common_legit",
    "is_url_shortener",
    "brand_exact_in_subdomain",
    "brand_min_edit_distance",
    "brand_max_similarity",
    "brand_similarity_risk",
    "longest_token_length",
    "has_prefix_suffix_hyphen_in_domain",
]

MAX_PARSE_LENGTH = 8192

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_HEX_IP_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_DECIMAL_IP_RE = re.compile(r"^\d{8,10}$")

# Common multi-part public suffixes to avoid external PSL network fetches.
_MULTI_PART_TLDS = frozenset(
    {
        "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk", "me.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.in", "net.in", "org.in", "gov.in", "ac.in", "gen.in",
        "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
        "com.br", "net.br", "org.br", "gov.br",
        "co.nz", "net.nz", "org.nz", "gov.nz",
        "co.za", "org.za", "gov.za",
        "com.mx", "org.mx", "gob.mx",
        "com.sg", "com.hk", "com.tw", "com.cn", "com.tr", "com.ar",
        "co.kr", "co.id", "co.th", "co.il", "eu.org", "github.io",
    }
)

_SUSPICIOUS_TLDS = frozenset(
    {
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov",
        "loan", "work", "support", "buzz", "club", "icu", "cam", "cfd",
        "rest", "fit", "gdn", "kim", "men", "mom", "monster", "quest",
        "sbs", "shop", "site", "space", "vip", "wang", "win", "xin",
        "link", "live", "online", "party", "pro", "racing", "review",
        "stream", "trade", "webcam", "pw", "cc", "ru", "su", "cn",
    }
)

_COMMON_LEGIT_TLDS = frozenset({"com", "org", "net", "edu", "gov", "io", "dev"})

_URL_SHORTENERS = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "adf.ly", "bl.ink", "lnkd.in", "rebrand.ly", "shorturl.at",
        "cutt.ly", "rb.gy", "tiny.cc", "t.ly", "v.gd", "soo.gd",
    }
)

_SUSPICIOUS_TOKENS = frozenset(
    {
        "login", "logon", "signin", "sign-in", "verify", "verification",
        "secure", "security", "account", "update", "confirm", "confirmation",
        "bank", "banking", "password", "passwd", "credential", "wallet",
        "suspend", "suspended", "alert", "unlock", "billing", "invoice",
        "refund", "recover", "recovery", "authenticate", "auth", "oauth",
        "webscr", "ebayisapi", "cmd", "urgent", "expire", "expired",
        "support", "helpdesk", "kyc", "otp", "token", "ssn", "validate",
        "bonus", "claim", "free", "prize", "gift", "locked", "reset",
    }
)

# Commonly impersonated brands and their canonical second-level labels.
_TARGET_BRANDS: Tuple[str, ...] = (
    "paypal", "google", "microsoft", "apple", "amazon", "facebook",
    "instagram", "netflix", "linkedin", "github", "dropbox", "chase",
    "wellsfargo", "bankofamerica", "citibank", "hsbc", "adobe", "spotify",
    "yahoo", "outlook", "office", "onedrive", "icloud", "steam", "discord",
    "coinbase", "binance", "metamask", "whatsapp", "telegram", "stripe",
    "dhl", "fedex", "usps", "ups", "ebay", "walmart", "netflix", "xfinity",
    "att", "verizon", "shopify", "slack", "zoom", "salesforce", "oracle",
)
# Deduplicate while preserving order.
TARGET_BRANDS: Tuple[str, ...] = tuple(dict.fromkeys(_TARGET_BRANDS))

# Single-character confusable/leetspeak folding for lookalike detection.
_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "6": "g",
        "7": "t",
        "8": "b",
        "9": "g",
        "@": "a",
        "$": "s",
        # Common Cyrillic homoglyphs
        "\u0430": "a",  # Cyrillic a
        "\u0435": "e",  # Cyrillic e
        "\u043e": "o",  # Cyrillic o
        "\u0440": "p",  # Cyrillic p
        "\u0441": "c",  # Cyrillic c
        "\u0443": "y",  # Cyrillic y
        "\u0445": "x",  # Cyrillic x
        "\u0456": "i",  # Cyrillic i
        "\u0455": "s",  # Cyrillic s
        "\u04bb": "h",  # Cyrillic h
        "\u0501": "d",  # Cyrillic d
    }
)

_SPECIAL_CHARS = frozenset("@?&= %-_~!*$#+,;:")


@dataclass(frozen=True)
class ParsedURL:
    """Safely parsed URL components derived strictly offline."""

    raw_url: str
    normalized_url: str
    scheme: str
    explicit_scheme: bool
    hostname: str
    ascii_hostname: str
    port: Optional[int]
    invalid_port: bool
    path: str
    query: str
    fragment: str
    registrable_domain: str
    domain_label: str
    subdomain: str
    tld: str
    has_ip: bool
    has_punycode: bool
    has_non_ascii: bool


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((count / length) * math.log2(count / length) for count in counts.values()),
        6,
    )


@lru_cache(maxsize=65536)
def levenshtein_distance(a: str, b: str) -> int:
    """Compute exact Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a

    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            current.append(
                min(
                    previous[j] + 1,      # deletion
                    current[j - 1] + 1,   # insertion
                    previous[j - 1] + cost,  # substitution
                )
            )
        previous = current
    return previous[-1]


def _normalize_confusables(token: str) -> str:
    """Fold common leetspeak, Cyrillic homoglyphs, and multi-char swaps."""
    folded = token.lower().translate(_LEET_MAP)
    folded = folded.replace("rn", "m").replace("vv", "w")
    return folded


def _is_ip_hostname(hostname: str) -> bool:
    """Detect IPv4, IPv6, decimal-encoded, and hex-encoded IP hostnames."""
    if not hostname:
        return False
    host = hostname.strip("[]").rstrip(".")
    if not host:
        return False
    # Standard IPv4 / IPv6
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Obfuscated single-integer decimal or hex IPv4 representation
    if _DECIMAL_IP_RE.match(host):
        try:
            value = int(host, 10)
            if 0 <= value <= 0xFFFFFFFF:
                return True
        except ValueError:
            pass
    if _HEX_IP_RE.match(host):
        try:
            value = int(host, 16)
            if 0 <= value <= 0xFFFFFFFF:
                return True
        except ValueError:
            pass
    # Dotted hex/octal IPv4 (e.g. 0x7f.0.0.1)
    parts = host.split(".")
    if len(parts) == 4 and all(re.match(r"^(0x[0-9a-f]+|\d+)$", p, re.IGNORECASE) for p in parts):
        return True
    return False


def _split_domain_parts(hostname: str) -> Tuple[str, str, str, str]:
    """Split ASCII hostname into (subdomain, domain_label, tld, registrable_domain)."""
    host = hostname.strip(".").lower()
    if not host or _is_ip_hostname(host):
        return "", host, "", host

    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) == 1:
        return "", labels[0], "", labels[0]

    if len(labels) >= 3:
        candidate_two = f"{labels[-2]}.{labels[-1]}"
        if candidate_two in _MULTI_PART_TLDS:
            tld = candidate_two
            domain_label = labels[-3]
            subdomain = ".".join(labels[:-3])
            registrable = f"{domain_label}.{tld}"
            return subdomain, domain_label, tld, registrable

    tld = labels[-1]
    domain_label = labels[-2]
    subdomain = ".".join(labels[:-2])
    registrable = f"{domain_label}.{tld}"
    return subdomain, domain_label, tld, registrable


def parse_url_safe(raw_url: str) -> ParsedURL:
    """Safely parse and normalize a URL string without raising on malformed inputs.

    Raises ValueError only if input is not a string, is empty/whitespace,
    or contains control characters.
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")

    if len(cleaned) > MAX_PARSE_LENGTH:
        cleaned = cleaned[:MAX_PARSE_LENGTH]

    if _CONTROL_CHAR_RE.search(cleaned):
        raise ValueError("URL contains control characters.")

    has_non_ascii = any(ord(ch) > 127 for ch in cleaned)

    scheme_match = _SCHEME_RE.match(cleaned)
    explicit_scheme = scheme_match is not None
    if explicit_scheme:
        parse_target = cleaned
    else:
        # Handle protocol-relative URLs like //example.com/path
        if cleaned.startswith("//"):
            parse_target = f"http:{cleaned}"
        else:
            parse_target = f"http://{cleaned}"

    try:
        parts = urlsplit(parse_target)
    except ValueError:
        # e.g., malformed IPv6 brackets like http://[invalid
        fallback_host = parse_target.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
        fallback_host = fallback_host.split("@")[-1].strip().lower()
        return ParsedURL(
            raw_url=raw_url,
            normalized_url=cleaned.lower(),
            scheme=scheme_match.group(1).lower() if scheme_match else "",
            explicit_scheme=explicit_scheme,
            hostname=fallback_host,
            ascii_hostname=fallback_host,
            port=None,
            invalid_port=True,
            path="",
            query="",
            fragment="",
            registrable_domain=fallback_host,
            domain_label=fallback_host,
            subdomain="",
            tld="",
            has_ip=False,
            has_punycode="xn--" in fallback_host,
            has_non_ascii=has_non_ascii,
        )

    scheme = parts.scheme.lower() if explicit_scheme else ""
    raw_hostname = (parts.hostname or "").strip().lower().rstrip(".")

    # Safely parse port (urlsplit.port raises ValueError for invalid/out-of-range ports)
    port: Optional[int] = None
    invalid_port = False
    try:
        port = parts.port
    except ValueError:
        invalid_port = True

    # Punycode / IDNA normalization (pure stdlib codec, zero network I/O)
    has_punycode = "xn--" in raw_hostname
    ascii_hostname = raw_hostname
    if raw_hostname and any(ord(ch) > 127 for ch in raw_hostname):
        try:
            ascii_hostname = raw_hostname.encode("idna").decode("ascii").lower()
            if "xn--" in ascii_hostname:
                has_punycode = True
        except (UnicodeError, UnicodeEncodeError):
            ascii_hostname = raw_hostname
    elif raw_hostname.startswith("xn--") or ".xn--" in raw_hostname:
        has_punycode = True

    path = parts.path or ""
    query = parts.query or ""
    fragment = parts.fragment or ""

    has_ip = _is_ip_hostname(raw_hostname) or _is_ip_hostname(ascii_hostname)
    subdomain, domain_label, tld, registrable = _split_domain_parts(ascii_hostname or raw_hostname)

    # Build canonical normalized URL (strip fragment; lowercase scheme & host).
    norm_scheme = f"{scheme}://" if scheme else ""
    netloc = ascii_hostname
    if port is not None:
        is_default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
        if not is_default:
            netloc = f"{netloc}:{port}"
    normalized_url = f"{norm_scheme}{netloc}{path}"
    if query:
        normalized_url = f"{normalized_url}?{query}"

    return ParsedURL(
        raw_url=raw_url,
        normalized_url=normalized_url,
        scheme=scheme,
        explicit_scheme=explicit_scheme,
        hostname=raw_hostname,
        ascii_hostname=ascii_hostname,
        port=port,
        invalid_port=invalid_port,
        path=path,
        query=query,
        fragment=fragment,
        registrable_domain=registrable,
        domain_label=domain_label,
        subdomain=subdomain,
        tld=tld,
        has_ip=has_ip,
        has_punycode=has_punycode,
        has_non_ascii=has_non_ascii,
    )


def _brand_features(parsed: ParsedURL) -> Tuple[int, int, float, int, Optional[str]]:
    """Compute brand-impersonation and edit-distance lookalike features.

    Returns:
        (exact_in_subdomain, min_edit_distance, max_similarity, risk_flag, matched_brand)
    """
    if not parsed.domain_label or parsed.has_ip:
        return 0, 99, 0.0, 0, None

    # Decode punycode label back to Unicode when possible for homoglyph folding.
    display_domain = parsed.domain_label
    if parsed.domain_label.startswith("xn--"):
        try:
            display_domain = parsed.domain_label.encode("ascii").decode("idna")
        except (UnicodeError, UnicodeDecodeError):
            display_domain = parsed.domain_label

    # Canonical check: exact match against a known brand domain label.
    if parsed.domain_label in TARGET_BRANDS and parsed.tld in _COMMON_LEGIT_TLDS:
        return 0, 0, 1.0, 0, None

    # Check exact brand tokens inside subdomain or hyphen-split domain label.
    sub_and_path_tokens = set(
        t for t in _TOKEN_SPLIT_RE.split(f"{parsed.subdomain} {parsed.path}".lower()) if t
    )
    domain_tokens = [
        _normalize_confusables(t)
        for t in _TOKEN_SPLIT_RE.split(display_domain.lower())
        if len(t) >= 3
    ]
    folded_domain = _normalize_confusables(display_domain)
    folded_sub_tokens = {_normalize_confusables(t) for t in sub_and_path_tokens if len(t) >= 3}

    # Exact brand name appearing in subdomain while registrable domain is NOT that brand.
    exact_in_subdomain = 0
    matched_brand: Optional[str] = None
    sub_labels = [lbl for lbl in _TOKEN_SPLIT_RE.split(parsed.subdomain.lower()) if lbl]
    sub_folded = {_normalize_confusables(lbl) for lbl in sub_labels}
    for brand in TARGET_BRANDS:
        if len(brand) >= 4 and (brand in sub_folded or brand in sub_labels):
            exact_in_subdomain = 1
            matched_brand = brand
            break

    # Compute minimum Levenshtein edit distance & max normalized similarity.
    min_dist = 99
    max_sim = 0.0
    closest_brand: Optional[str] = None

    candidates = [folded_domain] + domain_tokens
    # Compute minimum Levenshtein edit distance & max normalized similarity.
    # Exact length-difference lower bound skips pairs that cannot beat min_dist.
    for candidate in dict.fromkeys(candidates):
        if not candidate:
            continue
        cand_len = len(candidate)
        for brand in TARGET_BRANDS:
            # Skip ultra-short brands unless exact token match to limit false positives.
            if len(brand) < 4 and candidate != brand:
                continue
            if abs(cand_len - len(brand)) > min_dist:
                continue
            dist = levenshtein_distance(candidate, brand)
            denom = cand_len if cand_len >= len(brand) else len(brand)
            sim = 1.0 - (dist / denom) if denom else 0.0
            if dist < min_dist or (dist == min_dist and sim > max_sim):
                min_dist = dist
                max_sim = sim
                closest_brand = brand

    # Flag brand similarity risk if:
    # 1) Brand appears inside subdomain of a non-canonical host, OR
    # 2) Domain label is a close lookalike (edit distance 1-2 & similarity >= 0.78), OR
    # 3) Domain label contains a known brand as a compound token (e.g. paypal-login.com), OR
    # 4) Folded domain equals a brand on a suspicious/uncommon TLD (e.g. paypa1.xyz).
    compound_brand_hit = any(
        len(brand) >= 5 and brand in folded_domain and parsed.domain_label != brand
        for brand in TARGET_BRANDS
    )
    homoglyph_exact = any(
        folded_domain == brand and (parsed.domain_label != brand or parsed.tld not in _COMMON_LEGIT_TLDS)
        for brand in TARGET_BRANDS
    )
    close_typosquat = (
        closest_brand is not None
        and len(closest_brand) >= 5
        and 1 <= min_dist <= 2
        and max_sim >= 0.78
    )

    risk_flag = 1 if (exact_in_subdomain or compound_brand_hit or homoglyph_exact or close_typosquat) else 0
    if risk_flag and matched_brand is None:
        matched_brand = closest_brand

    # Fallback check for exact brand mention in folded sub/path tokens with suspicious brand hit.
    if not exact_in_subdomain and matched_brand is None:
        for brand in TARGET_BRANDS:
            if len(brand) >= 5 and brand in folded_sub_tokens:
                matched_brand = brand
                break

    return exact_in_subdomain, int(min_dist), round(float(max_sim), 6), risk_flag, matched_brand


def extract_features_with_context(raw_url: str) -> Tuple[Dict[str, float], ParsedURL, Optional[str]]:
    """Extract numerical features, parsed URL metadata, and matched lookalike brand."""
    parsed = parse_url_safe(raw_url)
    url_for_metrics = parsed.raw_url.strip()
    decoded_lower = unquote(url_for_metrics).lower()
    host = parsed.ascii_hostname or parsed.hostname

    # Path features
    path_segments = [seg for seg in parsed.path.split("/") if seg]
    path_depth = len(path_segments)
    path_length = len(parsed.path)

    # Query features
    query_length = len(parsed.query)
    try:
        query_param_count = len(parse_qsl(parsed.query, keep_blank_values=True)) if parsed.query else 0
    except ValueError:
        query_param_count = parsed.query.count("&") + 1 if parsed.query else 0

    # Subdomain count
    subdomain_labels = [lbl for lbl in parsed.subdomain.split(".") if lbl]
    # Treat lone 'www' as non-risky? Keep raw count consistent with specification.
    subdomain_count = len(subdomain_labels)

    # Character counts
    url_length = len(url_for_metrics)
    hostname_length = len(host)
    dot_count = url_for_metrics.count(".")
    hyphen_count = host.count("-")
    digit_count = sum(ch.isdigit() for ch in url_for_metrics)
    digit_ratio = round(digit_count / url_length, 6) if url_length else 0.0
    special_char_count = sum(ch in _SPECIAL_CHARS for ch in url_for_metrics)

    # Scheme / transport features
    has_https = 1 if parsed.scheme == "https" else 0
    has_http = 1 if parsed.scheme == "http" else 0

    # Structural anomaly features
    has_ip = 1 if parsed.has_ip else 0
    has_at_symbol = 1 if "@" in url_for_metrics else 0
    has_double_slash_in_path = 1 if "//" in parsed.path else 0
    has_port = 1 if (parsed.port is not None or parsed.invalid_port) else 0
    non_standard_port = 1 if (
        parsed.invalid_port or (parsed.port is not None and parsed.port not in (80, 443))
    ) else 0

    # Entropy
    url_entropy = shannon_entropy(url_for_metrics)
    hostname_entropy = shannon_entropy(host)

    # Suspicious tokens across host, path, and query (avoid double-counting exact scheme)
    token_source = f"{host} {unquote(parsed.path)} {unquote(parsed.query)}".lower()
    raw_tokens = [tok for tok in _TOKEN_SPLIT_RE.split(token_source) if tok]
    suspicious_token_count = sum(1 for tok in raw_tokens if tok in _SUSPICIOUS_TOKENS)
    longest_token_length = max((len(tok) for tok in raw_tokens), default=0)

    # TLD features
    tld_lower = parsed.tld.lower()
    base_tld = tld_lower.split(".")[-1] if tld_lower else ""
    tld_length = len(base_tld)
    tld_is_suspicious = 1 if (base_tld in _SUSPICIOUS_TLDS or tld_lower in _SUSPICIOUS_TLDS) else 0
    tld_is_common_legit = 1 if (base_tld in _COMMON_LEGIT_TLDS) else 0

    # URL shortener
    is_url_shortener = 1 if parsed.registrable_domain in _URL_SHORTENERS else 0

    # Domain hyphen pattern
    has_prefix_suffix_hyphen = 1 if "-" in parsed.domain_label else 0

    # Brand impersonation & edit distance
    (
        brand_exact_in_subdomain,
        brand_min_edit_distance,
        brand_max_similarity,
        brand_similarity_risk,
        matched_brand,
    ) = _brand_features(parsed)

    features: Dict[str, float] = {
        "url_length": float(url_length),
        "hostname_length": float(hostname_length),
        "path_length": float(path_length),
        "path_depth": float(path_depth),
        "query_length": float(query_length),
        "query_param_count": float(query_param_count),
        "subdomain_count": float(subdomain_count),
        "dot_count": float(dot_count),
        "hyphen_count": float(hyphen_count),
        "digit_count": float(digit_count),
        "digit_ratio": float(digit_ratio),
        "has_https": float(has_https),
        "has_http": float(has_http),
        "has_ip": float(has_ip),
        "has_at_symbol": float(has_at_symbol),
        "has_double_slash_in_path": float(has_double_slash_in_path),
        "has_port": float(has_port),
        "non_standard_port": float(non_standard_port),
        "url_entropy": float(url_entropy),
        "hostname_entropy": float(hostname_entropy),
        "suspicious_token_count": float(suspicious_token_count),
        "special_char_count": float(special_char_count),
        "has_punycode": float(1 if parsed.has_punycode else 0),
        "has_non_ascii": float(1 if parsed.has_non_ascii else 0),
        "tld_length": float(tld_length),
        "tld_is_suspicious": float(tld_is_suspicious),
        "tld_is_common_legit": float(tld_is_common_legit),
        "is_url_shortener": float(is_url_shortener),
        "brand_exact_in_subdomain": float(brand_exact_in_subdomain),
        "brand_min_edit_distance": float(brand_min_edit_distance),
        "brand_max_similarity": float(brand_max_similarity),
        "brand_similarity_risk": float(brand_similarity_risk),
        "longest_token_length": float(longest_token_length),
        "has_prefix_suffix_hyphen_in_domain": float(has_prefix_suffix_hyphen),
    }

    # Ensure no NaN/Inf values ever leak into ML pipelines.
    for key in FEATURE_NAMES:
        val = features[key]
        if not math.isfinite(val):
            features[key] = 0.0

    # Unused reference check kept explicit: decoded_lower reserved for future path heuristics.
    _ = decoded_lower

    return features, parsed, matched_brand


def extract_features(raw_url: str) -> Dict[str, float]:
    """Return ordered dictionary of numerical features for a single URL."""
    features, _, _ = extract_features_with_context(raw_url)
    return features


def extract_feature_vector(raw_url: str) -> List[float]:
    """Return ordered feature vector aligned strictly with FEATURE_NAMES."""
    features = extract_features(raw_url)
    return [features[name] for name in FEATURE_NAMES]


def explain_features(
    features: Dict[str, float],
    parsed: ParsedURL,
    matched_brand: Optional[str] = None,
) -> List[str]:
    """Generate grounded human-readable reasons from actual extracted feature values."""
    reasons: List[str] = []

    if features["has_ip"] >= 1:
        reasons.append("Uses a raw or obfuscated IP address instead of a domain name")
    if features["has_at_symbol"] >= 1:
        reasons.append("Contains '@' symbol which can obscure the true destination host")
    if features["has_punycode"] >= 1:
        reasons.append("Uses punycode (xn--) internationalised domain encoding")
    if features["has_non_ascii"] >= 1:
        reasons.append("Contains non-ASCII characters that may indicate a homograph attack")
    if features["brand_similarity_risk"] >= 1:
        if matched_brand:
            reasons.append(f"Domain or subdomain closely resembles known brand '{matched_brand}'")
        else:
            reasons.append("Domain or subdomain resembles a commonly impersonated brand")
    if features["suspicious_token_count"] >= 2:
        reasons.append(f"Contains {int(features['suspicious_token_count'])} suspicious phishing-related keywords")
    elif features["suspicious_token_count"] == 1:
        reasons.append("Contains a credential or account-related keyword")
    if features["tld_is_suspicious"] >= 1:
        reasons.append(f"Uses a frequently abused top-level domain (.{parsed.tld})")
    if features["subdomain_count"] >= 3:
        reasons.append(f"Contains excessive subdomains ({int(features['subdomain_count'])})")
    if features["url_length"] >= 75:
        reasons.append(f"URL is unusually long ({int(features['url_length'])} characters)")
    if features["has_double_slash_in_path"] >= 1:
        reasons.append("Contains extra '//' sequence in URL path")
    if features["non_standard_port"] >= 1:
        reasons.append("Specifies a non-standard or invalid network port")
    if features["is_url_shortener"] >= 1:
        reasons.append("Uses a URL shortening service that masks the final destination")
    if features["url_entropy"] >= 4.2:
        reasons.append(f"High URL character entropy ({features['url_entropy']:.2f}) suggests randomness")

    if not reasons:
        reasons.append("No suspicious lexical, structural, or brand-lookalike patterns detected")

    return reasons
