"""Unit tests for deterministic offline URL feature extraction."""

import math

from app.services.feature_extractor import (
    FEATURE_NAMES,
    explain_features,
    extract_feature_vector,
    extract_features,
    extract_features_with_context,
    levenshtein_distance,
    shannon_entropy,
)


def test_feature_vector_matches_feature_names_order() -> None:
    url = "https://example.com/docs/getting-started"
    feats = extract_features(url)
    vec = extract_feature_vector(url)
    assert list(feats.keys()) == FEATURE_NAMES
    assert len(vec) == len(FEATURE_NAMES)
    assert all(math.isfinite(v) for v in vec)


def test_entropy_and_levenshtein_calculations() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert math.isclose(shannon_entropy("ab"), 1.0, rel_tol=1e-6)
    assert levenshtein_distance("paypal", "paypal") == 0
    assert levenshtein_distance("paypal", "paypa1") == 1
    assert levenshtein_distance("google", "g00gle") == 2


def test_extracts_structural_and_suspicious_features() -> None:
    url = "https://secure-paypa1-login.example.xyz/account/verify?id=1&step=2"
    feats, parsed, brand = extract_features_with_context(url)

    assert feats["url_length"] == float(len(url))
    assert feats["hostname_length"] == float(len("secure-paypa1-login.example.xyz"))
    assert feats["path_depth"] == 2.0
    assert feats["query_param_count"] == 2.0
    assert feats["subdomain_count"] == 1.0
    assert feats["has_https"] == 1.0
    assert feats["has_http"] == 0.0
    assert feats["has_ip"] == 0.0
    assert feats["tld_is_suspicious"] == 1.0
    assert feats["suspicious_token_count"] >= 3.0  # secure, login, account, verify
    assert feats["brand_similarity_risk"] == 1.0
    assert brand == "paypal"

    reasons = explain_features(feats, parsed, brand)
    assert any("paypal" in r.lower() for r in reasons)
    assert any("suspicious" in r.lower() for r in reasons)


def test_canonical_brand_domain_not_flagged_as_lookalike() -> None:
    feats = extract_features("https://www.paypal.com/signin")
    assert feats["brand_similarity_risk"] == 0.0
    assert feats["brand_exact_in_subdomain"] == 0.0
    assert feats["tld_is_common_legit"] == 1.0


def test_brand_in_subdomain_flagged() -> None:
    feats, parsed, brand = extract_features_with_context("https://paypal.verify.example.com/auth")
    assert feats["brand_exact_in_subdomain"] == 1.0
    assert feats["brand_similarity_risk"] == 1.0
    assert brand == "paypal"
    reasons = explain_features(feats, parsed, brand)
    assert any("paypal" in r.lower() for r in reasons)


def test_unicode_homoglyph_brand_lookalike_flagged() -> None:
    # Cyrillic 'а' instead of Latin 'a'
    feats = extract_features("https://p\u0430ypal.com/login")
    assert feats["has_non_ascii"] == 1.0
    assert feats["has_punycode"] == 1.0
    assert feats["brand_similarity_risk"] == 1.0


def test_clean_url_produces_benign_explanation() -> None:
    feats, parsed, brand = extract_features_with_context("https://example.com")
    assert feats["has_ip"] == 0.0
    assert feats["brand_similarity_risk"] == 0.0
    assert feats["suspicious_token_count"] == 0.0
    reasons = explain_features(feats, parsed, brand)
    assert reasons == ["No suspicious lexical, structural, or brand-lookalike patterns detected"]
