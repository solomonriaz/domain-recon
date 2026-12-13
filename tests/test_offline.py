"""Tests that need no network."""

from recon import lookalike, phish


def test_generator_covers_each_technique_and_skips_the_original():
    cands = lookalike.generate("paypal.com")
    kinds = set(cands.values())
    assert {"omission", "transposition", "homoglyph", "tld swap", "brand + keyword"} <= kinds
    assert "paypal.com" not in cands
    assert "paypa1.com" in cands and "paypal.net" in cands and "paypal-login.com" in cands


def test_two_part_suffix_kept_together():
    assert lookalike.split("example.co.uk") == ("example", "co.uk")
    assert all(c.endswith(".co.uk") for c, k in lookalike.generate("bbc.co.uk").items() if k != "tld swap")


def test_phishing_score_matches_the_published_model():
    # Values measured with phishing-url-edge's own scorer.
    assert abs(phish.score("paypal-secure-verify-account.xyz") - 0.99999) < 1e-3
    assert phish.score("paypal.com") < 0.5
