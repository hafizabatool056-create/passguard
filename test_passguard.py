"""
Unit tests for PassGuard (Weeks 1-3).

Week 3 tests mock every network call (unittest.mock.patch on
requests.get), so the entire suite - including the breach-check tests -
runs correctly with no internet connection, per the Week 3 "done when"
requirement.

Run with:
    pytest -v
"""

import math
from unittest.mock import patch, Mock

import pytest
import requests

from passguard import (
    check_length,
    has_lowercase,
    has_uppercase,
    has_digit,
    has_symbol,
    estimate_entropy,
    has_keyboard_sequence,
    has_repeated_chars,
    has_year_pattern,
    has_common_word,
    detect_patterns,
    score_password,
    load_common_passwords,
    hash_password,
    split_hash,
    check_pwned,
    generate_passphrase,
    load_wordlist,
)


@pytest.fixture
def common_list():
    return load_common_passwords("common.txt")


# ---------------------------------------------------------
# Basic rule checks (Week 1 behaviour, still correct)
# ---------------------------------------------------------

def test_check_length_points():
    assert check_length("short") == 0
    assert check_length("eightlett") == 1
    assert check_length("twelvecharacters") == 2


def test_character_variety_checks():
    assert has_lowercase("ABC") is False
    assert has_lowercase("abc") is True
    assert has_uppercase("abc") is False
    assert has_uppercase("Abc") is True
    assert has_digit("abc") is False
    assert has_digit("abc1") is True
    assert has_symbol("abc1") is False
    assert has_symbol("abc1!") is True


# ---------------------------------------------------------
# Entropy estimation
# ---------------------------------------------------------

def test_entropy_zero_for_empty_password():
    assert estimate_entropy("") == 0.0


def test_entropy_increases_with_character_variety():
    # same length, more character classes -> higher entropy
    lower_only = estimate_entropy("aaaaaaaa")
    mixed = estimate_entropy("aA1!aA1!")
    assert mixed > lower_only


def test_entropy_matches_formula_for_known_case():
    # 8 lowercase-only characters: pool_size = 26
    expected = 8 * math.log2(26)
    assert estimate_entropy("abcdefgh") == pytest.approx(expected)


# ---------------------------------------------------------
# Pattern detection
# ---------------------------------------------------------

def test_detects_keyboard_sequence():
    assert has_keyboard_sequence("qwerty123") is True
    assert has_keyboard_sequence("Xk7#mQ2!") is False


def test_detects_repeated_characters():
    assert has_repeated_chars("aaabc123") is True
    assert has_repeated_chars("abc123") is False


def test_detects_year_pattern():
    assert has_year_pattern("Summer2024!") is True
    assert has_year_pattern("Xk7#mQ2!") is False


def test_detects_common_word_inside_longer_password(common_list):
    assert has_common_word("Password2024!", common_list) is True
    assert has_common_word("Xk7#mQ2!zT9", common_list) is False


def test_detect_patterns_lists_every_match(common_list):
    patterns = detect_patterns("Password2024!", common_list)
    # should flag both the common word and the year
    assert len(patterns) >= 2


# ---------------------------------------------------------
# Full scoring: weak, medium and strong examples
# ---------------------------------------------------------

def test_score_weak_common_password(common_list):
    score, rating, tips, entropy, patterns = score_password("abc123", common_list)
    assert rating == "Weak"
    assert score == 0


def test_score_weak_short_password(common_list):
    score, rating, tips, entropy, patterns = score_password("kali", common_list)
    assert rating == "Weak"


def test_score_medium_password(common_list):
    score, rating, tips, entropy, patterns = score_password("Testpass1", common_list)
    assert rating in ("Weak", "Medium")


def test_score_strong_password_without_patterns(common_list):
    score, rating, tips, entropy, patterns = score_password("N3twork#Walks99", common_list)
    assert rating == "Strong"
    assert patterns == []


def test_long_password_with_pattern_is_marked_down(common_list):
    """
    'Password2024!' is long and has every character class, but it
    contains a common word ('password') and a year ('2024'), so it
    should be flagged and scored lower than its raw length/variety
    would otherwise earn.
    """
    score, rating, tips, entropy, patterns = score_password("Password2024!", common_list)
    assert len(patterns) >= 2
    assert rating != "Strong"


def test_week1_examples_unchanged_without_new_checks(common_list):
    """
    Passwords with no new Week 2 pattern should score exactly as they
    did in Week 1 (length + variety only).
    """
    score, rating, tips, entropy, patterns = score_password("N3twork#Walks99", common_list)
    assert patterns == []
    assert score == 6
    assert rating == "Strong"


# ---------------------------------------------------------
# Week 3: SHA-1 hashing and k-anonymity splitting
# ---------------------------------------------------------

def test_hash_password_matches_known_sha1_value():
    # A well-known test vector: SHA-1("password") in uppercase hex.
    import hashlib
    expected = hashlib.sha1(b"password").hexdigest().upper()
    assert hash_password("password") == expected


def test_split_hash_prefix_is_five_chars_and_recombines():
    full_hash = hash_password("Xk7#mQ2vL9pR!")
    prefix, suffix = split_hash(full_hash)
    assert len(prefix) == 5
    assert prefix + suffix == full_hash


# ---------------------------------------------------------
# Week 3: breach check (k-anonymity API), fully mocked - no network
# ---------------------------------------------------------

@pytest.fixture(autouse=True)
def _isolate_pwned_cache(tmp_path, monkeypatch):
    """Point the on-disk cache at a throwaway path for every test, so
    tests never read or write the real pwned_cache.json."""
    import passguard
    monkeypatch.setattr(passguard, "PWNED_CACHE_FILE", str(tmp_path / "pwned_cache.json"))


def test_check_pwned_reports_breach_from_mocked_response():
    full_hash = hash_password("password")
    prefix, suffix = split_hash(full_hash)
    fake_body = f"{suffix}:3861493\nAAAAA0000000000000000000000000000:1\n"

    mock_response = Mock()
    mock_response.text = fake_body
    mock_response.raise_for_status = Mock()

    with patch("passguard.requests.get", return_value=mock_response) as mock_get:
        result = check_pwned("password", use_cache=False)

    assert result["breached"] is True
    assert result["count"] == 3861493
    assert result["error"] is None
    # Only the prefix should appear in the requested URL - never the
    # full hash or the password itself.
    requested_url = mock_get.call_args[0][0]
    assert prefix in requested_url
    assert suffix not in requested_url
    assert full_hash not in requested_url


def test_check_pwned_reports_clean_when_suffix_not_in_response():
    mock_response = Mock()
    mock_response.text = "AAAAA0000000000000000000000000000:1\nBBBBB1111111111111111111111111111:2\n"
    mock_response.raise_for_status = Mock()

    with patch("passguard.requests.get", return_value=mock_response):
        result = check_pwned("Xk7#mQ2vL9pR!zT4", use_cache=False)

    assert result["breached"] is False
    assert result["count"] == 0
    assert result["error"] is None


def test_check_pwned_handles_timeout_without_crashing():
    with patch("passguard.requests.get", side_effect=requests.exceptions.Timeout):
        result = check_pwned("anything", use_cache=False)

    assert result["breached"] is False
    assert result["error"] is not None


def test_check_pwned_handles_offline_without_crashing():
    with patch("passguard.requests.get", side_effect=requests.exceptions.ConnectionError):
        result = check_pwned("anything", use_cache=False)

    assert result["breached"] is False
    assert result["error"] is not None


def test_check_pwned_uses_cache_and_skips_second_network_call():
    full_hash = hash_password("password")
    _, suffix = split_hash(full_hash)
    mock_response = Mock()
    mock_response.text = f"{suffix}:42\n"
    mock_response.raise_for_status = Mock()

    with patch("passguard.requests.get", return_value=mock_response) as mock_get:
        first = check_pwned("password", use_cache=True)
        second = check_pwned("password", use_cache=True)

    assert first == second
    assert mock_get.call_count == 1  # second call was served from the local cache


# ---------------------------------------------------------
# Week 4: secure passphrase generator
# ---------------------------------------------------------

WORDS = ["forest", "amber", "quartz", "willow", "harbor"]


def test_generate_passphrase_uses_secrets_once_per_word():
    with patch("passguard.secrets.choice", return_value="amber") as mock_choice:
        result = generate_passphrase(4, "-", WORDS)
    assert mock_choice.call_count == 4
    assert result == "amber-amber-amber-amber"


def test_generate_passphrase_word_count_and_separator():
    parts = generate_passphrase(6, ".", WORDS).split(".")
    assert len(parts) == 6
    assert all(word in WORDS for word in parts)


def test_generate_passphrase_rejects_empty_word_list():
    with pytest.raises(ValueError):
        generate_passphrase(5, "-", [])


def test_generate_passphrase_rejects_zero_words():
    with pytest.raises(ValueError):
        generate_passphrase(0, "-", WORDS)


def test_generated_passphrase_scores_at_least_medium(common_list):
    passphrase = generate_passphrase(5, "-", WORDS)
    _, rating, _, _, _ = score_password(passphrase, common_list)
    assert rating in ("Medium", "Strong")


def test_load_wordlist_skips_blank_lines(tmp_path):
    path = tmp_path / "words.txt"
    path.write_text("forest\n\namber\n", encoding="utf-8")
    assert load_wordlist(str(path)) == ["forest", "amber"]


def test_load_wordlist_missing_file_returns_empty(tmp_path):
    assert load_wordlist(str(tmp_path / "missing.txt")) == []
