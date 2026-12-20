"""
Unit tests for PassGuard (Week 2).

Run with:
    pytest -v
"""

import math

import pytest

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
