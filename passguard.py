"""
PassGuard - Password Strength & Breach Checker
-------------------------------------------------
Week 1: basic rule-based scoring (length, character variety, common
password list).
Week 2: adds entropy estimation and detection of common patterns
(dictionary words, keyboard sequences, repeated characters, years)
that make a password easier to guess than its length suggests.
Week 3: adds a privacy-preserving breach check against the Have I Been
Pwned Pwned Passwords range API, using SHA-1 hashing and k-anonymity so
the password (and even its full hash) is never sent over the network -
only a 5-character hash prefix is.
Week 4: adds a secure passphrase generator (using the `secrets` module,
never `random`) and a Streamlit web UI (app.py) that reuses every check
from Weeks 1-3. Nothing entered or generated is ever logged or written
to a file anywhere in this project.

IMPORTANT: Never enter a real password you actually use. This tool
is for learning only. Test with made-up example passwords.
"""

import getpass
import hashlib
import json
import math
import os
import re
import secrets

try:
    import requests
except ImportError:  # pragma: no cover - requests is a listed dependency
    requests = None

# ---------------------------------------------------------
# Individual rule checks - each returns True/False
# ---------------------------------------------------------

def check_length(pw):
    """Score based on length. Returns points (0-2)."""
    if len(pw) >= 12:
        return 2
    elif len(pw) >= 8:
        return 1
    return 0


def has_lowercase(pw):
    return any(c.islower() for c in pw)


def has_uppercase(pw):
    return any(c.isupper() for c in pw)


def has_digit(pw):
    return any(c.isdigit() for c in pw)


SYMBOLS = "!@#$%^&*()_+-=[]{}|;:'\",.<>/?`~\\"


def has_symbol(pw):
    return any(c in SYMBOLS for c in pw)


# ---------------------------------------------------------
# Common password check (Week 1 stretch goal)
# ---------------------------------------------------------

def load_common_passwords(filepath="common.txt"):
    """
    Load a list of common passwords/words from a text file, one per line.
    Falls back to the Week 1 filename if common.txt isn't found, so the
    tool still works even if only the older file is present.
    """
    if not os.path.exists(filepath):
        filepath = "common_passwords.txt"
    if not os.path.exists(filepath):
        return set()
    with open(filepath, "r", encoding="utf-8") as f:
        return {line.strip().lower() for line in f if line.strip()}


def is_common_password(pw, common_list):
    return pw.lower() in common_list


# ---------------------------------------------------------
# Week 2: entropy estimation
# ---------------------------------------------------------

def estimate_entropy(pw):
    """
    Estimate password entropy in bits using entropy = length * log2(pool_size).

    pool_size is the number of distinct characters an attacker would have
    to guess from, based on which character categories appear in the
    password (lowercase, uppercase, digits, symbols). This is a simple
    upper-bound estimate: it assumes a brute-force guesser with no extra
    knowledge, so a long password built from patterns (see below) can
    have a high entropy estimate here but still be easy to guess in
    practice - that's exactly why the pattern checks exist too.
    """
    if not pw:
        return 0.0

    pool_size = 0
    if has_lowercase(pw):
        pool_size += 26
    if has_uppercase(pw):
        pool_size += 26
    if has_digit(pw):
        pool_size += 10
    if has_symbol(pw):
        pool_size += len(SYMBOLS)

    if pool_size == 0:
        return 0.0

    return len(pw) * math.log2(pool_size)


def estimate_crack_time(entropy_bits, guesses_per_second=1e10):
    """
    Stretch goal: turn an entropy estimate into a rough, plain-English
    time-to-crack at a given guess rate (default: 10 billion guesses/sec,
    a reasonable offline GPU-cracking estimate). This assumes an average
    of half the keyspace must be searched.
    """
    if entropy_bits <= 0:
        return "instantly"

    seconds = (2 ** entropy_bits) / 2 / guesses_per_second

    if seconds < 1:
        return "instantly"
    elif seconds < 60:
        return f"about {seconds:.0f} seconds"
    elif seconds < 3600:
        return f"about {seconds / 60:.0f} minutes"
    elif seconds < 86400:
        return f"about {seconds / 3600:.0f} hours"
    elif seconds < 31_536_000:
        return f"about {seconds / 86400:.0f} days"
    elif seconds < 31_536_000 * 100:
        return f"about {seconds / 31_536_000:.0f} years"
    elif seconds < 31_536_000 * 1_000_000:
        return f"about {seconds / 31_536_000:,.0f} years"
    else:
        return "millions of years or more"


# ---------------------------------------------------------
# Week 2: common pattern detection
# ---------------------------------------------------------

KEYBOARD_SEQUENCES = [
    "qwerty", "qwertyuiop", "asdf", "asdfgh", "zxcv", "zxcvbn",
    "1234", "12345", "123456", "1234567", "12345678", "123456789",
    "0987", "09876", "987654321",
]


def has_keyboard_sequence(pw):
    """True if the password contains a well-known keyboard run."""
    lower = pw.lower()
    return any(seq in lower for seq in KEYBOARD_SEQUENCES)


def has_repeated_chars(pw):
    """True if the same character repeats 3+ times in a row (e.g. 'aaa')."""
    return re.search(r"(.)\1\1", pw) is not None


YEAR_PATTERN = re.compile(r"(19\d{2}|20\d{2})")


def has_year_pattern(pw):
    """True if the password contains a 4-digit year between 1900-2099."""
    return YEAR_PATTERN.search(pw) is not None


def has_common_word(pw, common_list):
    """
    True if any word from the common list appears *inside* the password
    (not just an exact match), e.g. 'Password2024!' contains 'password'.
    """
    lower = pw.lower()
    return any(word in lower for word in common_list if word)


def detect_patterns(pw, common_list=None):
    """Return a list of human-readable pattern warnings found in pw."""
    common_list = common_list or set()
    patterns = []

    if has_common_word(pw, common_list):
        patterns.append("Contains a common word or password.")
    if has_keyboard_sequence(pw):
        patterns.append("Contains a keyboard sequence (e.g. qwerty, 1234).")
    if has_repeated_chars(pw):
        patterns.append("Contains a character repeated 3+ times in a row.")
    if has_year_pattern(pw):
        patterns.append("Contains a year (e.g. 1998, 2024) - easy to guess.")

    return patterns


# ---------------------------------------------------------
# Week 3: privacy-preserving breach check (k-anonymity)
# ---------------------------------------------------------

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
PWNED_CACHE_FILE = "pwned_cache.json"


def hash_password(pw):
    """Return the uppercase SHA-1 hex digest of a password."""
    return hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()


def split_hash(hash_hex):
    """
    Split a SHA-1 hex digest into (prefix, suffix) for k-anonymity.

    Only the 5-character prefix is ever sent to the breach-check API;
    the suffix (and the password itself) stays on this machine, and the
    matching happens locally against the list the API returns.
    """
    return hash_hex[:5], hash_hex[5:]


def _load_pwned_cache():
    """Stretch goal: a local cache of prefix -> API response, so repeated
    checks against the same hash prefix don't call the API again."""
    if os.path.exists(PWNED_CACHE_FILE):
        try:
            with open(PWNED_CACHE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def _save_pwned_cache(cache):
    try:
        with open(PWNED_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(cache, f)
    except OSError:
        pass  # caching is a nice-to-have; never let it crash the tool


def check_pwned(pw, timeout=5, use_cache=True):
    """
    Check whether a password has appeared in a known data breach, using
    the Have I Been Pwned Pwned Passwords "range" API and k-anonymity:
    the password is hashed locally with SHA-1, and only the first 5
    characters of that hash (the prefix) are sent over the network. The
    API returns every suffix it knows that starts with that prefix
    (typically several hundred), and the match against our own suffix is
    done locally - so the full password, and even its full hash, never
    leaves this machine.

    Returns a dict: {"breached": bool, "count": int, "error": str|None}.
    On any network problem (offline, timeout, bad response) this returns
    breached=False, count=0 and a friendly "error" message instead of
    raising, so the caller never crashes just because the check failed.
    """
    if requests is None:
        return {"breached": False, "count": 0, "error": "The 'requests' package is not installed."}

    prefix, suffix = split_hash(hash_password(pw))

    cache = _load_pwned_cache() if use_cache else {}
    response_text = cache.get(prefix)

    if response_text is None:
        url = HIBP_RANGE_URL.format(prefix=prefix)
        try:
            response = requests.get(url, timeout=timeout)
            response.raise_for_status()
        except requests.exceptions.Timeout:
            return {"breached": False, "count": 0, "error": "The breach check timed out. Check your internet connection and try again."}
        except requests.exceptions.RequestException:
            return {"breached": False, "count": 0, "error": "Could not reach the breach-check service. You appear to be offline."}

        response_text = response.text
        if use_cache:
            cache[prefix] = response_text
            _save_pwned_cache(cache)

    for line in response_text.splitlines():
        if ":" not in line:
            continue
        line_suffix, count_str = line.strip().split(":", 1)
        if line_suffix == suffix:
            try:
                return {"breached": True, "count": int(count_str), "error": None}
            except ValueError:
                return {"breached": True, "count": 0, "error": None}

    return {"breached": False, "count": 0, "error": None}


# ---------------------------------------------------------
# Week 4: secure passphrase generator
# ---------------------------------------------------------

WORDLIST_FILE = "wordlist.txt"


def load_wordlist(filepath=WORDLIST_FILE):
    """Load the word list used for passphrase generation, one word per line."""
    if not os.path.exists(filepath):
        return []
    with open(filepath, "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


def generate_passphrase(num_words=5, separator="-", word_list=None):
    """
    Generate a secure, random passphrase of `num_words` words joined by
    `separator`, e.g. "forest-amber-quartz-willow-harbor".

    Uses secrets.choice() for every word - never the `random` module.
    `random` is a pseudo-random generator meant for simulations and
    games: it is seeded from predictable sources and its output can be
    reconstructed by an attacker who observes enough of it. `secrets` is
    built on the operating system's cryptographically secure random
    source (os.urandom), which is what should be used for anything
    security-sensitive, including generating passwords and passphrases.
    """
    words = word_list if word_list is not None else load_wordlist()
    if not words:
        raise ValueError("No word list available to generate a passphrase from.")
    if num_words < 1:
        raise ValueError("num_words must be at least 1.")

    chosen = [secrets.choice(words) for _ in range(num_words)]
    return separator.join(chosen)


# ---------------------------------------------------------
# Scoring and tips
# ---------------------------------------------------------

def score_password(pw, common_list=None):
    """
    Returns (total_score, rating, tips_list, entropy_bits, patterns).

    Score out of 6: length (0-2) + lowercase + uppercase + digit + symbol
    (1 each), then reduced by 1 point (floor 0) for each kind of weak
    pattern detected - so a long password can still be marked down if
    it's a common word, a keyboard run, a repeated character, or a year.
    """
    common_list = common_list or set()

    if is_common_password(pw, common_list):
        entropy = estimate_entropy(pw)
        return (
            0,
            "Weak",
            ["This password appears in a list of commonly used passwords. Choose something unique."],
            entropy,
            ["Exact match in common password list."],
        )

    tips = []
    score = 0

    length_points = check_length(pw)
    score += length_points
    if length_points == 0:
        tips.append("Make it at least 8 characters long (12+ is better).")
    elif length_points == 1:
        tips.append("Consider making it 12+ characters for extra strength.")

    if has_lowercase(pw):
        score += 1
    else:
        tips.append("Add at least one lowercase letter.")

    if has_uppercase(pw):
        score += 1
    else:
        tips.append("Add at least one uppercase letter.")

    if has_digit(pw):
        score += 1
    else:
        tips.append("Add at least one digit (0-9).")

    if has_symbol(pw):
        score += 1
    else:
        tips.append("Add at least one symbol (e.g. ! @ # $ %).")

    # Week 2: patterns lower the score even if length/variety looked fine.
    patterns = detect_patterns(pw, common_list)
    if patterns:
        score = max(0, score - len(patterns))
        tips.append("Avoid common words, keyboard runs, repeated characters and years - they make long passwords easy to guess.")

    # Map score (0-6) to a rating
    if score <= 2:
        rating = "Weak"
    elif score <= 4:
        rating = "Medium"
    else:
        rating = "Strong"

    entropy = estimate_entropy(pw)

    return score, rating, tips, entropy, patterns


# ---------------------------------------------------------
# Main program
# ---------------------------------------------------------

def main():
    print("=" * 50)
    print("  PassGuard - Password Strength Checker")
    print("=" * 50)
    print("Note: for learning only. Use a made-up example password,")
    print("never a real password you actually use anywhere.\n")

    common_list = load_common_passwords()

    pw = getpass.getpass("Enter a password to check (input hidden): ")

    score, rating, tips, entropy, patterns = score_password(pw, common_list)

    print(f"\nScore: {score}/6")
    print(f"Rating: {rating}")
    print(f"Estimated entropy: {entropy:.1f} bits")
    print(f"Estimated time to crack: {estimate_crack_time(entropy)}")

    if patterns:
        print("\nPatterns detected:")
        for p in patterns:
            print(f"  - {p}")

    if tips:
        print("\nTips to improve it:")
        for tip in tips:
            print(f"  - {tip}")
    else:
        print("\nGreat job! This password meets all the basic checks.")

    # Week 3: privacy-preserving breach check
    prefix, _ = split_hash(hash_password(pw))
    print(f"\nChecking known data breaches (only hash prefix '{prefix}' is sent, never the password)...")
    breach = check_pwned(pw)
    if breach["error"]:
        print(f"Breach check unavailable: {breach['error']}")
    elif breach["breached"]:
        print(f"⚠ Breached: this password was found in {breach['count']:,} known data breaches. Do not use it.")
    else:
        print("✔ Not found in any known breach (checked via k-anonymity).")


if __name__ == "__main__":
    main()
