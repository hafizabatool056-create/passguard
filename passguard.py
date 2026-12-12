"""
PassGuard - Password Strength & Breach Checker (Week 1)
--------------------------------------------------------
A simple command-line tool that scores a password's strength and
gives specific tips to improve it.

IMPORTANT: Never enter a real password you actually use. This tool
is for learning only. Test with made-up example passwords.
"""

import getpass
import os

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


def has_symbol(pw):
    symbols = "!@#$%^&*()_+-=[]{}|;:'\",.<>/?`~\\"
    return any(c in symbols for c in pw)


# ---------------------------------------------------------
# Common password check (stretch goal)
# ---------------------------------------------------------

def load_common_passwords(filepath="common_passwords.txt"):
    """Load a list of common passwords from a text file, one per line."""
    if not os.path.exists(filepath):
        return set()
    with open(filepath, "r", encoding="utf-8") as f:
        return {line.strip().lower() for line in f if line.strip()}


def is_common_password(pw, common_list):
    return pw.lower() in common_list


# ---------------------------------------------------------
# Scoring and tips
# ---------------------------------------------------------

def score_password(pw, common_list=None):
    """
    Returns (total_score, rating, tips_list).
    Score out of 6: length (0-2) + lowercase + uppercase + digit + symbol (1 each).
    """
    if common_list and is_common_password(pw, common_list):
        return 0, "Weak", ["This password appears in a list of commonly used passwords. Choose something unique."]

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

    # Map score (0-6) to a rating
    if score <= 2:
        rating = "Weak"
    elif score <= 4:
        rating = "Medium"
    else:
        rating = "Strong"

    return score, rating, tips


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

    score, rating, tips = score_password(pw, common_list)

    print(f"\nScore: {score}/6")
    print(f"Rating: {rating}")

    if tips:
        print("\nTips to improve it:")
        for tip in tips:
            print(f"  - {tip}")
    else:
        print("\nGreat job! This password meets all the basic checks.")


if __name__ == "__main__":
    main()
