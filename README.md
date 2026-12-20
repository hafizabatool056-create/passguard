# 🔐 PassGuard — Password Strength & Breach Checker

![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white)
![Status](https://img.shields.io/badge/Status-Week%202%20Complete-brightgreen)
![Tests](https://img.shields.io/badge/Tests-16%20passing-brightgreen?logo=pytest&logoColor=white)
![License](https://img.shields.io/badge/Use-Educational-orange)

A command-line Python tool that scores a password's strength, estimates its entropy, flags common/guessable patterns, and gives specific tips to make it stronger — built across Week 1 and Week 2 of the SkillMe Remote Cybersecurity Internship.

| | |
|---|---|
| **Author** | Maryam Batool |
| **Program** | SkillMe Remote Cybersecurity Internship — Offer ID `0F-2331-67D8-8F2E-C219` |
| **Modules** | Week 1 — Password Strength Rules in Python · Week 2 — Entropy and Common Password Detection |
| **Date** | 21 December 2026 |

---

## ⚠️ Legal and Ethical Note

Scanning or attacking systems you do not own or do not have written permission to test is illegal. This project only runs locally on your own machine and only checks passwords you type in yourself — it does not test, scan or attack any website, account or system belonging to anyone else. Never enter a real password you actually use; always test with made-up example passwords.

## ✨ What it does

- Scores a password out of **6 points** based on length, lowercase, uppercase, digits and symbols.
- Rates it as **Weak**, **Medium** or **Strong**.
- Prints specific tips for each missing rule (e.g. *"Add at least one symbol"*).
- Reads the password with `getpass.getpass()` so it is **never shown on screen**.
- **Checks against a common password list** (`common.txt`) and immediately flags an exact match as Weak.
- 🆕 **(Week 2) Estimates password entropy** in bits, using `entropy = length × log2(pool_size)`.
- 🆕 **(Week 2) Detects weak patterns** even inside long passwords: common words/dictionary passwords used as a substring, keyboard sequences (`qwerty`, `1234`, ...), 3+ repeated characters, and years (`1900`–`2099`) — each detected pattern lowers the score by one point, so `Password2024!` is marked down instead of scoring a false "Strong".
- 🆕 **(Stretch) Estimated time to crack**, shown in plain English (seconds / minutes / years), based on the entropy estimate and an assumed guess rate.

## 🚀 Setup

```bash
# Clone the repo
git clone https://github.com/hafizabatool056-create/passguard.git
cd passguard

# Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate      # On Windows: venv\Scripts\activate

# Install test dependency (only needed to run the test suite)
pip install pytest
```

No other external packages are needed to run the tool itself — `getpass`, `math` and `re` are all part of Python's standard library.

## ▶️ Usage

```bash
python passguard.py
```

You'll be prompted to enter a password (hidden input). Example output:

```
Enter a password to check (input hidden):
Score: 4/6
Rating: Medium
Estimated entropy: 85.2 bits
Estimated time to crack: millions of years or more

Patterns detected:
  - Contains a common word or password.
  - Contains a year (e.g. 1998, 2024) - easy to guess.

Tips to improve it:
  - Avoid common words, keyboard runs, repeated characters and years - they make long passwords easy to guess.
```

(That example is for `Password2024!` — long and varied enough to look "Strong" at a glance, but marked down because it contains the word "password" and the year 2024.)

## 🧪 Running the tests

Week 2 adds a `pytest` suite covering weak, medium and strong examples, entropy, and every pattern check.

```bash
pytest -v
```

All 16 tests should pass, including a check that Week 1 examples (like `N3twork#Walks99`, which has no weak patterns) still score exactly as they did before.

## 🧩 How it's built

Each rule is its own small, testable function:

| Function | Checks |
| --- | --- |
| `check_length(pw)` | Returns 0-2 points based on password length |
| `has_lowercase(pw)` | At least one lowercase letter |
| `has_uppercase(pw)` | At least one uppercase letter |
| `has_digit(pw)` | At least one digit |
| `has_symbol(pw)` | At least one symbol |
| `is_common_password(pw, list)` | Exact match against a known common password |
| `estimate_entropy(pw)` | Entropy in bits = length × log2(pool size) |
| `estimate_crack_time(entropy)` | Plain-English time-to-crack estimate (stretch goal) |
| `has_common_word(pw, list)` | Common word/password found *inside* the password |
| `has_keyboard_sequence(pw)` | Keyboard run such as `qwerty` or `1234` |
| `has_repeated_chars(pw)` | Same character repeated 3+ times in a row |
| `has_year_pattern(pw)` | A 4-digit year between 1900–2099 |
| `detect_patterns(pw, list)` | Combines the four pattern checks above |

`score_password()` combines all of these into a total score, applies a -1 penalty per detected pattern, and maps the result to a Weak/Medium/Strong rating with tailored tips.

| Score | Rating |
| --- | --- |
| 0 – 2 | 🔴 Weak |
| 3 – 4 | 🟡 Medium |
| 5 – 6 | 🟢 Strong |

## 📚 What I learned

**Week 1**
- The basics of what makes a password weak: short length, no variety of character types, and predictability (common passwords).
- How to read sensitive input safely in Python with `getpass`.
- Breaking a problem into small, testable functions instead of one large block of code.

**Week 2**
- Entropy is a useful *estimate* of guessing difficulty, but it only looks at length and character variety — it has no idea that `Password2024!` is a predictable pattern, which is why pattern detection has to run separately and lower the score on top of the entropy number.
- How to write focused `pytest` unit tests (`assert` on function return values) so I can keep refactoring the scoring logic without breaking Week 1 behaviour.
- Regular expressions (`re`) are a quick way to catch repeated characters and years without writing a manual character-by-character loop.

## 🔗 Resources

- [OWASP Authentication Cheat Sheet](https://owasp.org/) — beginner-friendly guidance on password policies.
- [NIST Digital Identity Guidelines (SP 800-63B)](https://pages.nist.gov/800-63-3/sp800-63b.html) — background on password entropy and why composition rules alone aren't enough.
- [Week 1 LinkedIn post](https://www.linkedin.com/posts/maryam-batool-731228379_cybersecurity-python-skillme-ugcPost-7537490655124647936--9v3/) — submission post for Week 1.
- [Week 1 report repository](https://github.com/hafizabatool056-create/PassGuard_Week1_Report) — Word/PDF report and evidence for Week 1.
- Week 2 LinkedIn post — *link to be added once published.*
