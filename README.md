# 🔐 PassGuard — Password Strength & Breach Checker

![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white)
![Status](https://img.shields.io/badge/Status-Week%204%20Complete-brightgreen)
![Tests](https://img.shields.io/badge/Tests-30%20passing-brightgreen?logo=pytest&logoColor=white)
![License](https://img.shields.io/badge/Use-Educational-orange)

A password strength, entropy, pattern, breach-check and secure-passphrase tool — usable from the command line or a one-page **Streamlit web app** — built across Weeks 1–4 of the SkillMe Remote Cybersecurity Internship.

| | |
|---|---|
| **Author** | Maryam Batool |
| **Program** | SkillMe Remote Cybersecurity Internship — Offer ID `0F-2331-67D8-8F2E-C219` |
| **Modules** | Week 1 — Password Strength Rules · Week 2 — Entropy and Common Password Detection · Week 3 — Safe Breach Check with k-Anonymity · Week 4 — Passphrase Generator and Web UI |
| **Date** | 27 December 2026 |

---

## ⚠️ Legal and Ethical Note

Scanning or attacking systems you do not own or do not have written permission to test is illegal. This project only runs locally on your own machine and only checks passwords you type in yourself — it does not test, scan or attack any website, account or system belonging to anyone else. The Week 3 breach check uses the Have I Been Pwned Pwned Passwords **range API**, which is a public service designed specifically for exactly this kind of lookup, and it is queried using **k-anonymity**: only a 5-character hash prefix is ever sent, never the password or its full hash (see below). Never enter a real password you actually use; always test with made-up example passwords.

## ✨ What it does

- Scores a password out of **6 points** based on length, lowercase, uppercase, digits and symbols.
- Rates it as **Weak**, **Medium** or **Strong**.
- Prints specific tips for each missing rule (e.g. *"Add at least one symbol"*).
- Reads the password with `getpass.getpass()` so it is **never shown on screen**.
- **Checks against a common password list** (`common.txt`) and immediately flags an exact match as Weak.
- **(Week 2) Estimates password entropy** in bits, using `entropy = length × log2(pool_size)`.
- **(Week 2) Detects weak patterns** even inside long passwords: common words/dictionary passwords used as a substring, keyboard sequences (`qwerty`, `1234`, ...), 3+ repeated characters, and years (`1900`–`2099`) — each detected pattern lowers the score by one point, so `Password2024!` is marked down instead of scoring a false "Strong".
- **(Week 2 stretch)** Estimated time to crack, shown in plain English (seconds / minutes / years), based on the entropy estimate and an assumed guess rate.
- 🆕 **(Week 3) Checks the password against known data breaches** using the Have I Been Pwned range API — hashed with SHA-1 and split with **k-anonymity**, so only a 5-character prefix ever leaves the machine.
- **(Week 3)** Handles timeouts and offline/network errors gracefully — the tool prints a friendly message and keeps running instead of crashing.
- **(Week 3 stretch)** Caches API responses locally (`pwned_cache.json`) by hash prefix, so repeated checks don't call the API again.
- 🆕 **(Week 4) Generates secure passphrases** (e.g. `forest-amber-quartz-willow-harbor`) using Python's `secrets` module — never `random` — with configurable word count and separator.
- 🆕 **(Week 4) One-page Streamlit web app** (`app.py`): generate a passphrase, type or paste a password, and see its strength, entropy, detected patterns and breach status — all in the browser.
- 🆕 **(Week 4)** Nothing entered or generated in the app is ever logged or written to disk; every value lives only in the browser session's memory for as long as the tab stays open.

## 🔒 How the breach check protects your password (k-anonymity)

1. The password is hashed locally with SHA-1 (`hashlib.sha1(pw.encode()).hexdigest().upper()`). The password itself never leaves this function.
2. The 40-character hash is split into a **5-character prefix** and a 35-character suffix (`split_hash()`).
3. Only the prefix (e.g. `5BAA6`) is sent to `https://api.pwnedpasswords.com/range/<prefix>`.
4. The API replies with *every* suffix it knows that starts with that prefix (several hundred, typically) — not just a yes/no answer.
5. The matching suffix (and therefore whether this exact password is breached) is found **locally**, by comparing against the list that came back.

Because hundreds of other suffixes share the same prefix, the API — and anyone watching the network — can never tell which specific password was being checked. This is the same technique real security tools (like browser built-in password checkers) use.

## 📸 Screenshots

![Passphrase generator](screenshot1.png)

![Password checker](screenshot2.png)

## 🚀 Setup

```bash
# Clone the repo
git clone https://github.com/hafizabatool056-create/passguard.git
cd passguard

# Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate      # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

`requests` is needed for the Week 3 breach check; `streamlit` for the Week 4 web app; `pytest` is only needed to run the test suite. `getpass`, `hashlib`, `json`, `math`, `re` and `secrets` are all part of Python's standard library.

## 🌐 Running the web app (Week 4)

```bash
streamlit run app.py
```

This opens a browser tab with:

1. A **passphrase generator** — pick how many words and which separator, then click Generate. Every word is chosen with `secrets.choice()`, never `random`.
2. A **password/passphrase checker** — paste the generated passphrase (or type any example password) into a hidden `type="password"` field, click Check, and see the score, rating, entropy, any detected patterns, and the k-anonymity breach-check result, all on one page.
3. A one-sentence explanation of k-anonymity in an expandable section, for anyone reviewing the demo.

**Privacy:** nothing entered or generated on the page is written to a log file, a database, or disk anywhere in this project — it is held only in Streamlit's in-memory session state for as long as the browser tab stays open, and is gone the moment the tab closes or the app restarts.

## ▶️ Running from the command line

```bash
python passguard.py
```

You'll be prompted to enter a password (hidden input). Example output:

```
Enter a password to check (input hidden):
Score: 0/6
Rating: Weak
Estimated entropy: 37.6 bits
Estimated time to crack: about 10 seconds

Patterns detected:
  - Exact match in common password list.

Tips to improve it:
  - This password appears in a list of commonly used passwords. Choose something unique.

Checking known data breaches (only hash prefix '5BAA6' is sent, never the password)...
⚠ Breached: this password was found in 10,434,004 known data breaches. Do not use it.
```

(That example is for `password` — flagged by the Week 1/2 common-password check *and* confirmed breached millions of times by the Week 3 API check, which only ever sent the 5-character prefix `5BAA6` over the network.)

If you're offline or the API can't be reached, the tool shows a friendly message instead of crashing:

```
Checking known data breaches (only hash prefix 'XXXXX' is sent, never the password)...
Breach check unavailable: Could not reach the breach-check service. You appear to be offline.
```

## 🧪 Running the tests

```bash
pytest -v
```

**30 tests** should pass — every Week 3 breach-check test **mocks the network call** (`unittest.mock.patch` on `requests.get`), so the entire suite passes with **no internet connection**, per the task's requirement, and all Week 1–3 tests still pass unchanged after the Week 4 additions. Covered:

- Length/variety scoring, entropy formula, and every Week 2 pattern check.
- SHA-1 hashing against a known test vector, and correct prefix/suffix splitting.
- A mocked "breached" response, a mocked "clean" response, a mocked timeout, and a mocked offline/connection error — each checked to confirm the tool never crashes.
- That the request URL only ever contains the 5-character prefix, never the full hash.
- That a second check with the same prefix is served from the local cache instead of calling the API again.
- 🆕 That `generate_passphrase()` calls `secrets.choice()` (not `random.choice()`) exactly once per word.
- 🆕 Correct word count and separator handling, and that it rejects an empty word list or zero words.
- 🆕 That a generated passphrase scores at least Medium when run through `score_password()`.

## 🧩 How it's built

Each rule is its own small, testable function:

| Function | Checks |
| --- | --- |
| `check_length(pw)` | Returns 0-2 points based on password length |
| `has_lowercase(pw)` / `has_uppercase(pw)` / `has_digit(pw)` / `has_symbol(pw)` | Character variety |
| `is_common_password(pw, list)` | Exact match against a known common password |
| `estimate_entropy(pw)` | Entropy in bits = length × log2(pool size) |
| `estimate_crack_time(entropy)` | Plain-English time-to-crack estimate |
| `has_common_word(pw, list)` / `has_keyboard_sequence(pw)` / `has_repeated_chars(pw)` / `has_year_pattern(pw)` | Week 2 pattern checks |
| `detect_patterns(pw, list)` | Combines the four pattern checks above |
| 🆕 `hash_password(pw)` | SHA-1 hex digest, uppercase |
| 🆕 `split_hash(hash)` | Splits a hash into `(prefix, suffix)` for k-anonymity |
| `check_pwned(pw, timeout, use_cache)` | Queries the HIBP range API with only the prefix, matches the suffix locally, and handles network errors and caching |
| 🆕 `generate_passphrase(num_words, separator, word_list)` | Builds a passphrase using `secrets.choice()` |
| 🆕 `load_wordlist(filepath)` | Loads the word list (`wordlist.txt`) used for passphrase generation |
| 🆕 `app.py` | The Streamlit web UI that ties every function above together in one page |

`score_password()` combines the Week 1/2 checks into a total score and rating; `check_pwned()` is reported separately alongside it, since a breach check answers a different question ("has this *exact* password leaked before?") than strength scoring ("how hard would this be to guess?").

| Score | Rating |
| --- | --- |
| 0 – 2 | 🔴 Weak |
| 3 – 4 | 🟡 Medium |
| 5 – 6 | 🟢 Strong |

## 📚 What I learned

**Week 1** — The basics of what makes a password weak (short length, no character variety, predictability), reading sensitive input safely with `getpass`, and breaking a problem into small, testable functions.

**Week 2** — Entropy is a useful *estimate* of guessing difficulty, but it has no idea that `Password2024!` is a predictable pattern — pattern detection has to run separately. Writing focused `pytest` unit tests let me keep refactoring the scoring logic without breaking earlier behaviour.

**Week 3** — K-anonymity was the big idea: you can ask a service "have you seen this?" without ever telling it *what* "this" is, as long as the service answers with a whole group of possibilities instead of a single yes/no. Mocking `requests.get` with `unittest.mock.patch` was the key skill for testing network code — it let me simulate a breach, a clean result, a timeout and an offline error, all without touching the real API or needing internet during the test run. I also learned to treat "the network might fail" as a normal case to design for (try/except + a friendly message), not an edge case to ignore.

**Week 4** — `random` and `secrets` look similar but solve different problems: `random` is a fast, predictable pseudo-random generator meant for simulations, and `secrets` draws from the operating system's cryptographically secure randomness source, which is the one that should ever be used for passwords or tokens. Building the Streamlit UI also taught me to think about privacy as a design constraint, not an afterthought: every piece of state only ever lives in `st.session_state` (in memory, per browser tab), and I deliberately never added a line of code that writes a password to a file or a log anywhere in the app.

## 🔗 Resources

- [OWASP Authentication Cheat Sheet](https://owasp.org/) — beginner-friendly guidance on password policies.
- [NIST Digital Identity Guidelines (SP 800-63B)](https://pages.nist.gov/800-63-3/sp800-63b.html) — background on password entropy and why composition rules alone aren't enough.
- [Have I Been Pwned — Pwned Passwords](https://haveibeenpwned.com/Passwords) and its [range API documentation](https://haveibeenpwned.com/API/v3#PwnedPasswords) — the k-anonymity breach-check source used in Week 3.
- [Week 1 LinkedIn post](https://www.linkedin.com/posts/maryam-batool-731228379_cybersecurity-python-skillme-ugcPost-7537490655124647936--9v3/) — submission post for Week 1.
- [Week 1 report repository](https://github.com/hafizabatool056-create/PassGuard_Week1_Report) — Word/PDF report and evidence for Week 1.
- Week 2 LinkedIn post — *link to be added once published.*
- Week 3 LinkedIn post — *link to be added once published.*
