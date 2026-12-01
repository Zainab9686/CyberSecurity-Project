#!/usr/bin/env python3
"""
Password Strength Checker
-------------------------
Analyses a password and reports:
  * a strength score (0-4) and label
  * estimated entropy (bits) and offline crack time
  * specific weaknesses (too short, common, sequences, repeats, keyboard walks)
  * (optional) whether it appears in known data breaches, using the
    Have I Been Pwned "k-anonymity" API (only the first 5 characters of the
    password's SHA-1 hash ever leave your computer)

Also includes a secure random password generator.

The password is read with getpass (not echoed, not stored in shell history).
It is never written to disk or logged.
"""

import argparse
import getpass
import hashlib
import math
import re
import secrets
import string
import sys
import urllib.error
import urllib.request

# ------------------------------------------------------------ data sets ----
# Small built-in list of very common passwords (a real tool would load
# a list of millions, e.g. from the RockYou breach).
COMMON_PASSWORDS = {
    "password", "passw0rd", "123456", "12345678", "123456789", "1234567890",
    "qwerty", "qwertyuiop", "abc123", "111111", "000000", "iloveyou",
    "admin", "administrator", "welcome", "login", "letmein", "monkey",
    "dragon", "master", "sunshine", "princess", "football", "baseball",
    "superman", "batman", "trustno1", "shadow", "michael", "jennifer",
    "hello", "freedom", "whatever", "qazwsx", "zaq12wsx", "1q2w3e4r",
    "1qaz2wsx", "starwars", "pokemon", "charlie", "donald", "mustang",
    "access", "flower", "hottie", "loveme", "ashley", "bailey", "passw0rd",
    "pass", "test", "guest", "root", "default", "secret", "changeme",
    "azerty", "asdfgh", "asdfghjkl", "zxcvbnm", "computer", "internet",
    "samsung", "google", "facebook", "pakistan", "lahore", "karachi",
}

# Reference sequences for detecting patterns like "abc", "123", "qwerty"
SEQUENCES = [
    string.ascii_lowercase,
    string.digits,
    "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
]
SEQUENCES += [s[::-1] for s in SEQUENCES]  # descending versions

# Undo common "leetspeak" substitutions: p@ssw0rd -> password
LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i",
                      "0": "o", "$": "s", "5": "s", "7": "t"})

LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]

# Assumed attacker speed for an offline attack against a fast hash (e.g. MD5
# or unsalted SHA-1) on GPUs: ~10 billion guesses per second.
GUESSES_PER_SECOND = 1e10

USE_COLOUR = sys.stdout.isatty()
def _c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOUR else text


# ------------------------------------------------------------- analysis ----
def is_common(password):
    """True if the password (or a leetspeak / trailing-digits variant) is a known common one."""
    low = password.lower()
    candidates = {low, low.translate(LEET)}
    for c in list(candidates):
        candidates.add(c.rstrip(string.digits + string.punctuation))
    return any(c and c in COMMON_PASSWORDS for c in candidates)


def character_pool(password):
    """Size of the alphabet an attacker would need to brute-force this password."""
    pool = 0
    if any(c.islower() and c.isascii() for c in password):
        pool += 26
    if any(c.isupper() and c.isascii() for c in password):
        pool += 26
    if any(c.isdigit() and c.isascii() for c in password):
        pool += 10
    if any(c in string.punctuation or c == " " for c in password):
        pool += 33
    if any(not c.isascii() for c in password):
        pool += 20  # rough allowance for non-ASCII characters
    return pool


def find_patterns(password):
    """
    Return (redundant_mask, issues).
    redundant_mask[i] is True when character i adds (almost) no entropy because
    it is part of a repeat ("aaa") or a sequence ("abc", "321", "qwerty").
    """
    n = len(password)
    low = password.lower()
    redundant = [False] * n
    issues = []

    for m in re.finditer(r"(.)\1{2,}", password):
        for k in range(m.start() + 1, m.end()):
            redundant[k] = True
        issues.append(f"repeated characters ('{m.group()}')")

    for ref in SEQUENCES:
        i = 0
        while i < n:
            j = i + 1
            while j <= n and low[i:j] in ref:
                j += 1
            run = j - 1 - i  # longest sequence match starting at i
            if run >= 3:
                for k in range(i + 1, i + run):
                    redundant[k] = True
                issues.append(f"predictable sequence ('{password[i:i + run]}')")
                i += run
            else:
                i += 1

    # remove duplicate messages but keep order
    issues = list(dict.fromkeys(issues))
    return redundant, issues


def format_duration(seconds):
    if seconds < 1:
        return "instantly"
    units = [("second", 1), ("minute", 60), ("hour", 3600), ("day", 86400),
             ("year", 31557600), ("century", 31557600 * 100)]
    name, size = units[0]
    for unit_name, unit_size in units:
        if seconds >= unit_size:
            name, size = unit_name, unit_size
    value = seconds / size
    if name == "century" and value >= 1e6:
        return "millions of centuries or more"
    value = int(value)
    if value == 1:
        return f"1 {name}"
    plural = "centuries" if name == "century" else f"{name}s"
    return f"{value:,} {plural}"


def crack_time(entropy_bits):
    """Average time to crack: half the search space at GUESSES_PER_SECOND."""
    if entropy_bits > 200:
        return format_duration(float("1e30"))
    seconds = (2 ** entropy_bits) / 2 / GUESSES_PER_SECOND
    return format_duration(seconds)


def analyze(password):
    n = len(password)
    pool = character_pool(password)
    redundant, issues = find_patterns(password)
    effective_len = sum(1 for r in redundant if not r)
    entropy = effective_len * math.log2(pool) if pool else 0.0

    common = is_common(password)
    if common:
        entropy = min(entropy, 10.0)  # an attacker tries these first

    # Score from entropy
    if entropy < 28:
        score = 0
    elif entropy < 36:
        score = 1
    elif entropy < 60:
        score = 2
    elif entropy < 80:
        score = 3
    else:
        score = 4
    if n < 8:
        score = min(score, 1)
    if common:
        score = 0

    # Feedback
    feedback = []
    if n == 0:
        feedback.append("Password is empty.")
    if common:
        feedback.append("This is a very common password (or a trivial variation of one).")
    if 0 < n < 12:
        feedback.append("Use at least 12 characters; length matters most.")
    if n > 0:
        missing = []
        if not any(c.islower() for c in password):
            missing.append("lowercase letters")
        if not any(c.isupper() for c in password):
            missing.append("uppercase letters")
        if not any(c.isdigit() for c in password):
            missing.append("digits")
        if not any(c in string.punctuation or c == " " for c in password):
            missing.append("symbols")
        if missing and n < 16:
            feedback.append("Consider adding: " + ", ".join(missing) + ".")
    for issue in issues:
        feedback.append(f"Avoid {issue}.")
    if score < 3 and n > 0:
        feedback.append("A random passphrase of 4+ unrelated words is strong and easy to remember.")

    return {
        "length": n,
        "pool_size": pool,
        "entropy_bits": round(entropy, 1),
        "score": score,
        "label": LABELS[score],
        "crack_time": crack_time(entropy),
        "common": common,
        "feedback": feedback,
    }


# --------------------------------------------------------- breach check ----
def breach_count(password, timeout=5):
    """
    Query Have I Been Pwned using k-anonymity: only the first 5 hex characters
    of the SHA-1 hash are sent. Returns how many times the password appears in
    known breaches (0 = not found). Raises RuntimeError if the lookup fails.
    (SHA-1 is required by this API; it is not used here for security.)
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "password-strength-checker-course-project",
                 "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise RuntimeError(f"breach lookup failed: {e}") from e

    for line in body.splitlines():
        found_suffix, _, count = line.partition(":")
        if found_suffix.strip() == suffix:
            return int(count)
    return 0


# ------------------------------------------------------------ generator ----
def generate_password(length=16):
    """Cryptographically secure random password containing all character types."""
    if length < 8:
        raise ValueError("length must be at least 8")
    alphabet = string.ascii_letters + string.digits + string.punctuation
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw)
                and any(c in string.punctuation for c in pw)):
            return pw


# ------------------------------------------------------------------ CLI ----
def print_report(result, breaches=None, breach_error=None):
    colours = ["31", "31", "33", "32", "32"]
    bar = "#" * (result["score"] + 1) + "-" * (4 - result["score"])
    print()
    print(f"  Strength : {_c(result['label'], colours[result['score']])}  [{bar}]  ({result['score']}/4)")
    print(f"  Length   : {result['length']} characters")
    print(f"  Entropy  : ~{result['entropy_bits']} bits")
    print(f"  Crack time (offline, fast hash): {result['crack_time']}")
    if breaches is not None:
        if breaches > 0:
            print(f"  Breaches : {_c(f'FOUND in {breaches:,} known breaches. Never use this password.', '31')}")
        else:
            print(f"  Breaches : {_c('not found in known breaches', '32')}")
    elif breach_error:
        print(f"  Breaches : {_c(breach_error, '33')}")
    if result["feedback"]:
        print("\n  Suggestions:")
        for item in result["feedback"]:
            print(f"   - {item}")
    print()


def main():
    p = argparse.ArgumentParser(description="Password strength checker")
    p.add_argument("--breach", action="store_true",
                   help="also check known breaches via Have I Been Pwned (needs internet)")
    p.add_argument("--stdin", action="store_true",
                   help="read the password from standard input instead of prompting")
    p.add_argument("--generate", type=int, metavar="LENGTH", nargs="?", const=16,
                   help="generate a secure random password (default length 16) and rate it")
    args = p.parse_args()

    if args.generate is not None:
        try:
            password = generate_password(args.generate)
        except ValueError as e:
            sys.exit(f"Error: {e}")
        print(f"Generated password: {password}")
    elif args.stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Enter password to check (hidden): ")

    result = analyze(password)

    breaches, breach_error = None, None
    if args.breach and password:
        try:
            breaches = breach_count(password)
        except RuntimeError as e:
            breach_error = f"could not check ({e})"
        if breaches:
            result["score"] = 0
            result["label"] = LABELS[0]

    print_report(result, breaches, breach_error)
    sys.exit(0 if result["score"] >= 3 else 1)


if __name__ == "__main__":
    main()
