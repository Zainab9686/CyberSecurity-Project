# Password Strength Checker

A command-line tool (Python 3, no external libraries) that rates how strong a
password is, explains *why*, and can check whether it has appeared in a known
data breach. It also includes a secure random password generator.

## Usage

```bash
# Interactive (password is hidden while you type and never saved)
python3 password_checker.py

# Also check known data breaches (needs internet)
python3 password_checker.py --breach

# Generate a secure random password (default 16 chars) and rate it
python3 password_checker.py --generate
python3 password_checker.py --generate 24

# Read from standard input (useful for scripts)
echo "MyPassword" | python3 password_checker.py --stdin
```

Exit code is `0` for Strong / Very strong and `1` otherwise.

Example output:

```
  Strength : Very weak  [#----]  (0/4)
  Length   : 11 characters
  Entropy  : ~10.0 bits
  Crack time (offline, fast hash): instantly

  Suggestions:
   - This is a very common password (or a trivial variation of one).
   - Use at least 12 characters; length matters most.
   - Avoid predictable sequence ('123').
```

## What it checks

| Check | How |
|---|---|
| Length and character variety | Alphabet size (lower 26, upper 26, digits 10, symbols 33) |
| Entropy | `length x log2(alphabet size)`, in bits |
| Common passwords | Built-in list, including leetspeak (`p@ssw0rd`) and trailing digits (`password123`) |
| Sequences and keyboard walks | `abc`, `321`, `qwerty`, `asdf` (counted as nearly no extra entropy) |
| Repeats | `aaaa`, `1111` |
| Crack time | Average time at 10 billion guesses/second (offline attack on a fast hash such as MD5) |
| Data breaches (optional) | Have I Been Pwned API using k-anonymity |

Score: under 28 bits = Very weak, under 36 = Weak, under 60 = Fair,
under 80 = Strong, 80+ = Very strong. Passwords under 8 characters are
capped at Weak, and common passwords are always Very weak.

## Security design (good for your report)

- **Hidden input**: `getpass` is used, so the password is not echoed and does not
  end up in shell history (unlike passing it as a command-line argument).
- **Never stored or logged**: the password only lives in memory during the check.
- **k-anonymity for breach checks**: only the first 5 characters of the password's
  SHA-1 hash are sent to the API. The server returns all hash suffixes with that
  prefix and the comparison happens locally, so the password (and its full hash)
  never leaves your computer. SHA-1 is used only because the API requires it.
- **Secure generator**: uses Python's `secrets` module (cryptographically secure
  randomness), not `random`.
- **Fail-safe**: if the breach lookup fails (offline), the tool says so and
  continues instead of crashing.

## Running the tests

```bash
python3 -m unittest -v
```

## Limitations

- Entropy is estimated from character types and length. It **does not detect
  dictionary words or names** unless they are in the small built-in list, so a
  password like `Tr0ub4dor&3` looks stronger than it really is. Real tools such
  as `zxcvbn` use large word lists and statistical models.
- The common-password list is small (about 70 entries). A real tool would load
  millions of leaked passwords.
- Crack-time figures depend on the attacker model (hash type, hardware) and are
  only estimates. Slow hashes such as bcrypt or Argon2 make attacks far slower.
- Strength checking is not a substitute for unique passwords per site, a password
  manager and two-factor authentication.

## Possible extensions

- Load a large word list (for example RockYou) for the common-password check
- Add dictionary-word and date detection
- A tkinter or web GUI with a live strength meter
- Passphrase generator from a word list
