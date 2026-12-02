# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: password hashing with scrypt + password policy
# Part of: access control and dashboard (Nayan D. Padghan)
# Real project code: nayan/controlcenter/passwords.py
#
# Run:  python extra/access_control/01_scrypt_password_hashing.py   (standard library only)

import base64
import hashlib
import hmac
import os

N, R, P, DKLEN, SALT_BYTES = 2 ** 14, 8, 1, 32, 16
MIN_LENGTH = 10
COMMON = {"password123", "1234567890", "admin12345", "exam123456"}


def hash_password(password: str) -> str:
    salt = os.urandom(SALT_BYTES)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, dklen=DKLEN)
    b = lambda x: base64.b64encode(x).decode()
    return f"scrypt${N}${R}${P}${b(salt)}${b(dk)}"


def verify_password(password: str, stored: str) -> bool:
    algo, n, r, p, salt_b64, dk_b64 = stored.split("$")
    dk = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64),
                        n=int(n), r=int(r), p=int(p), dklen=DKLEN)
    return hmac.compare_digest(dk, base64.b64decode(dk_b64))      # constant-time compare


def policy_problems(password: str, username: str = "") -> list[str]:
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"at least {MIN_LENGTH} characters")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    if password.lower() in COMMON:
        problems.append("too common")
    classes = sum(any(f(c) for c in password)
                  for f in (str.islower, str.isupper, str.isdigit, lambda c: not c.isalnum()))
    if classes < 2:
        problems.append("mix at least two of: lowercase, uppercase, digits, symbols")
    return problems


def main():
    stored = hash_password("Officer@2026")
    print("Stored in users.json :", stored[:60], "...")
    print("Right password       :", verify_password("Officer@2026", stored))
    print("Wrong password       :", verify_password("officer@2026", stored))

    print("Same password again  :", hash_password("Officer@2026")[:60], "...")
    print("  -> different, because each hash has its own random salt")

    for pw in ["short1", "password123", "aaaaaaaaaaaa", "ayu-secret-ayu", "Officer@2026"]:
        print(f"Policy '{pw}':", policy_problems(pw, "ayu") or "OK")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# RULE NUMBER ONE: NEVER STORE PASSWORDS
#   ExamVault stores only a password HASH. If users.json is stolen, the attacker does not
#   get anyone's password directly.
#
# WHY NOT JUST SHA-256(password)?
#   SHA-256 is designed to be FAST. A gaming GPU computes billions per second, so every
#   common password can be tried in seconds. Also, two users with the same password would
#   have the same hash, revealing that fact.
#
# SCRYPT FIXES BOTH (RFC 7914)
#   1. SALT: 16 random bytes per user, stored with the hash. Same password -> different
#      hash. Pre-computed tables ("rainbow tables") become useless.
#   2. SLOW + MEMORY-HARD: N = 2^14 means a table of 16,384 blocks of 1 KB (16 MB) must be
#      built and randomly read for every single guess. Guessing becomes thousands of times
#      slower, and GPUs/ASICs lose most of their advantage because memory is expensive.
#   (How scrypt works inside is explained in extra/crypto/06_scrypt_key_protection.py.)
#
# STORED FORMAT
#   scrypt$16384$8$1$<salt base64>$<hash base64>
#   The parameters are stored WITH each hash, so they can be raised later; old accounts
#   still verify with their old parameters.
#
# VERIFYING A LOGIN
#   Read the salt and parameters from the stored string, run scrypt on the typed password,
#   and compare with hmac.compare_digest. A normal == stops at the first different byte, so
#   the time taken could leak how many bytes matched; compare_digest always takes the same
#   time ("constant-time comparison").
#
# NO USERNAME ENUMERATION
#   For unknown usernames the real code still runs scrypt against a dummy hash, so a wrong
#   username and a wrong password take the same time and return the same "login failed"
#   message. Rohan cannot find out which usernames exist.
#
# PASSWORD POLICY (checked when a password is set)
#   - at least 10 characters
#   - must not contain the username
#   - not in a list of common passwords
#   - at least two character types (lowercase, uppercase, digits, symbols)
#
# EXAMPLE STORY
#   Ayu's password "Officer@2026" is stored as a long scrypt string. Rohan steals the
#   file and tries a million guesses: with scrypt that takes him hours per user instead
#   of a fraction of a second, and the policy already blocked the easiest guesses.
# =====================================================================================
