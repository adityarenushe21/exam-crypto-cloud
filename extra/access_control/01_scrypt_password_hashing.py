# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Storing login passwords safely with scrypt, plus the password rules
# Real code in the project: control_center/controlcenter/passwords.py
# Run: python extra/access_control/01_scrypt_password_hashing.py

import base64
import hashlib
import hmac
import os

COMMON = {"password123", "1234567890", "admin12345", "exam123456"}


def hash_password(password):
    salt = os.urandom(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def verify_password(password, stored):
    _, n, r, p, salt, saved = stored.split("$")
    h = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32)
    return hmac.compare_digest(h, base64.b64decode(saved))


def policy_problems(password, username=""):
    problems = []
    if len(password) < 10:
        problems.append("at least 10 characters")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    if password.lower() in COMMON:
        problems.append("too common")
    kinds = sum(any(f(c) for c in password) for f in (str.islower, str.isupper, str.isdigit,
                                                       lambda c: not c.isalnum()))
    if kinds < 2:
        problems.append("mix at least two of: small letters, capitals, digits, symbols")
    return problems


def main():
    stored = hash_password("Officer@2026")
    print("Saved in users.json :", stored[:50], "...")
    print("Right password      :", verify_password("Officer@2026", stored))
    print("Wrong password      :", verify_password("officer@2026", stored))
    print()
    for pw in ["short1", "password123", "aaaaaaaaaaaa", "ayu-secret-ayu", "Officer@2026"]:
        print(f"Password '{pw}':", policy_problems(pw, "ayu") or "OK")


if __name__ == "__main__":
    main()


# How it works
# ------------
# Rule
# - Never save the real password. Save only a scrypt hash.
#
# Sign-up
# 1. Make a random 16-byte salt.
# 2. scrypt(password, salt) -> hash.
# 3. Save "scrypt$settings$salt$hash".
#
# Login
# 1. Read salt from the saved line.
# 2. scrypt(typed password, salt).
# 3. Compare with compare_digest (same time for every mismatch).
#
# Why scrypt, not SHA-256
# - SHA-256 is fast -> millions of guesses per second.
# - scrypt is slow + needs about 16 MB per guess.
# - Salt -> same password looks different for each user.
#
# Password rules
# - At least 10 characters.
# - No username inside.
# - Not a common password.
# - At least 2 kinds of characters.
#
# Extra
# - Unknown username still runs scrypt -> Rohan cannot tell which users exist.
