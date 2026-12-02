# Storing login passwords safely with scrypt, plus the password rules
# Real code in the project: nayan/controlcenter/passwords.py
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
# We never save the real password. We only save a scrypt hash of it.
#
# - When a user signs up, we make a random salt and run scrypt(password, salt).
#   We save "scrypt$settings$salt$hash".
# - When they log in, we run scrypt again on what they typed (same salt) and
#   compare. compare_digest takes the same time whether the first byte or the
#   last byte is wrong, so timing does not give anything away.
#
# Why scrypt and not just SHA-256? SHA-256 is very fast, so an attacker who
# steals the file can try millions of guesses per second. scrypt is slow on
# purpose and needs about 16 MB of memory per guess, so guessing becomes very
# slow. The salt makes the same password look different for every user.
#
# Password rules (checked when a password is set):
# at least 10 characters, not containing the username, not a common password,
# and at least two kinds of characters.
#
# Also: if the username does not exist, the real code still runs scrypt on a
# dummy hash, so Rohan cannot tell from the speed which usernames are real.
