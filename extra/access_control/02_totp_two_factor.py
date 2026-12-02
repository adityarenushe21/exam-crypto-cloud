# TOTP - the 6-digit code from Google/Microsoft Authenticator
# Real code in the project: nayan/controlcenter/totp.py
# Run: python extra/access_control/02_totp_two_factor.py

import base64
import hashlib
import hmac
import secrets
import struct


def generate_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def hotp(key, counter):
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    start = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[start:start + 4])[0] & 0x7FFFFFFF
    return str(number % 1_000_000).zfill(6)


def code_at(secret, unix_time):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    return hotp(key, int(unix_time) // 30)


def verify(secret, code, unix_time, last_step=None):
    now_step = int(unix_time) // 30
    for step in (now_step - 1, now_step, now_step + 1):       # allow 30 s clock difference
        if last_step is not None and step <= last_step:
            continue                                            # already used once
        if hmac.compare_digest(code_at(secret, step * 30), code):
            return step
    return None


def main():
    secret = generate_secret()
    t = 1_765_340_000
    code = code_at(secret, t)
    print("Secret (shown as QR once):", secret)
    print("Code on Ayu's phone      :", code)

    step = verify(secret, code, t)
    print("First login              :", "accepted" if step is not None else "rejected")
    print("Same code used again     :", "accepted" if verify(secret, code, t + 5, step) else "rejected")
    print("Code after 2 minutes     :", "accepted" if verify(secret, code, t + 120) else "rejected")
    print("Rohan guesses 000000     :", "accepted" if verify(secret, "000000", t) else "rejected")


if __name__ == "__main__":
    main()


# How it works
# ------------
# A password alone can be guessed or stolen. TOTP adds a second step: a code
# from the user's phone. Rohan would need both the password and the phone.
#
# Set-up: the server makes a random secret and shows it once as a QR code.
# Ayu scans it with Google Authenticator. Now the phone and the server both
# know the secret.
#
# Making a code:
# 1. counter = current time / 30   (so it changes every 30 seconds)
# 2. HMAC-SHA1(secret, counter)    -> 20 bytes
# 3. pick 4 of those bytes, turn them into a number, keep the last 6 digits
# The phone and the server do the same maths, so they get the same code
# without talking to each other.
#
# Extra rules in our code:
# - Codes from 30 seconds before or after are accepted (phone clocks drift).
# - A code can be used only once. If Rohan sees Ayu type it, he cannot reuse it.
# - After 5 wrong tries the account locks (see 04_account_lockout.py).
#
# This follows RFC 6238, the same standard all authenticator apps use.
