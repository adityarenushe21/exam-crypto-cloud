# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: TOTP two-factor codes (RFC 6238 / RFC 4226) with replay protection
# Part of: access control and dashboard (Nayan D. Padghan)
# Real project code: nayan/controlcenter/totp.py
#
# Run:  python extra/access_control/02_totp_two_factor.py   (standard library only)

import base64
import hashlib
import hmac
import secrets
import struct

STEP, DIGITS, WINDOW = 30, 6, 1


def generate_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret_b32: str) -> bytes:
    return base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))


def hotp(key: bytes, counter: int) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()   # 20 bytes
    offset = mac[-1] & 0x0F                                                   # dynamic truncation
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS
    return str(code).zfill(DIGITS)


def code_at(secret: str, unix_time: float) -> str:
    return hotp(_key(secret), int(unix_time) // STEP)


def verify(secret: str, code: str, unix_time: float, last_step=None):
    now_step = int(unix_time) // STEP
    for step in range(now_step - WINDOW, now_step + WINDOW + 1):
        if last_step is not None and step <= last_step:
            continue                                   # already used -> replay
        if hmac.compare_digest(hotp(_key(secret), step), code):
            return step
    return None


def main():
    # RFC 6238 official test vector: secret "12345678901234567890", time 59 -> 94287082 (8 digits)
    key = b"12345678901234567890"
    mac = hmac.new(key, struct.pack(">Q", 59 // 30), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    print("RFC 6238 test vector :", str((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF)
                                      % 10 ** 8).zfill(8), "(expected 94287082)")

    secret = generate_secret()                         # shown once as a QR code / text
    t = 1_765_340_000                                  # a fixed moment for the demo
    code = code_at(secret, t)
    print("Secret (base32)      :", secret)
    print("Code on Ayu's phone  :", code)

    step = verify(secret, code, t)
    print("Login 1              :", "accepted" if step is not None else "rejected")
    print("Same code reused     :", "accepted" if verify(secret, code, t + 5, last_step=step) else
          "rejected (replay protection)")
    print("Code 20 s later      :", "accepted" if verify(secret, code, t + 20) is not None else "rejected",
          "(+-1 step clock drift allowed)")
    print("Code 2 minutes later :", "accepted" if verify(secret, code, t + 120) is not None else "rejected")
    print("Rohan's guess 000000 :", "accepted" if verify(secret, "000000", t) is not None else "rejected")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHY TWO FACTORS
#   A password is "something you know". It can be guessed, phished or reused from another
#   site. TOTP adds "something you have": the phone with the authenticator app. Rohan
#   needs both.
#
# SET-UP (once per user)
#   The server creates a random 20-byte secret, shows it as base32 text or a QR code
#   (otpauth://totp/ExamCryptoCloud:ayu?secret=...&digits=6&period=30), and stores it.
#   Ayu scans it with Google or Microsoft Authenticator. Now phone and server share the
#   secret and never send it again.
#
# HOTP (RFC 4226): a code from a counter
#   1. mac = HMAC-SHA1(secret, counter as 8 bytes)           -> 20 bytes
#   2. Dynamic truncation: offset = last 4 bits of mac (0-15); take 4 bytes at that
#      offset, clear the top bit                            -> a 31-bit number
#   3. code = number mod 10^6, padded to 6 digits.
#
# TOTP (RFC 6238): the counter is the TIME
#   counter = floor(unix_time / 30). Every 30 seconds both phone and server compute the
#   same new code, without talking to each other.
#
# CLOCK DRIFT WINDOW
#   Phones' clocks can be a little off, so the server accepts the previous, current and
#   next step (+-30 s). Anything older is rejected.
#
# REPLAY PROTECTION
#   The server remembers the last accepted step for each user. A code for that step or an
#   earlier one is refused, even if still inside the window. If Rohan watches Ayu type a
#   code, he cannot reuse it.
#
# BRUTE FORCE
#   1,000,000 possible codes, at most 3 valid at a time. Combined with the account lockout
#   (5 failures in 15 minutes, see 04_account_lockout.py) guessing is hopeless.
#
# WHY SHA-1 IS FINE HERE
#   SHA-1 collisions do not matter for HMAC; HMAC-SHA1 is still secure, and SHA-1 is what
#   every authenticator app uses by default.
#
# EXAMPLE STORY
#   Rohan learns Ayu's password. At login the dashboard asks for the 6-digit code. Rohan
#   does not have Ayu's phone, so his guesses fail, and after 5 failures the account locks.
# =====================================================================================
