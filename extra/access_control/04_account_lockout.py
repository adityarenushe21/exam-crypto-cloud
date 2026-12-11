# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Account lockout: 5 wrong tries in 15 minutes locks the account for 15 minutes
# Real code in the project: control_center/controlcenter/users.py, auth.py, restrictions.py
# Run: python extra/access_control/04_account_lockout.py

from datetime import datetime, timedelta, timezone

WINDOW = timedelta(minutes=15)
LOCK_TIME = timedelta(minutes=15)


class Account:
    def __init__(self, name):
        self.name = name
        self.failures = []
        self.locked_until = None
        self.restricted = False            # set by an admin

    def login(self, password_ok, now):
        if self.restricted:
            return "ACCOUNT_RESTRICTED (by admin)"
        if self.locked_until and now < self.locked_until:
            return f"ACCOUNT_LOCKED until {self.locked_until:%H:%M}"
        if password_ok:
            self.failures = []
            return "SUCCESS"
        self.failures = [t for t in self.failures if now - t <= WINDOW] + [now]
        if len(self.failures) >= 5:
            self.locked_until = now + LOCK_TIME
            self.failures = []
            return f"LOGIN_FAILED -> now LOCKED until {self.locked_until:%H:%M}"
        return f"LOGIN_FAILED ({len(self.failures)}/5)"


def main():
    t = datetime(2026, 12, 10, 3, 0, tzinfo=timezone.utc)
    ayu = Account("ayu")
    print("Rohan keeps guessing Ayu's password:")
    for i in range(6):
        print(f"  {t + timedelta(minutes=i):%H:%M} ->", ayu.login(False, t + timedelta(minutes=i)))
    print(f"  {t + timedelta(minutes=8):%H:%M} right password ->", ayu.login(True, t + timedelta(minutes=8)))
    print(f"  {t + timedelta(minutes=20):%H:%M} right password ->", ayu.login(True, t + timedelta(minutes=20)))

    print("\nAdmin restricts the account after an AI alert:")
    ayu.restricted = True
    print("  login ->", ayu.login(True, t + timedelta(minutes=30)))


if __name__ == "__main__":
    main()


# How it works
# ------------
# Rule
# - 5 wrong tries in 15 minutes -> locked for 15 minutes.
#
# Steps
# 1. Every wrong password / wrong code is saved with its time.
# 2. Only the last 15 minutes are counted.
# 3. At 5 -> lock for 15 minutes.
# 4. While locked, even the right password is refused.
# 5. Correct login -> counter reset.
#
# Why not lock forever
# - Rohan could lock every officer out on exam day.
# - 15 minutes slows guessing but users recover alone.
#
# Limit (stated openly)
# - Very slow guessing (1 try / 4 min) never reaches 5.
# - But that is only about 360 tries a day -> useless vs password + TOTP.
#
# Restriction (different)
# - Admin blocks an account (after an AI alert).
# - Human decision, recorded with who and why.
