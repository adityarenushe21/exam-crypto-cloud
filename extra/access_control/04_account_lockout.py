# Account lockout: 5 wrong tries in 15 minutes locks the account for 15 minutes
# Real code in the project: nayan/controlcenter/users.py, auth.py, restrictions.py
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
# Every wrong password (or wrong 6-digit code) is remembered with its time.
# We only count the ones from the last 15 minutes. When there are 5, the account
# is locked for 15 minutes. While locked, even the correct password is refused,
# so Rohan cannot keep guessing.
#
# Why not lock forever? Then Rohan could lock every officer out on exam morning
# just by typing wrong passwords. 15 minutes is enough to slow guessing down a
# lot, and real users get back in on their own.
#
# Note: someone guessing very slowly (one try every 4 minutes) never hits 5 in
# 15 minutes. But that is only about 360 guesses a day, which is useless against
# a 10-character password plus a TOTP code, and every failure is still logged
# for the AI.
#
# Restriction is different: an admin blocks an account, usually after checking
# an AI alert. It is a human decision and every restrict/unrestrict is recorded
# with who did it and why.
#
# Every failed login also goes into the audit log, where the AI counts them.
