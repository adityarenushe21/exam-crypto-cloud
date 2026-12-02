# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: account lockout (sliding window) and admin restrictions
# Part of: access control and dashboard (Nayan D. Padghan)
# Real project code: nayan/controlcenter/users.py, auth.py, restrictions.py
#
# Run:  python extra/access_control/04_account_lockout.py   (standard library only)

from datetime import datetime, timedelta, timezone

MAX_FAILURES, FAILURE_WINDOW, LOCK_TIME = 5, timedelta(minutes=15), timedelta(minutes=15)


class Account:
    def __init__(self, name):
        self.name, self.failures, self.locked_until, self.restricted = name, [], None, False

    def login(self, password_ok: bool, now: datetime) -> str:
        if self.restricted:
            return "ACCOUNT_RESTRICTED (admin decision)"
        if self.locked_until and now < self.locked_until:
            return f"ACCOUNT_LOCKED until {self.locked_until:%H:%M}"
        if password_ok:
            self.failures = []
            return "SUCCESS"
        # sliding window: keep only failures from the last 15 minutes, add this one
        self.failures = [t for t in self.failures if now - t <= FAILURE_WINDOW] + [now]
        if len(self.failures) >= MAX_FAILURES:
            self.locked_until, self.failures = now + LOCK_TIME, []
            return f"LOGIN_FAILED -> now LOCKED until {self.locked_until:%H:%M}"
        return f"LOGIN_FAILED ({len(self.failures)}/{MAX_FAILURES})"


def main():
    t = datetime(2026, 12, 10, 3, 0, tzinfo=timezone.utc)
    ayu = Account("ayu")
    print("Rohan guesses Ayu's password:")
    for i in range(6):
        print(f"  {t + timedelta(minutes=i):%H:%M}  ->", ayu.login(False, t + timedelta(minutes=i)))
    print(f"  {t + timedelta(minutes=8):%H:%M}  correct password ->", ayu.login(True, t + timedelta(minutes=8)))
    print(f"  {t + timedelta(minutes=20):%H:%M}  correct password ->", ayu.login(True, t + timedelta(minutes=20)))

    print("\nSlow guessing (one every 4 minutes) never reaches 5 inside 15 minutes:")
    slow = Account("slow")
    for i in range(6):
        print(f"  {t + timedelta(minutes=4 * i):%H:%M}  ->", slow.login(False, t + timedelta(minutes=4 * i)))

    print("\nAfter an AI alert an admin restricts the account:")
    ayu.restricted = True
    print("  login ->", ayu.login(True, t + timedelta(minutes=30)))


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# GOAL
#   Stop online password guessing ("brute force") without permanently locking out real
#   users.
#
# THE RULE: 5 FAILURES IN 15 MINUTES -> LOCKED FOR 15 MINUTES
#   - Each failed login (wrong password OR wrong/replayed TOTP code) records a timestamp.
#   - SLIDING WINDOW: on every failure, timestamps older than 15 minutes are dropped and
#     the new one is added. If 5 remain, the account is locked for 15 minutes.
#   - While locked, even the CORRECT password is refused (ACCOUNT_LOCKED), so Rohan
#     cannot keep guessing and get lucky.
#   - A successful login clears the failure list.
#   - Limitation, shown honestly in the demo: a slow guesser (one try every 4 minutes)
#     never has 5 failures inside any 15-minute window, so he is NOT locked. But he is
#     limited to about 360 guesses a day, which is useless against a 10-character
#     password plus a TOTP code, and his failures are still logged for the AI.
#
# WHY A TIME LIMIT, NOT A PERMANENT LOCK?
#   A permanent lock would let Rohan lock every officer out on exam morning just by typing
#   wrong passwords (a denial-of-service). 15 minutes slows guessing to a crawl while real
#   users recover by themselves.
#
# SAME MESSAGE FOR EVERY FAILURE
#   Unknown user, wrong password and disabled account all return "login failed" and take
#   the same time, so Rohan learns nothing about which accounts exist.
#
# RESTRICTIONS (a HUMAN decision)
#   Separate from the automatic lockout: an admin can RESTRICT an account, usually after
#   reviewing a HIGH alert from Ansh's AI. A restriction can be time-limited or
#   indefinite, every restrict/lift is kept in an append-only file with who and why, and
#   restricted accounts are refused on every API call and their sessions revoked. The AI
#   only RECOMMENDS; a person decides.
#
# EVERY FAILURE IS AN EVENT
#   LOGIN_FAILED, ACCOUNT_LOCKED, MFA_REQUIRED go into the signed audit log, where the AI
#   counts them (auth_fail_10m feature, AUTH_FAILURE_BURST rule at 8 in 10 minutes).
# =====================================================================================
