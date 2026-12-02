# Staying logged in (sessions) and who is allowed to do what (roles)
# Real code in the project: nayan/controlcenter/sessions.py, aditya/examcrypto/authz.py
# Run: python extra/access_control/03_sessions_and_roles.py

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

IDLE = timedelta(minutes=30)
MAX_TIME = timedelta(hours=8)

ALLOWED = {
    "seal": {"exam_authority"},
    "release": {"release_officer"},
    "read_events": {"admin", "auditor"},
}


def h(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Sessions:
    def __init__(self):
        self.store = {}                         # we keep only the hash of each token

    def create(self, user, role, now):
        token = secrets.token_urlsafe(32)
        self.store[h(token)] = {"user": user, "role": role, "created": now, "seen": now}
        return token

    def check(self, token, now):
        s = self.store.get(h(token))
        if not s:
            return None
        if now - s["seen"] > IDLE or now - s["created"] > MAX_TIME:
            del self.store[h(token)]
            return None
        s["seen"] = now
        return s

    def logout(self, token):
        self.store.pop(h(token), None)


def allowed(role, action):
    return role in ALLOWED.get(action, set())


def main():
    t0 = datetime(2026, 12, 10, 3, 0, tzinfo=timezone.utc)
    s = Sessions()
    token = s.create("ayu", "release_officer", t0)
    print("After 10 min         :", "valid" if s.check(token, t0 + timedelta(minutes=10)) else "expired")
    print("After 35 min idle    :", "valid" if s.check(token, t0 + timedelta(minutes=45)) else "expired (idle > 30 min)")

    token2 = s.create("ayu", "release_officer", t0)
    t = t0
    for _ in range(20):                      # active every 25 min for more than 8 hours
        t += timedelta(minutes=25)
        alive = s.check(token2, t)
    print("Active for 8h20m     :", "valid" if alive else "expired (absolute limit 8 h)")

    token3 = s.create("ayu", "release_officer", t0)
    s.logout(token3)
    print("After logout         :", "valid" if s.check(token3, t0) else "rejected")
    print()
    for role, action in [("release_officer", "release"), ("exam_authority", "release"),
                         ("admin", "release"), ("exam_authority", "seal")]:
        print(f"{role:<16} -> {action:<12}:", "ALLOWED" if allowed(role, action) else "ROLE_NOT_ALLOWED")


if __name__ == "__main__":
    main()


# How it works
# ------------
# Sessions:
# After login (password + 6-digit code) the server gives the browser a long
# random token. The browser sends it with every request.
# - The token is 32 random bytes, impossible to guess.
# - The server saves only the SHA-256 of the token, so a leaked server table is
#   useless.
# - 30 minutes without activity -> logged out.
# - 8 hours in total -> logged out, even if active.
# - Logout, or an admin restricting the account, ends it immediately.
#
# Roles (who can do what):
#   exam_authority  - uploads (seals) papers
#   release_officer - releases papers at exam time
#   admin           - manages users
#   auditor         - can only read the logs
# The person who uploads cannot release, and the admin cannot release either.
# Anything else gets ROLE_NOT_ALLOWED, and it is written to the audit log.
#
# Example: Ayu goes for tea for 40 minutes and has to log in again. Rohan, who
# is an exam authority, clicks Release and gets ROLE_NOT_ALLOWED.
