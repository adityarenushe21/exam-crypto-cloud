# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: session tokens (hashed, idle + absolute timeout) and role-based access
# Part of: access control and dashboard (Nayan D. Padghan)
# Real project code: nayan/controlcenter/sessions.py, aditya/examcrypto/authz.py
#
# Run:  python extra/access_control/03_sessions_and_roles.py   (standard library only)

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

IDLE, ABSOLUTE = timedelta(minutes=30), timedelta(hours=8)

# Who may do what (role-based access control, RBAC)
ALLOWED_ROLES = {
    "seal": {"exam_authority"},
    "verify": {"exam_authority", "release_officer", "admin", "auditor"},
    "release": {"release_officer"},
    "read_events": {"admin", "auditor"},
    "anchor_events": {"admin"},
}


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class SessionManager:
    def __init__(self):
        self.sessions = {}                       # SHA-256(token) -> session data

    def create(self, username, role, now):
        token = secrets.token_urlsafe(32)        # 256 random bits, given to the browser
        self.sessions[_h(token)] = {"username": username, "role": role, "created": now, "seen": now}
        return token

    def resolve(self, token, now):
        s = self.sessions.get(_h(token or ""))
        if not s:
            return None
        if now - s["seen"] > IDLE or now - s["created"] > ABSOLUTE:
            del self.sessions[_h(token)]
            return None
        s["seen"] = now                          # activity extends the idle timer
        return s

    def revoke(self, token):
        self.sessions.pop(_h(token or ""), None)


def allowed(role, action) -> bool:
    return role in ALLOWED_ROLES.get(action, set())


def main():
    t0 = datetime(2026, 12, 10, 3, 0, tzinfo=timezone.utc)
    sm = SessionManager()
    token = sm.create("ayu", "release_officer", t0)
    print("Token for browser    :", token)
    print("Stored on server     :", list(sm.sessions)[0], "(only the SHA-256)")

    print("After 10 min         :", "valid" if sm.resolve(token, t0 + timedelta(minutes=10)) else "expired")
    print("After 35 min idle    :", "valid" if sm.resolve(token, t0 + timedelta(minutes=45)) else
          "expired (idle > 30 min)")

    token2 = sm.create("ayu", "release_officer", t0)
    t = t0
    for _ in range(20):                              # active every 25 minutes for 8+ hours
        t += timedelta(minutes=25)
        alive = sm.resolve(token2, t)
    print("Active for 8h20m     :", "valid" if alive else "expired (absolute limit 8 h)")

    token3 = sm.create("ayu", "release_officer", t0)
    sm.revoke(token3)
    print("After logout         :", "valid" if sm.resolve(token3, t0) else "rejected")
    print("Random guessed token :", "valid" if sm.resolve(secrets.token_urlsafe(32), t0) else "rejected")

    print()
    for role, action in [("release_officer", "release"), ("exam_authority", "release"),
                         ("admin", "release"), ("exam_authority", "seal"), ("auditor", "read_events")]:
        print(f"{role:<16} -> {action:<12}:", "ALLOWED" if allowed(role, action) else "ROLE_NOT_ALLOWED")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# SESSIONS: STAYING LOGGED IN SAFELY
#   After a successful login (password + TOTP) the server creates a session token and
#   sends it to the browser. Every later request carries it in the Authorization header.
#
#   1. Unguessable: secrets.token_urlsafe(32) = 256 bits from the operating system's
#      secure random generator. Guessing one is like guessing an AES-256 key.
#   2. Stored as a hash: the server keeps only SHA-256(token). If the server's session
#      table leaked, the attacker could not use those hashes as tokens. (A fast hash is
#      fine here because the token is random, not a human password.)
#   3. Idle timeout 30 minutes: forgotten open laptops get logged out.
#   4. Absolute timeout 8 hours: even an active session must log in again, so a stolen
#      token cannot live forever.
#   5. Logout and admin "restrict" revoke tokens immediately.
#
# ROLE-BASED ACCESS CONTROL (RBAC)
#   Every user has one role. Every action lists which roles may do it.
#     exam_authority  - seals (uploads) papers
#     release_officer - releases papers at exam time
#     admin           - manages users, restrictions, anchoring
#     auditor         - read-only: audit log and status
#   Separation of duties: the person who UPLOADS a paper cannot RELEASE it, and the
#   admin cannot release either. Any other request gets ROLE_NOT_ALLOWED, which is
#   logged and counted by the AI (ROLE_PROBING rule after 3 in an hour).
#
# WEB HARDENING IN THE DASHBOARD (same module)
#   Content-Security-Policy header (blocks injected scripts), and the browser keeps the
#   token in sessionStorage for that one tab only (gone when the tab closes), never in
#   localStorage. The server re-checks the role on every call: hiding a button in the
#   page is NOT security.
#
# EXAMPLE STORY
#   Ayu logs in at 09:30 and gets a token. She goes for tea and comes back at 10:05: the
#   token expired (idle) and she logs in again. Rohan, logged in as an exam authority,
#   clicks Release: ROLE_NOT_ALLOWED, and the attempt is in the audit log.
# =====================================================================================
