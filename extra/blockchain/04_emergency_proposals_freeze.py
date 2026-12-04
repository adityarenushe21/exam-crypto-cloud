# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Emergency votes by custodians: freeze needs 2 of 5, everything else needs 3 of 5
# Real code in the project: blockchain/examvault/blockchain/contracts/ExamVault.sol (propose, voteProposal)
# Run: python extra/blockchain/04_emergency_proposals_freeze.py


class Revert(Exception):
    pass


TTL = 3600          # a proposal expires after 1 hour


class Paper:
    def __init__(self):
        self.custodians = ["C1", "C2", "C3", "C4", "C5"]
        self.status = "Sealed"
        self.release = 1000
        self.round = 0


class Proposals:
    def __init__(self, paper):
        self.p = paper
        self.list = []
        self.now = 0

    def precheck(self, action, new_time=None):
        if action == "Freeze" and self.p.status != "Sealed":
            raise Revert("BadState (only a Sealed paper can be frozen)")
        if action == "Unfreeze" and self.p.status != "Frozen":
            raise Revert("BadState (only a Frozen paper can be unfrozen)")
        if action == "Reschedule" and new_time <= self.p.release:
            raise Revert("BadParam (you can only move the exam LATER)")

    def propose(self, who, action, new_time=None):
        if who not in self.p.custodians:
            raise Revert("NotAuthorizedToPropose")
        self.precheck(action, new_time)
        self.list.append({"action": action, "votes": set(), "done": False, "expires": self.now + TTL,
                          "round": self.p.round, "new_time": new_time})
        pid = len(self.list)
        return f"proposal #{pid} created, " + self.vote(who, pid)

    def vote(self, who, pid):
        pr = self.list[pid - 1]
        if pr["done"]:
            raise Revert("AlreadyExecuted")
        if self.now > pr["expires"]:
            raise Revert("Expired")
        if pr["round"] != self.p.round:
            raise Revert("Stale (the paper changed since this proposal)")
        if who not in self.p.custodians:
            raise Revert("NotCustodian")
        if who in pr["votes"]:
            raise Revert("AlreadyVoted")
        pr["votes"].add(who)
        need = 2 if pr["action"] == "Freeze" else 3
        if len(pr["votes"]) >= need:
            pr["done"] = True
            if pr["action"] == "Freeze":
                self.p.status = "Frozen"
            elif pr["action"] == "Unfreeze":
                self.p.status = "Sealed"
            elif pr["action"] == "Reschedule":
                self.p.release = pr["new_time"]
            self.p.round += 1
        return f"{len(pr['votes'])}/{need} votes"


def step(label, fn, *args):
    try:
        print(f"{label:<36}: {fn(*args)}")
    except Revert as e:
        print(f"{label:<36}: REVERT {e}")


def main():
    paper = Paper()
    g = Proposals(paper)
    print("08:30 - rumour that CS301 has leaked.\n")
    step("C1 proposes Freeze", g.propose, "C1", "Freeze")
    step("C3 proposes Unfreeze (too early)", g.propose, "C3", "Unfreeze")
    step("C2 votes yes", g.vote, "C2", 1)
    print(f"{'Status':<36}: {paper.status}  (2 of 5 were enough)\n")

    step("Rohan proposes Unfreeze", g.propose, "Rohan", "Unfreeze")
    step("C4 proposes Unfreeze", g.propose, "C4", "Unfreeze")
    step("C5 votes yes", g.vote, "C5", 2)
    print(f"{'Status':<36}: {paper.status}  (unfreeze needs 3)")
    step("C1 votes yes", g.vote, "C1", 2)
    print(f"{'Status':<36}: {paper.status}\n")

    step("C2 wants the exam EARLIER", g.propose, "C2", "Reschedule", 900)
    step("C2 wants the exam at 11:00", g.propose, "C2", "Reschedule", 1100)
    g.now += TTL + 1
    step("C3 votes 2 hours later", g.vote, "C3", 3)


if __name__ == "__main__":
    main()


# How it works
# ------------
# Why
# - Leak rumour, wrong paper, exam moved, custodian leaves.
# - Changes must be possible, but never by one person.
#
# Actions and votes needed
# - Freeze -> 2 of 5
# - Unfreeze -> 3 of 5
# - Reschedule (later only) -> 3 of 5
# - Revoke (replace paper) -> 3 of 5
# - RotateCustodian -> 3 of 5
# - MarkCompromised -> 3 of 5
#
# Rule
# - Easy to stop (2). Hard to undo (3).
#
# Steps
# 1. A custodian proposes (own vote counts).
# 2. Others vote, once each.
# 3. Enough votes -> action happens.
# 4. Proposals expire.
# 5. After any action, old open proposals become invalid.
#
# On the dashboard
# - Frozen paper shows BLOCKED. Release is refused.
