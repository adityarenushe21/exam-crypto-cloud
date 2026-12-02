# Emergency votes by custodians: freeze needs 2 of 5, everything else needs 3 of 5
# Real code in the project: harsh/examvault/blockchain/contracts/ExamVault.sol (propose, voteProposal)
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
# Sometimes plans change before an exam: a leak rumour, a wrong paper, the exam
# is postponed, or a custodian leaves. These changes must be possible, but no
# single person should be able to make them.
#
# Actions custodians can vote on:
#   Freeze          - stop all releases now                  needs 2 of 5
#   Unfreeze        - back to normal                         needs 3 of 5
#   Reschedule      - move the exam time, only LATER         needs 3 of 5
#   Revoke          - replace the paper with a new one       needs 3 of 5
#   RotateCustodian - swap one custodian for another         needs 3 of 5
#   MarkCompromised - after release, record a confirmed leak needs 3 of 5
#
# Easy to stop, hard to undo: freezing needs only 2, so a leak can be stopped
# fast even if most custodians are not reachable. Undoing needs 3.
#
# How a vote works:
# 1. A custodian proposes an action (their own vote counts).
# 2. Others vote. Each person can vote once.
# 3. When enough votes come in, the action happens.
# 4. Proposals expire after a set time, so old half-done votes cannot be
#    finished weeks later.
# 5. After every action the paper's "round" goes up, which cancels any other
#    open proposals and half-done approvals.
#
# A frozen paper shows as BLOCKED on the dashboard and the release code refuses
# it (CHAIN_PAPER_BLOCKED).
