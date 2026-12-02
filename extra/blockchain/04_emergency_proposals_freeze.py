# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: custodian-voted emergency proposals (freeze 2-of-5, others 3-of-5)
# Part of: blockchain integrity (Harsh Kapile)
# Real project code: harsh/examvault/blockchain/contracts/ExamVault.sol (propose, voteProposal)
#                    harsh/examvault/blockchain/scripts/custodian-freeze.js
#
# Run:  python extra/blockchain/04_emergency_proposals_freeze.py   (standard library only)


class Revert(Exception):
    pass


PROPOSAL_TTL = 3600            # a proposal expires after this many seconds


class Paper:
    def __init__(self, custodians, threshold=3, freeze_threshold=2, release=1000):
        self.custodians, self.threshold, self.freeze_threshold = custodians, threshold, freeze_threshold
        self.release, self.status, self.round = release, "Sealed", 0


class Proposals:
    def __init__(self, paper):
        self.p, self.list, self.now = paper, [], 0

    def _precheck(self, action, new_time=None):
        s = self.p.status
        if action == "Freeze" and s != "Sealed":
            raise Revert("BadState (only a Sealed paper can be frozen)")
        if action == "Unfreeze" and s != "Frozen":
            raise Revert("BadState (only a Frozen paper can be unfrozen)")
        if action == "Reschedule" and (s not in ("Sealed", "Frozen") or new_time <= self.p.release):
            raise Revert("BadParam (a reschedule can only move the exam LATER)")

    def propose(self, sender, action, new_time=None):
        if sender not in self.p.custodians:
            raise Revert("NotAuthorizedToPropose")
        self._precheck(action, new_time)
        pr = {"id": len(self.list) + 1, "action": action, "votes": set(), "executed": False,
              "expires": self.now + PROPOSAL_TTL, "round": self.p.round, "new_time": new_time}
        self.list.append(pr)
        r = self.vote(sender, pr["id"])                  # proposer's own vote counts
        return f"proposal #{pr['id']} created, {r}"

    def vote(self, sender, pid):
        pr = self.list[pid - 1]
        if pr["executed"]:
            raise Revert("AlreadyExecuted")
        if self.now > pr["expires"]:
            raise Revert("Expired")
        if pr["round"] != self.p.round:
            raise Revert("Stale (paper changed since this proposal)")
        if sender not in self.p.custodians:
            raise Revert("NotCustodian")
        if sender in pr["votes"]:
            raise Revert("AlreadyVoted")
        pr["votes"].add(sender)
        need = self.p.freeze_threshold if pr["action"] == "Freeze" else self.p.threshold
        if len(pr["votes"]) >= need:
            self._precheck(pr["action"], pr["new_time"])
            pr["executed"] = True
            a = pr["action"]
            if a == "Freeze":
                self.p.status = "Frozen"
            elif a == "Unfreeze":
                self.p.status = "Sealed"
            elif a == "Reschedule":
                self.p.release = pr["new_time"]
            self.p.round += 1                            # cancels every other open proposal
        return f"{len(pr['votes'])}/{need} votes"


def step(label, fn, *args):
    try:
        r = fn(*args)
        print(f"{label:<40}: {r}")
    except Revert as e:
        print(f"{label:<40}: REVERT {e}")


def main():
    paper = Paper(["C1", "C2", "C3", "C4", "C5"])
    g = Proposals(paper)
    print("Rumour: CS301 has leaked. Stop it fast.\n")
    step("C1 proposes Freeze", g.propose, "C1", "Freeze")
    step("C3 proposes Unfreeze (too early)", g.propose, "C3", "Unfreeze")
    step("C2 votes on proposal 1", g.vote, "C2", 1)
    print(f"{'Status':<40}: {paper.status}  (2 of 5 were enough)\n")

    step("Rohan proposes Unfreeze", g.propose, "Rohan", "Unfreeze")
    step("C4 proposes Unfreeze", g.propose, "C4", "Unfreeze")
    step("C5 votes", g.vote, "C5", 2)
    print(f"{'Status':<40}: {paper.status}  (unfreeze needs 3)")
    step("C1 votes", g.vote, "C1", 2)
    print(f"{'Status':<40}: {paper.status}\n")

    step("C2 proposes reschedule to EARLIER", g.propose, "C2", "Reschedule", 900)
    step("C2 proposes reschedule to 11:00", g.propose, "C2", "Reschedule", 1100)
    g.now += PROPOSAL_TTL + 1
    step("C3 votes 2 hours later", g.vote, "C3", 3)


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHY EMERGENCY ACTIONS?
#   Things go wrong before exams: a leak rumour, a wrong paper uploaded, a custodian leaves
#   the university, the exam is postponed. These changes must be possible, but no single
#   person should be able to do them, or Rohan could, for example, reschedule an exam
#   EARLIER and open it himself.
#
# THE SIX ACTIONS
#   Freeze           - stop all releases now                   needs 2 of 5 (freezeThreshold)
#   Unfreeze         - back to Sealed                           needs 3 of 5 (threshold)
#   Reschedule       - move the release time, LATER only        needs 3 of 5
#   Revoke           - replace the paper with another sealed one needs 3 of 5
#   RotateCustodian  - swap one custodian for a new one         needs 3 of 5
#   MarkCompromised  - after release, record a confirmed leak;  needs 3 of 5
#                      must be PROPOSED by an Analyst (evidence-based)
#
# "EASY TO STOP, HARD TO UNDO"
#   Freezing needs only 2 votes, so a suspected leak can be stopped within minutes even if
#   most custodians are unreachable. Everything that could weaken security (unfreeze,
#   reschedule, rotate) needs the full 3 of 5.
#
# HOW A PROPOSAL WORKS
#   1. propose(paperId, action, ...) by a custodian (or controller); the proposer's own vote
#      counts automatically. A precheck refuses impossible proposals straight away
#      (BadState / BadParam), e.g. unfreezing a paper that is not frozen.
#   2. voteProposal(id) by other custodians. Each may vote once (AlreadyVoted).
#   3. When votes reach the required number, the precheck runs AGAIN (the state may have
#      changed) and the action executes.
#   4. Proposals EXPIRE after a fixed time (proposalTtl): old half-finished proposals cannot
#      be completed weeks later (Expired).
#   5. Every executed action increases the paper's ROUND. Any proposal or partial release
#      approval from an older round becomes Stale. Example: votes collected for one plan
#      cannot be reused after the paper was frozen and unfrozen.
#
# WHAT THE DASHBOARD SHOWS
#   A frozen paper appears as BLOCKED. Aditya's release check 5 refuses it with
#   CHAIN_PAPER_BLOCKED, and the AI counts repeated attempts on blocked papers
#   (BLOCKED_PAPER_ACCESS rule).
#
# EXAMPLE STORY
#   At 08:30 a WhatsApp message claims CS301 leaked. C1 proposes Freeze, C2 agrees: CS301
#   is frozen at 08:32. The exam cell checks and finds it was fake; at 09:15 C4, C5 and C1
#   vote Unfreeze and the 10:00 exam goes ahead. Rohan, not a custodian, can do nothing.
# =====================================================================================
