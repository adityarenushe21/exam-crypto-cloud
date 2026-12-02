# Smart contract rules: no release before exam time, and 3 of 5 custodians must approve
# Real code in the project: harsh/examvault/blockchain/contracts/ExamVault.sol
# Run: python extra/blockchain/03_time_lock_and_threshold_release.py
# This is a Python copy of the contract's rules so you can run it without Ethereum.


class Revert(Exception):
    pass


class ExamVault:
    def __init__(self):
        self.papers = {}
        self.votes = set()
        self.now = 0

    def seal_paper(self, is_controller, paper_id, fingerprint, release_time, threshold, freeze_threshold, custodians):
        if not is_controller:
            raise Revert("NotController")
        if paper_id in self.papers:
            raise Revert("PaperExists")
        if (release_time <= self.now or len(custodians) > 5 or threshold < 2 or threshold > len(custodians)
                or freeze_threshold < 1 or freeze_threshold > threshold):
            raise Revert("BadParam")
        self.papers[paper_id] = {"hash": fingerprint, "release": release_time, "threshold": threshold,
                                 "custodians": custodians, "status": "Sealed", "approvals": 0}

    def approve_release(self, who, paper_id):
        p = self.papers[paper_id]
        if p["status"] != "Sealed":
            raise Revert("BadState")
        if self.now < p["release"]:
            raise Revert(f"TooEarly(release={p['release']}, now={self.now})")
        if who not in p["custodians"]:
            raise Revert("NotCustodian")
        if (paper_id, who) in self.votes:
            raise Revert("AlreadyVoted")
        self.votes.add((paper_id, who))
        p["approvals"] += 1
        if p["approvals"] >= p["threshold"]:
            p["status"] = "Released"
        return p["approvals"]


def tx(label, fn, *args):
    try:
        r = fn(*args)
        print(f"{label:<40}: ok" + (f" (approvals={r})" if r else ""))
    except Revert as e:
        print(f"{label:<40}: REVERT {e}")


def main():
    c = ExamVault()
    C = ["C1", "C2", "C3", "C4", "C5"]
    c.now = 900                                  # think of it as 09:00
    tx("Rohan (not allowed) seals", c.seal_paper, False, "CS301", "75afc2", 1000, 3, 2, C)
    tx("Aditya seals with a past time", c.seal_paper, True, "CS301", "75afc2", 800, 3, 2, C)
    tx("Aditya seals with threshold 1", c.seal_paper, True, "CS301", "75afc2", 1000, 1, 1, C)
    tx("Aditya seals CS301 for 10:00", c.seal_paper, True, "CS301", "75afc2", 1000, 3, 2, C)
    tx("Aditya seals CS301 again", c.seal_paper, True, "CS301", "ffffff", 1000, 3, 2, C)

    c.now = 940                                  # 09:40
    tx("09:40 C1 approves", c.approve_release, "C1", "CS301")
    c.now = 1000                                 # 10:00
    tx("10:00 Rohan approves", c.approve_release, "Rohan", "CS301")
    tx("10:00 C1 approves", c.approve_release, "C1", "CS301")
    tx("10:00 C1 approves again", c.approve_release, "C1", "CS301")
    tx("10:01 C2 approves", c.approve_release, "C2", "CS301")
    print("Status now:", c.papers["CS301"]["status"])
    tx("10:02 C3 approves", c.approve_release, "C3", "CS301")
    print("Status now:", c.papers["CS301"]["status"])


if __name__ == "__main__":
    main()


# How it works
# ------------
# A smart contract is a program saved on the blockchain. Once it is deployed,
# nobody can change its code, not even the admin. So these rules cannot be
# skipped by anyone.
#
# sealPaper (when Aditya uploads):
# saves the paper's fingerprint, release time, the 5 custodians, and that 3 are
# needed to release (2 to freeze). It refuses if the caller is not allowed, the
# paper already exists, or the settings are wrong (time in the past, threshold
# less than 2, and so on).
#
# approveRelease (each custodian at exam time):
# 1. the paper must be Sealed (not frozen or already released)
# 2. it must be exam time -> otherwise TooEarly
# 3. the caller must be one of the 5 custodians -> otherwise NotCustodian
# 4. each custodian can vote once -> otherwise AlreadyVoted
# When the 3rd vote comes in, the status becomes Released.
#
# The time used is the blockchain's own time, so changing the clock on a
# laptop or server does not help.
#
# Why 3 of 5? No single person can release. Rohan would have to bribe 3 people.
# And if 2 custodians are absent, the exam can still start.
#
# Aditya's release code asks the contract for the status. Only "Released" is
# accepted. Sealing one paper on our test chain cost 280,418 gas.
