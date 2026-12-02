# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: smart-contract time lock + 3-of-5 custodian release (Python model)
# Part of: blockchain integrity (Harsh Kapile)
# Real project code: harsh/examvault/blockchain/contracts/ExamVault.sol (sealPaper, approveRelease)
#                    aditya/examcrypto/blockchain.py (MockBlockchain follows the same rules)
#
# Run:  python extra/blockchain/03_time_lock_and_threshold_release.py   (standard library only)
# This is a line-by-line Python model of the Solidity rules, so it runs without Ethereum.


class Revert(Exception):
    """A failed transaction: the chain undoes everything it did."""


MAX_CUSTODIANS = 5


class ExamVaultModel:
    def __init__(self):
        self.papers, self.voted, self.block_time = {}, set(), 0

    def seal_paper(self, sender_is_controller, paper_id, master_hash, release_time, threshold,
                   freeze_threshold, custodians):
        if not sender_is_controller:
            raise Revert("NotController")
        if paper_id in self.papers:
            raise Revert("PaperExists")
        n = len(custodians)
        if (release_time <= self.block_time or n > MAX_CUSTODIANS or threshold < 2 or threshold > n
                or freeze_threshold < 1 or freeze_threshold > threshold or len(set(custodians)) != n):
            raise Revert("BadParam")
        self.papers[paper_id] = {"hash": master_hash, "release": release_time, "threshold": threshold,
                                 "freeze_threshold": freeze_threshold, "custodians": custodians,
                                 "status": "Sealed", "approvals": 0, "round": 0}

    def approve_release(self, sender, paper_id):
        p = self.papers.get(paper_id)
        if p is None:
            raise Revert("PaperUnknown")
        if p["status"] != "Sealed":
            raise Revert("BadState")
        if self.block_time < p["release"]:
            raise Revert(f"TooEarly(release={p['release']}, now={self.block_time})")
        if sender not in p["custodians"]:
            raise Revert("NotCustodian")
        if (paper_id, p["round"], sender) in self.voted:
            raise Revert("AlreadyVoted")
        self.voted.add((paper_id, p["round"], sender))
        p["approvals"] += 1
        if p["approvals"] >= p["threshold"]:
            p["status"] = "Released"
        return p["approvals"]


def tx(label, fn, *args):
    try:
        r = fn(*args)
        print(f"{label:<44}: ok{'' if r is None else f' (approvals={r})'}")
    except Revert as e:
        print(f"{label:<44}: REVERT {e}")


def main():
    c = ExamVaultModel()
    C = ["C1", "C2", "C3", "C4", "C5"]
    c.block_time = 900                                      # think of it as 09:00
    tx("Rohan (not controller) seals", c.seal_paper, False, "CS301", "75afc2", 1000, 3, 2, C)
    tx("Aditya seals, release time in the past", c.seal_paper, True, "CS301", "75afc2", 800, 3, 2, C)
    tx("Aditya seals, threshold 1", c.seal_paper, True, "CS301", "75afc2", 1000, 1, 1, C)
    tx("Aditya seals CS301 (10:00, 3-of-5, freeze 2)", c.seal_paper, True, "CS301", "75afc2", 1000, 3, 2, C)
    tx("Aditya seals CS301 again", c.seal_paper, True, "CS301", "ffffff", 1000, 3, 2, C)

    c.block_time = 940                                      # 09:40
    tx("09:40 C1 approves", c.approve_release, "C1", "CS301")
    c.block_time = 1000                                     # 10:00
    tx("10:00 Rohan approves", c.approve_release, "Rohan", "CS301")
    tx("10:00 C1 approves", c.approve_release, "C1", "CS301")
    tx("10:00 C1 approves again", c.approve_release, "C1", "CS301")
    tx("10:01 C2 approves", c.approve_release, "C2", "CS301")
    print("Status now:", c.papers["CS301"]["status"])
    tx("10:02 C3 approves", c.approve_release, "C3", "CS301")
    print("Status now:", c.papers["CS301"]["status"], "-> Ayu's release check 5 and 6 can pass")
    tx("10:03 C4 approves", c.approve_release, "C4", "CS301")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# WHY A SMART CONTRACT
#   On a normal server an administrator can change any rule or any database value. A smart
#   contract is a program stored on the blockchain: once deployed, its code cannot be
#   changed by anyone, and every node checks that each transaction followed the code. So
#   "no release before 10:00" and "3 of 5 custodians" become rules that even the system's
#   own administrators cannot bypass.
#
# sealPaper (called once per paper, through the gateway)
#   Stores: paper ID, master hash (SHA3-256 fingerprint of the encrypted file), release
#   time, the custodian addresses, release threshold (3) and freeze threshold (2).
#   Refuses (reverts) when:
#     NotController - the caller lacks the Controller role in OrgRegistry
#     PaperExists   - the same paper ID was already sealed (records are write-once)
#     BadParam      - release time not in the future, more than 5 custodians, threshold < 2
#                     or > number of custodians, freeze threshold < 1 or > threshold,
#                     zero or duplicate custodian addresses
#   Measured cost on the local chain: 280,418 gas.
#
# approveRelease (called by each custodian at exam time)
#   Checks, in order:
#     1. status must be Sealed (not Frozen, Revoked, Compromised or already Released)
#     2. block.timestamp >= releaseTime, otherwise TooEarly(releaseTime, now)
#     3. caller must be one of this paper's custodians: NotCustodian
#     4. caller has not already voted in this round: AlreadyVoted
#   Then it counts the vote; when votes reach the threshold, status becomes Released and
#   a ReleaseAuthorized event is emitted.
#
# THE TIME LOCK USES BLOCK TIME
#   block.timestamp is agreed by the network when the block is made. Changing the clock on
#   our server or on Ayu's laptop does not change it.
#
# WHY 3 OF 5?
#   - Security: no single person (not even an admin) can release; Rohan must corrupt 3.
#   - Availability: 2 custodians can be absent and the exam still starts.
#   - Numbers: if each custodian independently had a 10% chance of being corrupt,
#     P(at least 3 of 5 corrupt) = sum_{k=3..5} C(5,k) 0.1^k 0.9^(5-k) = 0.856%,
#     compared with 10% for one key holder.
#
# HOW ADITYA'S CODE USES IT
#   Release checks 5 and 6 call getPaper (through the gateway, or MockBlockchain in demo
#   mode) and require status Released AND the on-chain master hash equal to the signed
#   fingerprint in the manifest. MockBlockchain in aditya/examcrypto/blockchain.py follows
#   the same rules so the demo works on one laptop.
#
# TESTS
#   harsh/examvault/blockchain/test/ExamVault.test.js runs these exact cases against the
#   real Solidity contract on a Hardhat chain (19 contract tests + 8 gateway tests).
# =====================================================================================
