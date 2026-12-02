# Merkle tree - one hash that protects a whole batch of audit log lines
# Real code in the project: harsh/examvault/packages/crypto/src/merkle.js,
#                           harsh/examvault/blockchain/contracts/AuditAnchor.sol
# Run: python extra/blockchain/01_merkle_tree_audit_anchoring.py

import hashlib


# ---- Keccak-256 (Ethereum's hash). Python does not have it built in, so it is
# ---- written here. You do not need to understand this part for the demo.
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
MASK = (1 << 64) - 1


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & MASK if n else v


def _permute(A):
    for rc in RC:
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ _rol(C[(x + 1) % 5], 1) for x in range(5)]
        A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = _rol(A[x][y], ROT[x][y])
        A = [[B[x][y] ^ (~B[(x + 1) % 5][y] & B[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        A[0][0] ^= rc
    return A


def keccak256(data):
    msg = bytearray(data) + b"\x01"
    msg += b"\x00" * (-len(msg) % 136)
    msg[-1] |= 0x80
    A = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), 136):
        for i in range(17):
            A[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "little")
        A = _permute(A)
    return b"".join(A[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


# ---- The Merkle tree part (this is the important part)
def hash_pair(a, b):
    return keccak256(a + b) if a <= b else keccak256(b + a)     # sorted, like OpenZeppelin


def audit_leaf(event_hash):
    return keccak256(event_hash)


def build_levels(leaves):
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt = []
        for i in range(0, len(cur), 2):
            nxt.append(hash_pair(cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i])
        levels.append(nxt)
    return levels                       # levels[-1][0] is the root


def proof(levels, index):
    out = []
    for level in levels[:-1]:
        if index ^ 1 < len(level):
            out.append(level[index ^ 1])      # the neighbour at each level
        index //= 2
    return out


def verify(proof_list, root, leaf):
    h = leaf
    for p in proof_list:
        h = hash_pair(h, p)
    return h == root


def main():
    print("keccak256('') =", keccak256(b"").hex(), "(matches Ethereum)")

    events = [hashlib.sha3_256(f"log line {i}".encode()).digest() for i in range(1, 9)]
    leaves = [audit_leaf(e) for e in events]
    levels = build_levels(leaves)
    root = levels[-1][0]
    print("8 log lines -> levels of size", [len(l) for l in levels])
    print("Root saved on blockchain:", root.hex()[:32], "...")

    p = proof(levels, 4)
    print("Proof for line 5 needs", len(p), "hashes")
    print("Line 5 is in the batch :", verify(p, root, leaves[4]))
    fake = audit_leaf(hashlib.sha3_256(b"log line 5 EDITED").digest())
    print("Edited line 5          :", verify(p, root, fake))


if __name__ == "__main__":
    main()


# How it works
# ------------
# Writing every log line on the blockchain costs gas (money) for each one. So we
# put a batch of lines into a Merkle tree and save only the top hash (the root).
#
# 1. Hash every line. These are the leaves.
# 2. Hash them in pairs: hash(A + B), hash(C + D) ...
# 3. Keep pairing until only one hash is left. That is the root.
# 4. Save the root on the blockchain with anchorBatch (one transaction).
#
# If any line changes, its hash changes, and that change goes all the way up, so
# the root becomes different. The root on the blockchain cannot be edited, so
# any change is caught.
#
# Proof: to show one line is in the batch, you only need the neighbour hash at
# each level (3 hashes for 8 lines, about 9 for 500 lines), not the whole batch.
# The smart contract can check this itself (verifyInclusion).
#
# The contract also checks that batches follow each other with no gaps
# (batch 1-8, then 9-16 ...), and only the "Anchorer" role can save them.
#
# Example: lines 1-8 are anchored at 10:15. At 11:00 Rohan edits line 5 on the
# server to hide his early-release try. The root no longer matches the one on
# the blockchain.
