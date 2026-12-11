# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Merkle tree - one hash that protects a whole batch of audit log lines
# Real code in the project: blockchain/examvault/packages/crypto/src/merkle.js,
#                           blockchain/examvault/blockchain/contracts/AuditAnchor.sol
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
# Problem
# - Saving every log line on the blockchain = one transaction each = costly.
#
# Solution
# - Put a batch of lines in a Merkle tree. Save only the root (1 transaction).
#
# Steps
# 1. Hash every line -> leaves.
# 2. Hash pairs -> next level.
# 3. Repeat until 1 hash -> root.
# 4. Save root on the blockchain (anchorBatch).
#
# Why it works
# - Change any line -> its hash changes -> root changes.
# - Root on the chain cannot be edited -> change is caught.
#
# Proof for one line
# - Only the neighbour hash at each level is needed.
# - 8 lines -> 3 hashes. 500 lines -> about 9.
#
# Contract extras
# - Batches must follow each other (1-8, 9-16 ...).
# - Only the "Anchorer" role can save.
#
# Note
# - The Keccak-256 code at the top is Ethereum's hash written out. Not needed to understand the tree.
