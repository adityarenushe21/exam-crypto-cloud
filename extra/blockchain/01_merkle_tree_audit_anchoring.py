# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: Keccak-256 + Merkle tree + inclusion proofs (audit anchoring)
# Part of: blockchain integrity (Harsh Kapile)
# Real project code: harsh/examvault/packages/crypto/src/merkle.js,
#                    harsh/examvault/blockchain/contracts/AuditAnchor.sol (anchorBatch, verifyInclusion)
#
# Run:  python extra/blockchain/01_merkle_tree_audit_anchoring.py   (standard library only)

import hashlib

# ---------------------------------------------------------------- Keccak-256 (Ethereum's hash)
# Written out in pure Python so it runs anywhere; Ethereum and Solidity's keccak256() give
# exactly the same output.
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56],
        [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & _M if n else v


def _keccak_f(A):
    for rc in _RC:
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]     # theta
        D = [C[(x - 1) % 5] ^ _rol(C[(x + 1) % 5], 1) for x in range(5)]
        A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):                                                         # rho + pi
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = _rol(A[x][y], _ROT[x][y])
        A = [[B[x][y] ^ (~B[(x + 1) % 5][y] & B[(x + 2) % 5][y]) for y in range(5)]  # chi
             for x in range(5)]
        A[0][0] ^= rc                                                              # iota
    return A


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data) + b"\x01"                       # Keccak padding (SHA3 uses 0x06)
    msg += b"\x00" * (-len(msg) % rate)
    msg[-1] |= 0x80
    A = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            A[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "little")
        A = _keccak_f(A)
    return b"".join(A[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


# ---------------------------------------------------------------- Merkle tree
def hash_pair(a: bytes, b: bytes) -> bytes:
    return keccak256(a + b) if a <= b else keccak256(b + a)        # sorted pair (OpenZeppelin)


def audit_leaf(event_hash: bytes) -> bytes:
    return keccak256(event_hash)


def build_levels(leaves):
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        levels.append([hash_pair(cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i]   # odd: promote
                       for i in range(0, len(cur), 2)])
    return levels


def proof(levels, index):
    out = []
    for level in levels[:-1]:
        sib = index ^ 1
        if sib < len(level):
            out.append(level[sib])
        index //= 2
    return out


def verify(proof_list, root, leaf):                                # = MerkleProof.verify
    h = leaf
    for p in proof_list:
        h = hash_pair(h, p)
    return h == root


def main():
    print("keccak256('')        :", keccak256(b"").hex())
    print("  expected           : c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    print("sha3_256('') differs :", hashlib.sha3_256(b"").hexdigest()[:24], "...\n")

    # 8 audit events (their SHA3-256 event_hash values, as written by examcrypto/events.py)
    events = [f"seq {i}: event body".encode() for i in range(1, 9)]
    event_hashes = [hashlib.sha3_256(e).digest() for e in events]
    leaves = [audit_leaf(h) for h in event_hashes]
    levels = build_levels(leaves)
    root = levels[-1][0]
    print("Levels               :", [len(l) for l in levels], "(8 leaves -> 1 root)")
    print("Root (stored on-chain by anchorBatch, seq 1-8):", root.hex())

    p = proof(levels, 4)
    print("\nProof for event 5    :", len(p), "hashes (log2 of 8)")
    print("Event 5 is in batch  :", verify(p, root, audit_leaf(event_hashes[4])))

    tampered = hashlib.sha3_256(b"seq 5: EDITED body").digest()
    print("Edited event 5       :", verify(p, root, audit_leaf(tampered)))
    print("Rebuilt root changes :", build_levels([audit_leaf(tampered) if i == 4 else l
                                                  for i, l in enumerate(leaves)])[-1][0] != root)

    odd = build_levels(leaves[:5])
    print("\n5 leaves (odd)       :", [len(l) for l in odd], "- the lonely node moves up unchanged")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# THE PROBLEM
#   The audit log lives on our server. Someone with full server access (and even the audit
#   signing key) could rewrite it. Writing EVERY event to the blockchain would make it
#   permanent, but every transaction costs gas and takes time.
#
# THE SOLUTION: ONE MERKLE ROOT PER BATCH
#   Put a batch of events (for example seq 1-8, or up to 500) into a Merkle tree and store
#   only the 32-byte ROOT on the AuditAnchor contract with anchorBatch(orgId, root,
#   firstSeq, lastSeq, critical). One transaction protects the whole batch.
#   benchmark-anchoring.js measures the gas of per-event writes vs Merkle batches.
#
# HOW THE TREE IS BUILT
#   1. Leaves: leaf = keccak256(event_hash) for each event.
#   2. Pair neighbours and hash them: parent = keccak256(smaller || larger). Sorting the pair
#      means the proof does not need left/right flags; this is exactly how OpenZeppelin's
#      MerkleProof library (used in the contract) works.
#   3. Repeat level by level until one hash remains: the ROOT.
#   4. Odd number of nodes: the last one is promoted to the next level unchanged.
#   Change any single event -> its leaf changes -> its parent changes -> ... -> the root
#   changes. So the root is a fingerprint of the entire batch and its order.
#
# INCLUSION PROOF
#   To prove event 5 belongs to the anchored batch you do NOT need all 8 events, only the
#   sibling hashes on the path to the root: log2(n) of them (3 for 8 events, 9 for 500).
#   verify(): start from the leaf, hash with each sibling in turn, and compare with the
#   stored root. The contract's verifyInclusion(orgId, index, eventHash, proof) does
#   exactly this on-chain using MerkleProof.verifyCalldata.
#
# SECOND-PRE-IMAGE SAFETY
#   Audit leaves hash a 32-byte value, while internal nodes hash 64 bytes, so a leaf can
#   never be confused with an internal node. (Variant and share leaves in ChronoSeal are
#   double-hashed for the same reason.)
#
# KECCAK-256 vs SHA3-256
#   Same sponge construction (see extra/crypto/04_sha3_256.py) but a different padding byte
#   (0x01 instead of 0x06), so the outputs differ. Ethereum uses Keccak-256, so the
#   contracts and this tree use it. The demo prints the official empty-string value.
#
# EXTRA PROTECTION IN THE CONTRACT
#   - Each batch must start exactly at lastSeq + 1 (no gaps, no overlaps): BadRange otherwise.
#   - Each batch stores the previous batch's root: the batches themselves form a chain.
#   - Only accounts with the Anchorer role (OrgRegistry) may anchor.
#
# EXAMPLE STORY
#   Events 1-8 are anchored at 10:15. At 11:00 Rohan, with server access, edits event 5 to
#   hide his early-release attempt. Anyone can recompute the root of events 1-8: it no
#   longer equals the root on the chain, and the proof for event 5 fails.
# =====================================================================================
