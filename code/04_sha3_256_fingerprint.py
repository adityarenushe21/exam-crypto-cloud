# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# SHA3-256 fingerprint and canonical hashing (FIPS 202)
# =====================================================
# Implemented in: core_crypto/examcrypto/hashing.py
# Novelty link : N1, N2
#
# How it works:
#   - Fingerprints the locked file; the same value is signed in the manifest and stored on-chain as masterHash.
#   - Also hashes every audit event for the hash chain.
#   - Any change to the stored file gives a different fingerprint, so release is refused.
#
# The code below is the project's real implementation, copied unchanged.
# ----------------------------------------------------------------------

# ExamVault capstone project | Aditya Renushe | MIT World Peace University, Pune
# Module: secure upload, post-quantum encryption and cloud storage
# SPDX-License-Identifier: MIT
"""SHA3-256 (FIPS 202). NOT the same as SHA-256 and NOT Ethereum keccak256."""

import hmac

from cryptography.hazmat.primitives import hashes


def sha3_256(data: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA3_256())
    h.update(data)
    return h.finalize()


def sha3_256_hex(data: bytes) -> str:
    return sha3_256(data).hex()


def digests_equal(a_hex: str, b_hex: str) -> bool:
    """Constant-time comparison."""
    return hmac.compare_digest(a_hex.encode("ascii"), b_hex.encode("ascii"))


def key_id(raw_public_key: bytes) -> str:
    """Public fingerprint: first 16 bytes of SHA3-256(raw public key), hex."""
    return sha3_256(raw_public_key)[:16].hex()
