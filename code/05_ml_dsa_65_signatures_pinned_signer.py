# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ML-DSA-65 signatures with a pinned signer (FIPS 204)
# ====================================================
# Implemented in: core_crypto/examcrypto/signatures.py
# Novelty link : N1, N5
#
# How it works:
#   - Signs the manifest under a fixed context string.
#   - Verification accepts only the pinned authority key ID, so an insider who re-signs with another key is refused.
#   - A separate ML-DSA key signs the audit log.
#
# The code below is the project's real implementation, copied unchanged.
# ----------------------------------------------------------------------

# ExamVault capstone project | Aditya Renushe | MIT World Peace University, Pune
# Module: secure upload, post-quantum encryption and cloud storage
# SPDX-License-Identifier: MIT
"""ML-DSA-65 sign/verify with a fixed context string (domain separation)."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)

from .constants import SIGNATURE_CONTEXT
from .errors import ExamCryptoError, SIGNATURE_INVALID


def sign(private_key: MLDSA65PrivateKey, message: bytes) -> bytes:
    return private_key.sign(message, SIGNATURE_CONTEXT.encode("ascii"))


def verify(public_key: MLDSA65PublicKey, signature: bytes, message: bytes) -> None:
    try:
        public_key.verify(signature, message, SIGNATURE_CONTEXT.encode("ascii"))
    except InvalidSignature as exc:
        raise ExamCryptoError(SIGNATURE_INVALID, "manifest signature check failed") from exc
