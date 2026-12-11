# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# AES-256-GCM authenticated encryption (NIST SP 800-38D)
# ======================================================
# Implemented in: core_crypto/examcrypto/aead.py
# Novelty link : N1, N5
#
# How it works:
#   - Encrypts the PDF with a random 96-bit nonce.
#   - Associated data binds paper ID, exam ID and release time, so moving the release time breaks decryption.
#   - The 16-byte tag detects any single-bit change at release.
#
# The code below is the project's real implementation, copied unchanged.
# ----------------------------------------------------------------------

# ExamVault capstone project | Aditya Renushe | MIT World Peace University, Pune
# Module: secure upload, post-quantum encryption and cloud storage
# SPDX-License-Identifier: MIT
"""AES-256-GCM. Output format: ciphertext || 16-byte tag (library default)."""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .constants import GCM_NONCE_BYTES, PROTOCOL, SCHEMA_VERSION
from .errors import ExamCryptoError, DECRYPTION_AUTHENTICATION_FAILED


def build_aad(paper_id: str, paper_version: int, exam_id: str, release_at_utc: str) -> str:
    """Public metadata that is authenticated (not encrypted) together with the paper."""
    return (f"{PROTOCOL}|v{SCHEMA_VERSION}|paper_id={paper_id}|paper_version={paper_version}"
            f"|exam_id={exam_id}|release_at_utc={release_at_utc}")


def encrypt(key: bytes, plaintext: bytes, aad: str) -> tuple[bytes, bytes]:
    """Returns (nonce, ciphertext_with_tag). A fresh random nonce every call."""
    nonce = os.urandom(GCM_NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad.encode("ascii"))


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: str) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad.encode("ascii"))
    except InvalidTag as exc:
        raise ExamCryptoError(DECRYPTION_AUTHENTICATION_FAILED,
                              "AES-GCM tag check failed; no plaintext returned") from exc
