# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# HKDF-SHA-256 per-paper key derivation (RFC 5869)
# ================================================
# Implemented in: core_crypto/examcrypto/kdf.py
# Novelty link : N5
#
# How it works:
#   - Extract: mixes the KEM shared secret with a random salt.
#   - Expand: binds the key to the protocol, paper ID and version through the info string.
#   - Result: one AES-256 key per paper version; a key for one paper never fits another.
#
# The code below is the project's real implementation, copied unchanged.
# ----------------------------------------------------------------------

# ExamVault capstone project | Aditya Renushe | MIT World Peace University, Pune
# Module: secure upload, post-quantum encryption and cloud storage
# SPDX-License-Identifier: MIT
"""HKDF-SHA-256: ML-KEM shared secret -> 32-byte AES-256 key, bound to one paper version."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .constants import AES_KEY_BYTES, PROTOCOL, SCHEMA_VERSION


def hkdf_info(paper_id: str, paper_version: int) -> str:
    return (f"{PROTOCOL}|v{SCHEMA_VERSION}|aes-256-gcm-content-key"
            f"|paper_id={paper_id}|paper_version={paper_version}")


def derive_content_key(shared_secret: bytes, salt: bytes, info: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=AES_KEY_BYTES,
                salt=salt, info=info.encode("ascii")).derive(shared_secret)
