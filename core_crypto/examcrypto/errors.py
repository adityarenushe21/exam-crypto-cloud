# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | Aditya Renushe | MIT World Peace University, Pune
# Module: secure upload, post-quantum encryption and cloud storage
# SPDX-License-Identifier: MIT
"""One exception type with a stable reason_code (shared with Nayan/Ansh later)."""


class ExamCryptoError(Exception):
    """Raised for every expected failure. Messages never contain secrets."""

    def __init__(self, reason_code: str, message: str = ""):
        self.reason_code = reason_code
        super().__init__(f"{reason_code}: {message}" if message else reason_code)


# Stable reason codes (PROPOSED - to be agreed with Nayan and Ansh)
ROLE_NOT_ALLOWED = "ROLE_NOT_ALLOWED"
INVALID_INPUT = "INVALID_INPUT"
FILE_TOO_LARGE = "FILE_TOO_LARGE"
NOT_A_PDF = "NOT_A_PDF"
DUPLICATE_VERSION = "DUPLICATE_VERSION"
PAPER_NOT_FOUND = "PAPER_NOT_FOUND"
MANIFEST_MALFORMED = "MANIFEST_MALFORMED"
UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"
UNTRUSTED_SIGNER = "UNTRUSTED_SIGNER"
SIGNATURE_INVALID = "SIGNATURE_INVALID"
CIPHERTEXT_DIGEST_MISMATCH = "CIPHERTEXT_DIGEST_MISMATCH"
RELEASE_TIME_NOT_REACHED = "RELEASE_TIME_NOT_REACHED"
WRONG_RECIPIENT_KEY = "WRONG_RECIPIENT_KEY"
DECRYPTION_AUTHENTICATION_FAILED = "DECRYPTION_AUTHENTICATION_FAILED"
KEY_MISSING = "KEY_MISSING"
KEY_ALREADY_EXISTS = "KEY_ALREADY_EXISTS"
KEY_PASSPHRASE_INVALID = "KEY_PASSPHRASE_INVALID"

# Blockchain / storage integration (PROPOSED)
CHAIN_UNAVAILABLE = "CHAIN_UNAVAILABLE"
CHAIN_UNKNOWN_PAPER = "CHAIN_UNKNOWN_PAPER"
CHAIN_NOT_RELEASED = "CHAIN_NOT_RELEASED"
CHAIN_PAPER_BLOCKED = "CHAIN_PAPER_BLOCKED"
CHAIN_RECORD_MISMATCH = "CHAIN_RECORD_MISMATCH"
STORAGE_UNAVAILABLE = "STORAGE_UNAVAILABLE"
