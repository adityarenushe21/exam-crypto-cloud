# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Release service: ordered checks with the blockchain
# ===================================================
# Implemented in: core_crypto/examcrypto/service.py
# Novelty link : N1
#
# How it works:
#   - Joins storage, key store, blockchain and the signed event log.
#   - Checks the second clock (contract block time + 3 of 5 approvals) before decrypting.
#   - Fails closed if the chain or storage cannot be reached.
#
# The code below is the project's real implementation, copied unchanged.
# ----------------------------------------------------------------------

# ExamVault capstone project | Aditya Renushe | MIT World Peace University, Pune
# Module: secure upload, post-quantum encryption and cloud storage
# SPDX-License-Identifier: MIT
"""PaperService = pipeline + signed audit events + blockchain adapter.

The API (and CLI server) talk only to this class. Every call emits exactly one
audit event, success or failure, and failures are re-raised unchanged.
"""

from . import authz, pipeline
from . import manifest as mf
from .encoding import parse_utc, utc_now
from .errors import (ExamCryptoError, CIPHERTEXT_DIGEST_MISMATCH, SIGNATURE_INVALID,
                     UNTRUSTED_SIGNER)
import math
from collections import Counter

from . import signatures
from .encoding import b64d
from .events import build_event, verify_chain
from .hashing import digests_equal, key_id, sha3_256_hex
from .storage import object_keys


class PaperService:
    def __init__(self, *, storage, keystore, passphrase: bytes, events, blockchain,
                 clock=utc_now, require_chain_release: bool = True):
        self.storage = storage
        self.keystore = keystore
        self._passphrase = passphrase           # held in memory only, never logged
        self.events = events
        self.blockchain = blockchain
        self.clock = clock
        self.require_chain_release = require_chain_release

    # ------------------------------------------------------------------ helpers
    def _emit(self, event_type, actor, request_id, reason_code=None, **fields):
        self.events.emit(build_event(event_type, actor=actor, reason_code=reason_code,
                                     request_id=request_id, **fields))

    def _run(self, event_type, actor, request_id, fn, **fields):
        try:
            return fn()
        except ExamCryptoError as exc:
            self._emit(event_type, actor, request_id, exc.reason_code, **fields)
            raise

    def _verified(self, paper_id, version, actor):
        return pipeline.verify_paper(storage=self.storage, paper_id=paper_id, version=version,
                                     trusted_signer_public=self.keystore.signer_public(), actor=actor)

    @staticmethod
    def _anchor_record(manifest: dict) -> dict:
        return {
            "paper_id": manifest["paper_id"],
            "paper_version": manifest["paper_version"],
            "hash_algorithm": "SHA3-256",
            "ciphertext_digest_bytes32": "0x" + manifest["ciphertext_sha3_256_hex"],
            "manifest_digest_bytes32": "0x" + sha3_256_hex(mf.signed_bytes(manifest)),
            "release_at_unix": int(parse_utc(manifest["release_at_utc"]).timestamp()),
            "signer_key_id": manifest["signer_key_id"],
        }

    # --------------------------------------------------------------------- seal
    def seal(self, *, plaintext, exam_id, release_at_utc, actor, request_id=None, paper_id=None):
        result = self._run("UPLOAD", actor, request_id, lambda: pipeline.seal_paper(
            storage=self.storage, recipient_public=self.keystore.recipient_public(),
            signer_private=self.keystore.signer_private(self._passphrase),
            plaintext=plaintext, exam_id=exam_id, release_at_utc=release_at_utc,
            actor=actor, paper_id=paper_id, now=self.clock()), paper_id=paper_id)

        manifest, _ = self._verified(result["paper_id"], result["paper_version"],
                                     {"role": "exam_authority"})
        anchor = self.blockchain.anchor_paper(self._anchor_record(manifest))
        result["blockchain_status"] = anchor["status"]
        result["blockchain_tx_id"] = anchor.get("tx_id")
        result["chain_paper_id"] = anchor.get("chain_paper_id")
        self._emit("UPLOAD", actor, request_id, paper_id=result["paper_id"],
                   paper_version=result["paper_version"], exam_id=exam_id,
                   ciphertext_sha3_256_hex=result["ciphertext_sha3_256_hex"],
                   manifest_sha3_256_hex=result["manifest_sha3_256_hex"])
        return result

    def retry_anchor(self, *, paper_id, actor, version=None, request_id=None):
        """Re-send the on-chain registration if the chain was down during upload."""
        def work():
            authz.require(actor, "seal")
            manifest, _ = self._verified(paper_id, version, actor)
            return manifest, self.blockchain.anchor_paper(self._anchor_record(manifest))

        manifest, anchor = self._run("ANCHOR", actor, request_id, work, paper_id=paper_id)
        reason = None if anchor["status"] in ("ANCHORED", "MOCK_ANCHORED") else "CHAIN_UNAVAILABLE"
        self._emit("ANCHOR", actor, request_id, reason, paper_id=paper_id,
                   paper_version=manifest["paper_version"])
        return {"paper_id": paper_id, "paper_version": manifest["paper_version"], **anchor}

    # ------------------------------------------------------------------- status
    def _chain_view(self, paper_id, version):
        try:
            return self.blockchain.get_status(paper_id, version)
        except ExamCryptoError as exc:
            return {"found": False, "status": "UNAVAILABLE", "reason_code": exc.reason_code}

    def status(self, *, paper_id, actor, version=None, request_id=None, _emit_event=True):
        def work():
            authz.require(actor, "verify")
            versions = self.storage.versions(paper_id) if pipeline._ID_RE.match(paper_id) else []
            out = {"paper_id": paper_id, "versions": versions, "signature_status": "valid",
                   "integrity_status": "valid", "reason_code": None}
            try:
                manifest, _ = self._verified(paper_id, version, actor)
            except ExamCryptoError as exc:
                if exc.reason_code in (SIGNATURE_INVALID, UNTRUSTED_SIGNER):
                    out.update(signature_status="invalid", integrity_status="not_checked",
                               release_status="BLOCKED", reason_code=exc.reason_code)
                    return out
                if exc.reason_code == CIPHERTEXT_DIGEST_MISMATCH:
                    out.update(integrity_status="mismatch", release_status="BLOCKED",
                               reason_code=exc.reason_code)
                    # The signed manifest is still valid (only the ciphertext changed), so its
                    # public fields and the chain record can still be shown on the dashboard.
                    try:
                        v = version or pipeline._latest_version(self.storage, paper_id)
                        m, _ = mf.from_envelope_bytes(self.storage.get(object_keys(paper_id, v)[1]))
                        out.update(paper_version=m["paper_version"], exam_id=m["exam_id"],
                                   release_at_utc=m["release_at_utc"], created_at_utc=m["created_at_utc"],
                                   ciphertext_sha3_256_hex=m["ciphertext_sha3_256_hex"],
                                   signer_key_id=m["signer_key_id"],
                                   blockchain=self._chain_view(paper_id, m["paper_version"]))
                    except ExamCryptoError:
                        pass
                    return out
                raise
            chain = self._chain_view(paper_id, manifest["paper_version"])
            time_ok = self.clock() >= parse_utc(manifest["release_at_utc"])
            try:
                if self.require_chain_release:
                    pipeline.check_chain_authorization(manifest, chain)
                chain_ok, chain_reason = True, None
            except ExamCryptoError as exc:
                chain_ok, chain_reason = False, exc.reason_code
            if chain_reason in ("CHAIN_PAPER_BLOCKED", "CHAIN_RECORD_MISMATCH"):
                release_status = "BLOCKED"
            elif time_ok and chain_ok:
                release_status = "RELEASABLE"
            elif time_ok:
                release_status = "AWAITING_CUSTODIANS"
            else:
                release_status = "NOT_YET_RELEASABLE"
            out.update(
                paper_version=manifest["paper_version"], exam_id=manifest["exam_id"],
                release_at_utc=manifest["release_at_utc"],
                created_at_utc=manifest["created_at_utc"], release_status=release_status,
                ciphertext_sha3_256_hex=manifest["ciphertext_sha3_256_hex"],
                signer_key_id=manifest["signer_key_id"], blockchain=chain,
                chain_reason_code=chain_reason,
            )
            return out

        if not _emit_event:
            return work()
        out = self._run("STATUS_CHECK", actor, request_id, work, paper_id=paper_id)
        self._emit("STATUS_CHECK", actor, request_id, out["reason_code"], paper_id=paper_id,
                   paper_version=out.get("paper_version"))
        return out

    def list_papers(self, *, actor, request_id=None, limit: int = 200, auto_refresh: bool = False):
        """Latest-version status of every stored paper (dashboard). One STATUS_CHECK event.
        auto_refresh=True marks a dashboard's timed refresh (action AUTO_REFRESH): it is still
        written to the signed audit log, but the AI does not count it as user activity."""
        def work():
            authz.require(actor, "verify")
            out = []
            for pid in self.storage.list_papers()[-limit:]:
                try:
                    st = self.status(paper_id=pid, actor=actor, request_id=request_id, _emit_event=False)
                except ExamCryptoError as exc:
                    st = {"paper_id": pid, "release_status": "ERROR", "reason_code": exc.reason_code}
                out.append(st)
            return out

        out = self._run("STATUS_CHECK", actor, request_id, work)
        self._emit("STATUS_CHECK", actor, request_id, action="AUTO_REFRESH" if auto_refresh else "LIST_PAPERS")
        return out

    # ------------------------------------------------------------------ inspect
    @staticmethod
    def _entropy(data: bytes) -> float:
        """Shannon entropy in bits per byte (8.0 = indistinguishable from random noise)."""
        if not data:
            return 0.0
        n = len(data)
        return round(-sum(c / n * math.log2(c / n) for c in Counter(data).values()), 3)

    def inspect(self, *, paper_id, actor, version=None, request_id=None, auto_refresh: bool = False):
        """Security view of one paper: the stored ciphertext, the signed manifest, the
        storage location, the on-chain record and EVERY release check evaluated right now.
        Nothing is decrypted and no private key is touched (decryption is the last check
        and runs only inside release())."""
        def work():
            authz.require(actor, "verify")
            if not pipeline._ID_RE.match(str(paper_id)):
                raise ExamCryptoError("INVALID_INPUT", "bad paper_id")
            v = version or pipeline._latest_version(self.storage, paper_id)
            ct_key, mf_key = object_keys(paper_id, v)
            manifest, sig_b64 = mf.from_envelope_bytes(self.storage.get(mf_key))
            ciphertext = self.storage.get(ct_key)
            sig = b64d(sig_b64)
            kem_ct = b64d(manifest["kem_ciphertext_b64"])
            checks = []

            def check(cid, label, ok, detail, reason=None):
                checks.append({"id": cid, "label": label, "status": "pass" if ok else "fail",
                               "detail": detail, "reason_code": None if ok else reason})
                return ok

            trusted_id = key_id(self.keystore.signer_public().public_bytes_raw())
            check("signer", "Signed by the trusted exam-authority key",
                  digests_equal(manifest["signer_key_id"], trusted_id),
                  f"manifest signer key id {manifest['signer_key_id'][:16]}… vs pinned {trusted_id[:16]}…",
                  UNTRUSTED_SIGNER)
            try:
                signatures.verify(self.keystore.signer_public(), sig, mf.signed_bytes(manifest))
                sig_ok = True
            except ExamCryptoError:
                sig_ok = False
            check("signature", "ML-DSA-65 signature on the manifest is valid", sig_ok,
                  f"{len(sig):,}-byte post-quantum signature over the {len(mf.signed_bytes(manifest)):,}-byte manifest",
                  SIGNATURE_INVALID)
            actual = sha3_256_hex(ciphertext)
            check("integrity", "Stored file matches its signed SHA3-256 fingerprint",
                  digests_equal(actual, manifest["ciphertext_sha3_256_hex"]),
                  f"stored {actual[:16]}… vs signed {manifest['ciphertext_sha3_256_hex'][:16]}…",
                  CIPHERTEXT_DIGEST_MISMATCH)
            opens = parse_utc(manifest["release_at_utc"])
            now = self.clock()
            left = int((opens - now).total_seconds())
            check("time", "Release time reached (signed inside the manifest)", left <= 0,
                  f"opens at {manifest['release_at_utc']}" + (f" - {left // 60} min {left % 60} s to go" if left > 0 else ""),
                  "RELEASE_TIME_NOT_REACHED")
            chain = self._chain_view(paper_id, v)
            if chain.get("found"):
                hash_ok = digests_equal(str(chain.get("master_hash", "")).lower(),
                                        "0x" + manifest["ciphertext_sha3_256_hex"])
                check("chain_record", "Blockchain record matches this exact file", hash_ok,
                      f"on-chain masterHash {str(chain.get('master_hash', ''))[:18]}…",
                      "CHAIN_RECORD_MISMATCH")
                st = chain.get("status")
                check("custodians", f"{chain.get('threshold', 3)} of 5 custodians approved on the blockchain",
                      st == "RELEASED",
                      f"{chain.get('approvals', 0)}/{chain.get('threshold', '?')} approvals, contract status {st}",
                      "CHAIN_PAPER_BLOCKED" if st in ("FROZEN", "REVOKED", "COMPROMISED") else "CHAIN_NOT_RELEASED")
            else:
                check("chain_record", "Blockchain record matches this exact file", False,
                      "not registered on the blockchain" if chain.get("status") != "UNAVAILABLE"
                      else "blockchain not reachable - release fails closed",
                      chain.get("reason_code") or "CHAIN_UNKNOWN_PAPER")
                check("custodians", "3 of 5 custodians approved on the blockchain", False,
                      "no on-chain record", "CHAIN_NOT_RELEASED")
            if not self.require_chain_release:
                for c in checks[-2:]:
                    c["detail"] += " (NOT enforced: chain check disabled)"
            checks.append({"id": "decrypt", "label": "Unlock ML-KEM-768 key, derive AES key, decrypt and authenticate (AES-256-GCM)",
                           "status": "pending", "reason_code": None,
                           "detail": "runs only at release, and only if every check above passes"})
            ready = all(c["status"] == "pass" for c in checks[:-1])
            storage = (self.storage.describe(ct_key) if hasattr(self.storage, "describe")
                       else {"backend": type(self.storage).__name__})
            return {
                "paper_id": paper_id, "paper_version": v, "exam_id": manifest["exam_id"],
                "created_at_utc": manifest["created_at_utc"], "release_at_utc": manifest["release_at_utc"],
                "seconds_to_release": max(left, 0), "ready_to_release": ready,
                "checks": checks,
                "storage": storage,
                "ciphertext": {
                    "size_bytes": len(ciphertext), "plaintext_size_bytes": manifest["plaintext_size"],
                    "first_bytes_hex": ciphertext[:96].hex(), "gcm_tag_hex": ciphertext[-16:].hex(),
                    "entropy_bits_per_byte": self._entropy(ciphertext),
                    "sha3_256_hex": actual,
                },
                "crypto": [
                    {"step": "Key encapsulation", "algorithm": manifest["kem_algorithm"],
                     "value": f"{len(kem_ct):,}-byte KEM ciphertext", "preview_hex": kem_ct[:24].hex(),
                     "why": "Wraps a fresh 32-byte secret for the release key. Quantum-safe (NIST FIPS 203)."},
                    {"step": "Key derivation", "algorithm": manifest["kdf_algorithm"],
                     "value": "256-bit AES key, salt " + b64d(manifest["hkdf_salt_b64"]).hex()[:16] + "…",
                     "preview_hex": None, "why": "Turns the shared secret into a key bound to this paper: " + manifest["hkdf_info"]},
                    {"step": "Encryption", "algorithm": manifest["aead_algorithm"],
                     "value": "nonce " + b64d(manifest["aes_gcm_nonce_b64"]).hex() + ", tag " + ciphertext[-16:].hex()[:16] + "…",
                     "preview_hex": None, "why": "Encrypts the PDF; the tag detects any change. Bound to: " + manifest["aad"]},
                    {"step": "Fingerprint", "algorithm": manifest["hash_algorithm"],
                     "value": manifest["ciphertext_sha3_256_hex"], "preview_hex": None,
                     "why": "Hash of the encrypted file; the same value is stored on the blockchain."},
                    {"step": "Signature", "algorithm": manifest["signature_algorithm"],
                     "value": f"{len(sig):,}-byte signature", "preview_hex": sig[:24].hex(),
                     "why": "Signs every field above plus the release time. Quantum-safe (NIST FIPS 204)."},
                ],
                "blockchain": chain,
                "chain_mode": getattr(self.blockchain, "MODE", "unknown"),
            }

        out = self._run("STATUS_CHECK", actor, request_id, work, paper_id=paper_id)
        self._emit("STATUS_CHECK", actor, request_id, paper_id=paper_id,
                   paper_version=out["paper_version"], action="AUTO_REFRESH" if auto_refresh else "INSPECT")
        return out

    def stolen_ciphertext(self, *, paper_id, actor, request_id=None):
        """What a thief who copies the storage gets: the raw encrypted bytes (admin/auditor)."""
        def work():
            authz.require(actor, "read_events")          # admin + auditor only
            if not pipeline._ID_RE.match(str(paper_id)):
                raise ExamCryptoError("INVALID_INPUT", "bad paper_id")
            v = pipeline._latest_version(self.storage, paper_id)
            return v, self.storage.get(object_keys(paper_id, v)[0])

        v, data = self._run("STATUS_CHECK", actor, request_id, work, paper_id=paper_id)
        self._emit("STATUS_CHECK", actor, request_id, paper_id=paper_id, paper_version=v,
                   action="CIPHERTEXT_DOWNLOAD")
        return v, data

    # ----------------------------------------------------------------- manifest
    def signed_manifest(self, *, paper_id, actor, version=None, request_id=None):
        def work():
            manifest, _ = self._verified(paper_id, version, actor)
            _, mf_key = object_keys(paper_id, manifest["paper_version"])
            envelope, signature_b64 = mf.from_envelope_bytes(self.storage.get(mf_key))
            return {"manifest": envelope, "signature_b64": signature_b64,
                    "manifest_sha3_256_hex": sha3_256_hex(mf.signed_bytes(envelope))}

        out = self._run("MANIFEST_READ", actor, request_id, work, paper_id=paper_id)
        self._emit("MANIFEST_READ", actor, request_id, paper_id=paper_id,
                   paper_version=out["manifest"]["paper_version"])
        return out

    # ------------------------------------------------------------------ release
    def release(self, *, paper_id, actor, version=None, request_id=None):
        def chain_authorize(manifest):
            status = self.blockchain.get_status(manifest["paper_id"], manifest["paper_version"])
            pipeline.check_chain_authorization(manifest, status)

        manifest, plaintext = self._run("RELEASE_REQUEST", actor, request_id, lambda:
            pipeline.release_paper(
                storage=self.storage, paper_id=paper_id, version=version,
                trusted_signer_public=self.keystore.signer_public(),
                load_recipient_private=lambda: self.keystore.recipient_private(self._passphrase),
                actor=actor, now=self.clock(),
                chain_authorize=chain_authorize if self.require_chain_release else None),
            paper_id=paper_id, paper_version=version)
        self._emit("RELEASE_REQUEST", actor, request_id, paper_id=paper_id,
                   paper_version=manifest["paper_version"], exam_id=manifest["exam_id"],
                   ciphertext_sha3_256_hex=manifest["ciphertext_sha3_256_hex"])
        return manifest, plaintext

    # ------------------------------------------------------------------- events
    def recent_events(self, *, actor, limit=100, request_id=None):
        self._run("AUTH", actor, request_id, lambda: authz.require(actor, "read_events"))
        return self.events.read(limit=max(1, min(limit, 1000)))

    def verify_events(self, *, actor, audit_public=None, request_id=None):
        self._run("AUTH", actor, request_id, lambda: authz.require(actor, "read_events"))
        return verify_chain(self.events.read(limit=0), audit_public)

    def anchor_events(self, *, actor, request_id=None, max_batch: int = 500):
        """Anchor every event not yet on-chain, as contiguous batches (AuditAnchor rule)."""
        def work():
            authz.require(actor, "anchor_events")
            start = self.blockchain.anchored_seq() + 1
            pending = [e for e in self.events.read(limit=0) if e["seq"] >= start]
            batches = []
            for i in range(0, len(pending), max_batch):
                chunk = pending[i:i + max_batch]
                res = self.blockchain.anchor_events(
                    chunk[0]["seq"], chunk[-1]["seq"], ["0x" + e["event_hash"] for e in chunk],
                    critical=any(e["event_type"] == "RELEASE_REQUEST" for e in chunk))
                batches.append({"first_seq": chunk[0]["seq"], "last_seq": chunk[-1]["seq"], **res})
                if res["status"] == "FAILED":
                    break
            return {"anchored_batches": batches, "pending_before": len(pending)}

        out = self._run("ANCHOR", actor, request_id, work)
        self._emit("ANCHOR", actor, request_id)
        return out
