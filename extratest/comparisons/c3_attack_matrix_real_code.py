# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
"""Comparison 3: every attack against the REAL ExamVault code - which defence stops it.

Uses the real modules (core_crypto/examcrypto: PaperService, pipeline, LocalStorage, signed audit log,
MockBlockchain with the same rules as the ExamVault contract) in a temporary folder with throw-away keys.
For each attack it records: the reason code, whether any plaintext came out, and whether the attempt
was written to the signed audit log.
    python extratest/comparisons/c3_attack_matrix_real_code.py
"""

import json
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from common import ROOT, save, table

sys.path.insert(0, str(ROOT / "core_crypto"))
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey  # noqa: E402

from examcrypto import manifest as mf  # noqa: E402
from examcrypto import signatures  # noqa: E402
from examcrypto.blockchain import MockBlockchain  # noqa: E402
from examcrypto.encoding import b64e  # noqa: E402
from examcrypto.errors import ExamCryptoError  # noqa: E402
from examcrypto.events import JsonlEventSink  # noqa: E402
from examcrypto.hashing import key_id, sha3_256_hex  # noqa: E402
from examcrypto.keystore import KeyStore  # noqa: E402
from examcrypto.service import PaperService  # noqa: E402
from examcrypto.storage import LocalStorage, object_keys  # noqa: E402

PASS = b"comparison-passphrase-123"
PDF = b"%PDF-1.4\nCS301 END-SEMESTER QUESTION PAPER\nQ1. Explain lattice cryptography.\n%%EOF\n"
RELEASE_AT = "2026-12-10T04:30:00Z"                              # 10:00 IST
T_BEFORE = datetime(2026, 12, 10, 4, 10, tzinfo=timezone.utc)   # 09:40 IST
T_AFTER = datetime(2026, 12, 10, 4, 31, tzinfo=timezone.utc)    # 10:01 IST
T_SEAL = datetime(2026, 12, 9, 10, 0, tzinfo=timezone.utc)
AUTHORITY = {"actor_id": "aditya", "role": "exam_authority"}
OFFICER = {"actor_id": "ayu", "role": "release_officer"}


class World:
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.now = [T_SEAL]
        clock = lambda: self.now[0]                              # noqa: E731
        self.ks = KeyStore(self.tmp / "keys"); self.ks.init_keys(PASS)
        self.storage = LocalStorage(self.tmp / "storage")
        self.chain = MockBlockchain(self.tmp / "chain.json", clock=clock)
        self.events = JsonlEventSink(self.tmp / "events.jsonl", signer=self.ks.audit_private(PASS)
                                     if hasattr(self.ks, "audit_private") else None)
        self.svc = PaperService(storage=self.storage, keystore=self.ks, passphrase=PASS, events=self.events,
                                blockchain=self.chain, clock=clock)
        self.pid = self.svc.seal(plaintext=PDF, exam_id="CS301-END", release_at_utc=RELEASE_AT,
                                 actor=AUTHORITY)["paper_id"]

    def approve(self, n):
        for c in range(n):
            self.chain.approve_release(self.pid, 1, c)

    def paths(self):
        ct, m = object_keys(self.pid, 1)
        return self.storage.root / ct, self.storage.root / m

    def edit_manifest(self, change, sign_with=None):
        _, mpath = self.paths()
        env = json.loads(mpath.read_text())
        change(env["manifest"])
        if sign_with is not None:
            env["signature_b64"] = b64e(signatures.sign(sign_with, mf.signed_bytes(env["manifest"])))
        mpath.write_text(json.dumps(env))

    def last_event(self):
        lines = (self.tmp / "events.jsonl").read_text().strip().splitlines()
        return json.loads(lines[-1])

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


# ------------------------------------------------------------------ attacks
def a_control(w):
    w.now[0] = T_AFTER; w.approve(3)


def a_early(w):
    w.now[0] = T_BEFORE


def a_no_approvals(w):
    w.now[0] = T_AFTER


def a_two_approvals(w):
    w.now[0] = T_AFTER; w.approve(2)


def a_frozen(w):
    w.now[0] = T_AFTER; w.chain.set_status(w.pid, 1, "FROZEN")


def a_wrong_role(w):
    w.now[0] = T_AFTER; w.approve(3); return {"role": "exam_authority", "actor_id": "aditya"}


def a_admin(w):
    w.now[0] = T_AFTER; w.approve(3); return {"role": "admin", "actor_id": "nayan"}


def a_swap_file(w):
    w.now[0] = T_AFTER; w.approve(3)
    ct, _ = w.paths(); ct.write_bytes(b"\x00" * len(ct.read_bytes()))


def a_edit_time(w):
    w.now[0] = T_BEFORE
    w.edit_manifest(lambda m: m.update(release_at_utc="2026-12-10T04:00:00Z"))


def a_own_signer(w):
    w.now[0] = T_AFTER; w.approve(3)
    rohan = MLDSA65PrivateKey.generate()
    w.edit_manifest(lambda m: m.update(signer_key_id=key_id(rohan.public_key().public_bytes_raw())), sign_with=rohan)


def a_insider_earlier(w):
    w.now[0] = T_BEFORE
    early = "2026-12-10T04:00:00Z"

    def change(m):
        m["aad"] = m["aad"].replace(m["release_at_utc"], early); m["release_at_utc"] = early
    w.edit_manifest(change, sign_with=w.ks.signer_private(PASS))


def a_insider_swap(w):
    w.now[0] = T_AFTER; w.approve(3)
    ct, _ = w.paths(); fake = bytearray(ct.read_bytes()); fake[0] ^= 1; ct.write_bytes(bytes(fake))
    w.edit_manifest(lambda m: m.update(ciphertext_sha3_256_hex=sha3_256_hex(bytes(fake))),
                    sign_with=w.ks.signer_private(PASS))


def a_not_on_chain(w):
    w.now[0] = T_AFTER
    w.chain.path.write_text(json.dumps({"papers": {}, "audit": {"last_seq": 0, "batches": []}}))


def a_stolen_file(w):
    w.now[0] = T_AFTER; w.approve(3)
    other = KeyStore(w.tmp / "rohan_keys"); other.init_keys(PASS)
    w.svc.keystore = _MixedKeys(w.ks, other)         # Rohan's own ML-KEM private key


class _MixedKeys:
    """Real signer/audit keys, but the ML-KEM private key belongs to someone else."""
    def __init__(self, real, other):
        self.real, self.other = real, other

    def __getattr__(self, name):
        return getattr(self.other if name == "recipient_private" else self.real, name)


ATTACKS = [
    ("Control: correct release at 10:01 after 3 of 5 approvals", a_control, None, "-"),
    ("Release at 09:40 (before exam time)", a_early, None, "Time lock (signed release time)"),
    ("Release at 10:01, no custodian approvals", a_no_approvals, None, "Blockchain: 3-of-5 rule"),
    ("Release at 10:01, only 2 of 5 approvals", a_two_approvals, None, "Blockchain: 3-of-5 rule"),
    ("Release of a paper frozen by custodians", a_frozen, None, "Blockchain: freeze"),
    ("Exam authority (uploader) clicks Release", a_wrong_role, "role", "Role-based access"),
    ("Administrator clicks Release", a_admin, "role", "Role-based access"),
    ("Rohan swaps the encrypted file in storage", a_swap_file, None, "SHA3-256 fingerprint"),
    ("Rohan edits the release time in the manifest", a_edit_time, None, "ML-DSA-65 signature"),
    ("Rohan signs a manifest with his own key", a_own_signer, None, "Pinned signer key"),
    ("Insider with the REAL signing key moves the time earlier", a_insider_earlier, None,
     "Blockchain record (time) + AES-GCM AAD"),
    ("Insider with the REAL signing key swaps file and re-signs", a_insider_swap, None,
     "Blockchain record (fingerprint)"),
    ("Paper not registered on the blockchain", a_not_on_chain, None, "Blockchain record"),
    ("Rohan has the file but not the release private key", a_stolen_file, None,
     "ML-KEM-768 (only the right private key opens it)"),
]


def main():
    rows, refused, leaked = [], 0, 0
    for name, attack, kind, defence in ATTACKS:
        w = World()
        try:
            actor = attack(w) or OFFICER
            try:
                _, plaintext = w.svc.release(paper_id=w.pid, actor=actor)
                result, out = "RELEASED", plaintext == PDF
            except ExamCryptoError as e:
                result, out = e.reason_code, False
            ev = w.last_event()
            logged = f"{ev['event_type']} / {ev['result']}" + (f" / {ev['reason_code']}" if ev.get("reason_code") else "")
        finally:
            w.close()
        is_control = attack is a_control
        if not is_control:
            refused += result != "RELEASED"
            leaked += out
        rows.append([name, f"`{result}`", "**yes (correct)**" if is_control and out else ("**LEAKED**" if out else "no"),
                     defence, logged])
    body = f"""
Every row is a separate, fresh run of the **real** `core_crypto/examcrypto` code: `PaperService.release` with real
ML-KEM-768 / ML-DSA-65 keys, write-once storage, the signed audit log, and `MockBlockchain` (which follows the
same rules as Harsh's `ExamVault.sol`: time lock, 3-of-5 approvals, freeze). Paper CS301 opens at 10:00 IST.

{table(["Attack", "Result (reason code)", "Plaintext returned?", "Defence that stopped it", "Written to signed audit log"],
       rows)}

## Result

- **{refused} of {len(ATTACKS) - 1} attacks refused, {leaked} leaked any plaintext.** The control row shows the
  same code does release the paper when everything is correct, so the refusals are not a broken system.
- **More than one layer:** the two insider rows assume Rohan has stolen the real authority signing key, so the
  signature check passes. The blockchain record still stops him, because the on-chain fingerprint and release
  time were written when the paper was sealed and cannot be changed.
- **Every refusal is logged** with its reason code in the hash-chained, ML-DSA-signed audit log, where the AI
  module counts it (for example `RELEASE_TIME_NOT_REACHED` feeds the EARLY_RELEASE_PROBING rule).
"""
    save("c3_attack_matrix_real_code", "Comparison 3: attack matrix against the real ExamVault code", body)


if __name__ == "__main__":
    main()
