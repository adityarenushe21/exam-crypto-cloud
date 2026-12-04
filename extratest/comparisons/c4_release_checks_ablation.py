# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
"""Comparison 4: ablation of the six release checks - what happens if a check is removed?

"Ablation" = switch off one part and measure what breaks. Uses the seal/release model from
extra/crypto/07_hybrid_seal_and_release.py (same order of checks as core_crypto/examcrypto/pipeline.py),
with real ML-KEM-768, HKDF, AES-256-GCM, SHA3-256 and ML-DSA-65.
    python extratest/comparisons/c4_release_checks_ablation.py
"""

import hashlib
import hmac
import importlib.util
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common import ROOT, save, table

spec = importlib.util.spec_from_file_location("hybrid", ROOT / "extra/crypto/07_hybrid_seal_and_release.py")
H = importlib.util.module_from_spec(spec); spec.loader.exec_module(H)

CHECKS = ["1 Signer", "2 Signature", "3 Fingerprint", "4 Time", "5 Chain record", "6 3-of-5", "7 AES-GCM tag"]
BEFORE = datetime(2026, 12, 10, 4, 10, tzinfo=timezone.utc)
AFTER = datetime(2026, 12, 10, 4, 31, tzinfo=timezone.utc)
REAL_PDF = b"%PDF-1.7 CS301 REAL PAPER"


def release(enabled, ct, env, trusted, chain, now, rel):
    """Returns ('REFUSED', check) or ('OPENED', plaintext). Only checks in `enabled` run."""
    m, sig = env["manifest"], bytes.fromhex(env["signature"])
    if "1 Signer" in enabled and m["signer_key_id"] != H.key_id(trusted):
        return "REFUSED", "1 Signer"
    if "2 Signature" in enabled:
        try:
            trusted.verify(sig, H.canon(m), H.CTX)
        except InvalidSignature:
            return "REFUSED", "2 Signature"
    if "3 Fingerprint" in enabled and not hmac.compare_digest(hashlib.sha3_256(ct).hexdigest(),
                                                               m["ciphertext_sha3_256"]):
        return "REFUSED", "3 Fingerprint"
    if "4 Time" in enabled and now < datetime.fromisoformat(m["release_at_utc"].replace("Z", "+00:00")):
        return "REFUSED", "4 Time"
    if "5 Chain record" in enabled and (chain["status"] != "Released" or chain["hash"] != m["ciphertext_sha3_256"]
                                        or chain["release_at"] > m["release_at_utc"]):
        return "REFUSED", "5 Chain record"
    if "6 3-of-5" in enabled and chain["approvals"] < 3:
        return "REFUSED", "6 3-of-5"
    secret = rel.decapsulate(bytes.fromhex(m["kem_ciphertext"]))
    key = H.content_key(secret, bytes.fromhex(m["hkdf_salt"]), m["paper_id"], m["version"])
    nonce, aad = bytes.fromhex(m["nonce"]), H.aad(m)
    if "7 AES-GCM tag" in enabled:
        try:
            return "OPENED", AESGCM(key).decrypt(nonce, ct, aad)
        except InvalidTag:
            return "REFUSED", "7 AES-GCM tag"
    # without the tag check: decrypt with counter mode only (what happens if integrity is not verified)
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    d = Cipher(algorithms.AES(key), modes.CTR(nonce + b"\x00\x00\x00\x02")).decryptor()
    return "OPENED", d.update(ct[:-16]) + d.finalize()


def build():
    rel, auth = MLKEM768PrivateKey.generate(), MLDSA65PrivateKey.generate()
    ct, env = H.seal(REAL_PDF, "CS301", "CS301-END", "2026-12-10T04:30:00Z", rel.public_key(), auth)
    fp = env["manifest"]["ciphertext_sha3_256"]
    good_chain = {"status": "Released", "hash": fp, "approvals": 3, "release_at": "2026-12-10T04:30:00Z"}
    sealed_chain = dict(good_chain, status="Sealed", approvals=0)
    rohan = MLDSA65PrivateKey.generate()

    # attacker's own fake paper, correctly encrypted to the real release public key
    fake_ct, fake_env = H.seal(b"%PDF-1.7 ROHAN'S FAKE PAPER", "CS301", "CS301-END", "2026-12-10T04:30:00Z",
                               rel.public_key(), auth)                     # insider: real signing key
    own_ct, own_env = H.seal(b"%PDF-1.7 ROHAN'S FAKE PAPER", "CS301", "CS301-END", "2026-12-10T04:30:00Z",
                             rel.public_key(), rohan)                      # outsider: his own key
    edited = {"manifest": dict(env["manifest"], release_at_utc="2026-12-10T04:00:00Z"), "signature": env["signature"]}
    early_m = dict(env["manifest"], release_at_utc="2026-12-10T04:00:00Z")
    insider_early = {"manifest": early_m, "signature": auth.sign(H.canon(early_m), H.CTX).hex()}
    swapped = bytearray(ct); swapped[3] ^= 0xFF

    attacks = [
        ("A1 Open at 09:40, chain still Sealed", (ct, env, sealed_chain, BEFORE)),
        ("A2 Open at 10:01, no approvals yet", (ct, env, sealed_chain, AFTER)),
        ("A3 Open at 10:01, only 2 approvals (chain says Released by mistake)",
         (ct, env, dict(good_chain, approvals=2), AFTER)),
        ("A4 Swap/corrupt the stored file", (bytes(swapped), env, good_chain, AFTER)),
        ("A5 Edit release time to 09:30, open at 09:40", (ct, edited, sealed_chain, BEFORE)),
        ("A6 Outsider replaces paper with own fake, signs with own key", (own_ct, own_env, good_chain, AFTER)),
        ("A7 Insider (real signing key) replaces paper with a fake", (fake_ct, fake_env, good_chain, AFTER)),
        ("A8 Insider (real signing key) moves time to 09:30, opens 09:40", (ct, insider_early, sealed_chain, BEFORE)),
    ]
    return rel, auth, attacks


def outcome(enabled, rel, auth, args):
    ct, env, chain, now = args
    status, x = release(enabled, ct, env, auth.public_key(), chain, now, rel)
    if status == "REFUSED":
        return "refused", x
    if x == REAL_PDF:
        return "LEAK", "real paper opened early/without approval"
    return "FAKE", "wrong/garbage paper accepted"


def main():
    rel, auth, attacks = build()
    full = set(CHECKS)

    # A. each check ALONE: which attacks can it stop by itself?
    alone_rows, layers_count = [], {}
    for name, args in attacks:
        cells = []
        for c in CHECKS:
            r, _ = outcome({c}, rel, auth, args)
            cells.append("✅" if r == "refused" else "·")
        layers_count[name] = cells.count("✅")
        alone_rows.append([name] + cells + [layers_count[name]])

    # B. ablation: all checks ON except one.
    abl_rows = []
    for removed in [None] + CHECKS:
        enabled = full - {removed} if removed else full
        res = [outcome(enabled, rel, auth, args)[0] for _, args in attacks]
        broken = [attacks[i][0].split()[0] for i, r in enumerate(res) if r != "refused"]
        abl_rows.append(["**none (full system)**" if removed is None else f"without {removed}",
                         f"{res.count('refused')}/{len(attacks)}",
                         ", ".join(f"{b} ({res[[a[0].split()[0] for a in attacks].index(b)]})" for b in broken) or "-"])

    # C. two checks switched off at once
    import itertools
    pair_rows = []
    for a, b in itertools.combinations(CHECKS, 2):
        res = [outcome(full - {a, b}, rel, auth, args)[0] for _, args in attacks]
        bad = [f"{attacks[i][0].split()[0]} ({r})" for i, r in enumerate(res) if r != "refused"]
        if bad:
            pair_rows.append([f"{a} + {b}", ", ".join(bad)])
    n_pairs = len(list(itertools.combinations(CHECKS, 2)))

    # D. control: correct release works with all checks
    ok = outcome(full, rel, auth, (attacks[0][1][0], attacks[0][1][1],
                                   {"status": "Released", "hash": attacks[0][1][1]["manifest"]["ciphertext_sha3_256"],
                                    "approvals": 3, "release_at": "2026-12-10T04:30:00Z"}, AFTER))
    body = f"""
Paper CS301 opens at 10:00 IST. Eight attacks are run against the release logic with real post-quantum keys.
"LEAK" = the real paper came out when it should not; "FAKE" = a wrong or forged paper was accepted as genuine.
Control check: a correct release at 10:01 with 3 approvals gives **{"the real paper" if ok[0] == "LEAK" else ok}**.

## A. Which single check can stop each attack on its own?

{table(["Attack"] + CHECKS + ["Layers that stop it"], alone_rows, ["---"] + [":-:"] * len(CHECKS) + [":-:"])}

## B. Ablation: switch off ONE check and run all eight attacks again

{table(["Configuration", "Attacks refused", "Attacks that now succeed (what happens)"], abl_rows)}

## C. Switch off TWO checks at once

Of the {n_pairs} possible pairs, **{len(pair_rows)}** let at least one attack through:

{table(["Checks removed", "Attacks that now succeed"], pair_rows)}

Most of these pairs contain check 5 or 6, which already have no backup for A7 and A3. Among the pairs that
contain neither, only **{", ".join(r[0] for r in pair_rows if "5 " not in r[0] and "6 " not in r[0]) or "none"}**
lets an attack through.

## What this shows

1. **With all checks on, all 8 attacks are refused**, and the correct release still works (control).
2. **The checks overlap on purpose.** Removing any ONE of checks 1, 2, 3, 4 or 7 still refuses all 8 attacks,
   because each of those attacks is also caught by another layer (table A). A single bug or misconfiguration
   therefore does not open the paper. Table C shows where the overlap ends: certain PAIRS of missing checks do
   let attacks through.
3. **Two checks have no backup in this model:** the blockchain record (5) is the only defence against an insider
   who has the real signing key and substitutes a fake paper (A7), and the 3-of-5 count (6) is the only defence
   if the chain wrongly reported Released with 2 approvals (A3). In the real system the 3-of-5 count is enforced
   inside the smart contract itself, which cannot report Released with fewer than 3 approvals.
4. **Why keep the overlapping checks?** (a) Checks 1-4 run BEFORE the private key is touched and before the
   network is used, so most bad requests fail cheaply and early. (b) Each gives a precise reason code
   (UNTRUSTED_SIGNER, SIGNATURE_INVALID, ...) for the audit log and the AI. (c) They still protect the paper if
   the blockchain or its gateway is wrong, down, or compromised.
"""
    save("c4_release_checks_ablation", "Comparison 4: ablation of the release checks", body)


if __name__ == "__main__":
    main()
