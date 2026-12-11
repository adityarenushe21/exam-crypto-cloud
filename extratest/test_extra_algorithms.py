# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
r"""Tests for the extra/ algorithm files: every claim the explanations make is checked here.

    python -m pytest extratest/test_extra_algorithms.py -v      (from the repository root)
"""

import contextlib
import copy
import hashlib
import importlib.util
import io
import itertools
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

EXTRA = Path(__file__).resolve().parent.parent / "extra"
sys.path.insert(0, str(EXTRA / "ai"))           # toy_data helper used by the AI files


def load(rel):
    path = EXTRA / rel
    spec = importlib.util.spec_from_file_location(path.stem.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_main(mod):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        mod.main()
    return buf.getvalue()


# =================================================================== crypto
class TestMLKEM:
    def test_sizes_match_fips_203(self):
        k = MLKEM768PrivateKey.generate()
        secret, capsule = k.public_key().encapsulate()
        assert len(secret) == 32 and len(capsule) == 1088

    def test_right_key_recovers_secret_wrong_key_does_not(self):
        k = MLKEM768PrivateKey.generate()
        secret, capsule = k.public_key().encapsulate()
        assert k.decapsulate(capsule) == secret
        assert MLKEM768PrivateKey.generate().decapsulate(capsule) != secret

    def test_demo_runs(self):
        out = run_main(load("crypto/01_ml_kem_768.py"))
        assert "Receiver got same  : True" in out and "Rohan's wrong key  : False" in out


class TestHKDF:
    def test_hand_written_equals_library(self):
        m = load("crypto/02_hkdf_sha256.py")
        for _ in range(20):
            s, salt, info = os.urandom(32), os.urandom(32), os.urandom(40)
            assert m.hkdf_by_hand(s, salt, info) == m.hkdf_library(s, salt, info)

    def test_rfc5869_test_case_1(self):
        m = load("crypto/02_hkdf_sha256.py")
        okm = m.hkdf_by_hand(bytes.fromhex("0b" * 22), bytes.fromhex("000102030405060708090a0b0c"),
                             bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
        assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                             "34007208d5b887185865")

    def test_different_paper_version_gives_different_key(self):
        m = load("crypto/02_hkdf_sha256.py")
        s, salt = os.urandom(32), os.urandom(32)
        assert m.hkdf_library(s, salt, b"|paper_version=1") != m.hkdf_library(s, salt, b"|paper_version=2")


class TestAESGCM:
    key, nonce, aad = AESGCM.generate_key(256), os.urandom(12), b"paper_id=CS301|release=10:00"

    def test_round_trip_and_tag_size(self):
        ct = AESGCM(self.key).encrypt(self.nonce, b"paper", self.aad)
        assert len(ct) == len(b"paper") + 16
        assert AESGCM(self.key).decrypt(self.nonce, ct, self.aad) == b"paper"

    @pytest.mark.parametrize("bit", range(0, 21 * 8, 13))
    def test_any_flipped_bit_is_refused(self, bit):
        ct = bytearray(AESGCM(self.key).encrypt(self.nonce, b"paper", self.aad))
        ct[bit // 8] ^= 1 << (bit % 8)
        with pytest.raises(InvalidTag):
            AESGCM(self.key).decrypt(self.nonce, bytes(ct), self.aad)

    def test_changed_aad_is_refused(self):
        ct = AESGCM(self.key).encrypt(self.nonce, b"paper", self.aad)
        with pytest.raises(InvalidTag):
            AESGCM(self.key).decrypt(self.nonce, ct, self.aad.replace(b"10:00", b"09:00"))

    def test_demo_runs(self):
        out = run_main(load("crypto/03_aes_256_gcm.py"))
        assert out.count("REFUSED") == 3


class TestSHA3:
    def test_fips_202_empty_string_vector(self):
        assert hashlib.sha3_256(b"").hexdigest() == \
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"

    def test_avalanche_about_half_the_bits(self):
        m = load("crypto/04_sha3_256.py")
        flips = []
        for i in range(300):
            a = int(m.fingerprint(b"paper %d" % i), 16)
            b = int(m.fingerprint(b"paper %d!" % i), 16)
            flips.append(bin(a ^ b).count("1"))
        assert 120 < np.mean(flips) < 136


class TestMLDSA:
    def test_signature_size_fips_204(self):
        k = MLDSA65PrivateKey.generate()
        assert len(k.sign(b"m", b"ctx")) == 3309

    def test_edit_wrong_key_and_wrong_context_refused(self):
        k = MLDSA65PrivateKey.generate()
        sig = k.sign(b"release=10:00", b"exam-crypto-cloud/manifest/v1")
        k.public_key().verify(sig, b"release=10:00", b"exam-crypto-cloud/manifest/v1")
        for msg, ctx, pub in [(b"release=09:00", b"exam-crypto-cloud/manifest/v1", k.public_key()),
                              (b"release=10:00", b"other", k.public_key()),
                              (b"release=10:00", b"exam-crypto-cloud/manifest/v1",
                               MLDSA65PrivateKey.generate().public_key())]:
            with pytest.raises(InvalidSignature):
                pub.verify(sig, msg, ctx)

    def test_demo_runs(self):
        out = run_main(load("crypto/05_ml_dsa_65.py"))
        assert "Original manifest           : VALID" in out and out.count("INVALID") == 3


class TestScryptKeyFile:
    def test_same_salt_same_key_different_salt_different_key(self):
        m = load("crypto/06_scrypt_key_protection.py")
        s = os.urandom(16)
        assert m.stretch(b"pass", s) == m.stretch(b"pass", s)
        assert m.stretch(b"pass", s) != m.stretch(b"pass", os.urandom(16))


@pytest.fixture(scope="module")
def world():
    m = load("crypto/07_hybrid_seal_and_release.py")
    rel, auth = MLKEM768PrivateKey.generate(), MLDSA65PrivateKey.generate()
    ct, env = m.seal(b"%PDF CS301", "CS301", "CS301-END", "2026-12-10T04:30:00Z", rel.public_key(), auth)
    fp = env["manifest"]["ciphertext_sha3_256"]
    return m, rel, auth, ct, env, fp


class TestHybridPipeline:

    after = datetime(2026, 12, 10, 4, 31, tzinfo=timezone.utc)
    before = datetime(2026, 12, 10, 4, 10, tzinfo=timezone.utc)

    def test_all_checks_pass_returns_paper(self, world):
        m, rel, auth, ct, env, fp = world
        assert m.release(ct, env, auth.public_key(), {"status": "Released", "hash": fp, "approvals": 3},
                         self.after, rel) == b"%PDF CS301"

    @pytest.mark.parametrize("attack,check", [
        ("early", "check 4"), ("chain_sealed", "check 5"), ("two_approvals", "check 6"),
        ("swap_file", "check 3"), ("edit_time", "check 2"), ("own_signer", "check 1")])
    def test_each_attack_stopped_at_expected_check(self, world, attack, check):
        m, rel, auth, ct, env, fp = world
        ok = {"status": "Released", "hash": fp, "approvals": 3}
        args = dict(ciphertext=ct, envelope=env, trusted_public=auth.public_key(), chain=ok, now=self.after,
                    release_private=rel)
        if attack == "early":
            args["now"] = self.before
        elif attack == "chain_sealed":
            args["chain"] = {"status": "Sealed", "hash": fp}
        elif attack == "two_approvals":
            args["chain"] = dict(ok, approvals=2)
        elif attack == "swap_file":
            args["ciphertext"] = b"X" * len(ct)
        elif attack == "edit_time":
            args["envelope"] = {"manifest": dict(env["manifest"], release_at_utc="2026-12-10T03:00:00Z"),
                                "signature": env["signature"]}
        else:
            rohan = MLDSA65PrivateKey.generate()
            fake = dict(env["manifest"], signer_key_id=m.key_id(rohan.public_key()))
            args["envelope"] = {"manifest": fake, "signature": rohan.sign(m.canon(fake), m.CTX).hex()}
        with pytest.raises(m.Refused, match=check):
            m.release(**args)


class TestInsider:
    def test_real_key_is_not_enough(self):
        out = run_main(load("crypto/09_insider_with_real_key.py"))
        lines = out.splitlines()
        assert "REFUSED" in lines[0] and "check 5" in lines[0]
        assert "REFUSED" in lines[1] and "check 5" in lines[1]
        assert "RELEASED" in lines[2]


class TestAuditChain:
    def test_edit_delete_and_rebuild_all_detected(self):
        out = run_main(load("crypto/08_hash_chained_audit_log.py"))
        assert "Untouched log            : OK" in out
        assert "hash mismatch" in out and "missing or reordered" in out and "bad signature" in out


# =========================================================== access control
class TestPasswords:
    def test_hash_verify_and_salt(self):
        m = load("access_control/01_scrypt_password_hashing.py")
        h = m.hash_password("Officer@2026")
        assert m.verify_password("Officer@2026", h) and not m.verify_password("officer@2026", h)
        assert h != m.hash_password("Officer@2026")

    @pytest.mark.parametrize("pw,ok", [("short1", False), ("password123", False), ("aaaaaaaaaaaa", False),
                                       ("ayu-secret-ayu", False), ("Officer@2026", True)])
    def test_policy(self, pw, ok):
        m = load("access_control/01_scrypt_password_hashing.py")
        assert (m.policy_problems(pw, "ayu") == []) == ok


class TestTOTP:
    def test_rfc6238_sha1_vectors_6_digits(self):
        m = load("access_control/02_totp_two_factor.py")
        key = b"12345678901234567890"
        # RFC 6238 appendix B values (8 digits) -> last 6 digits
        for t, code8 in [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                         (1234567890, "89005924"), (2000000000, "69279037")]:
            assert m.hotp(key, t // 30) == code8[-6:]

    def test_replay_and_window(self):
        m = load("access_control/02_totp_two_factor.py")
        s, t = m.generate_secret(), 1_765_340_000
        c = m.code_at(s, t)
        step = m.verify(s, c, t)
        assert step is not None
        assert m.verify(s, c, t + 5, last_step=step) is None
        assert m.verify(s, c, t + 120) is None


class TestSessions:
    def test_timeouts_logout_and_roles(self):
        out = run_main(load("access_control/03_sessions_and_roles.py"))
        assert "After 10 min         : valid" in out
        assert "expired (idle > 30 min)" in out and "expired (absolute limit 8 h)" in out
        assert "After logout         : rejected" in out
        assert "exam_authority   -> release     : ROLE_NOT_ALLOWED" in out
        assert "admin            -> release     : ROLE_NOT_ALLOWED" in out


class TestLockout:
    def test_fifth_failure_locks_even_correct_password(self):
        m = load("access_control/04_account_lockout.py")
        from datetime import timedelta
        a, t = m.Account("ayu"), datetime(2026, 12, 10, 3, 0, tzinfo=timezone.utc)
        results = [a.login(False, t + timedelta(minutes=i)) for i in range(5)]
        assert "LOCKED" in results[-1]
        assert a.login(True, t + timedelta(minutes=8)).startswith("ACCOUNT_LOCKED")
        assert a.login(True, t + timedelta(minutes=20)) == "SUCCESS"


# =============================================================== blockchain
class TestMerkle:
    def test_keccak_vectors(self):
        m = load("blockchain/01_merkle_tree_audit_anchoring.py")
        assert m.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        assert m.keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        assert len(m.keccak256(b"x" * 300)) == 32           # multi-block input

    @pytest.mark.parametrize("n", [1, 2, 3, 5, 8, 13])
    def test_every_leaf_proves_and_edits_fail(self, n):
        m = load("blockchain/01_merkle_tree_audit_anchoring.py")
        leaves = [m.audit_leaf(hashlib.sha3_256(b"%d" % i).digest()) for i in range(n)]
        levels = m.build_levels(leaves)
        root = levels[-1][0]
        for i in range(n):
            p = m.proof(levels, i)
            assert m.verify(p, root, leaves[i])
            assert not m.verify(p, root, m.audit_leaf(b"\x00" * 32))


class TestShamir:
    def test_any_3_of_5_rebuild_2_do_not(self):
        m = load("blockchain/02_shamir_secret_sharing.py")
        key = os.urandom(32)
        shares = m.split(key, 5, 3)
        assert all(m.combine(list(c)) == key for c in itertools.combinations(shares, 3))
        assert all(m.combine(list(c)) != key for c in itertools.combinations(shares, 2))


class TestContractModel:
    def test_reverts_and_release(self):
        out = run_main(load("blockchain/03_time_lock_and_threshold_release.py"))
        for code in ("NotController", "BadParam", "PaperExists", "TooEarly", "NotCustodian", "AlreadyVoted"):
            assert code in out
        assert "Status now: Released" in out

    def test_proposals(self):
        out = run_main(load("blockchain/04_emergency_proposals_freeze.py"))
        assert "Frozen  (2 of 5 were enough)" in out and "Status                              : Sealed" in out
        assert "NotAuthorizedToPropose" in out and "Expired" in out and "LATER" in out


# ======================================================================= AI
class TestAI:
    def test_features_count_and_window(self):
        m = load("ai/01_feature_extraction.py")
        assert len(m.FEATURES) == 18
        out = run_main(m)
        assert "early_release_1h = 5" in out

    @pytest.mark.parametrize("case,score,reason", [
        (dict(events_10m=2), 0, None),
        (dict(hour_local=22, off_hours=1, events_10m=3, distinct_papers_1h=1), 0, None),
        (dict(denied_10m=3), 40, "REPEATED_DENIALS"),
        (dict(early_release_1h=5, denied_10m=5), 80, "EARLY_RELEASE_PROBING"),
        (dict(integrity_fail_1h=1), 80, "INTEGRITY_FAILURE"),
        (dict(auth_fail_10m=9), 75, "AUTH_FAILURE_BURST"),
        (dict(role_denied_1h=3), 70, "ROLE_PROBING"),
        (dict(blocked_paper_1h=2), 70, "BLOCKED_PAPER_ACCESS"),
        (dict(off_hours=1, distinct_papers_1h=5), 65, "OFF_HOURS_BULK_ACCESS"),
        (dict(events_10m=15), 45, "HIGH_REQUEST_RATE"),
    ])
    def test_each_of_the_8_rules(self, case, score, reason):
        m = load("ai/02_rule_engine.py")
        s, reasons = m.evaluate(m.vec(**case))
        assert s == score and (reason is None and reasons == [] or reasons[0] == reason)

    def test_rules_match_the_real_project(self):
        sys.path.insert(0, str(EXTRA.parent / "ai_detection"))
        from threatdetect import rules as real
        m = load("ai/02_rule_engine.py")
        assert [(c, p) for c, p, _ in m.RULES] == [(c, p) for c, p, _, _ in real.RULES]

    def test_isolation_forest_capped_at_medium(self):
        out = run_main(load("ai/03_isolation_forest.py"))
        assert "Max possible score   : 65" in out

    def test_random_forest_fairness_and_exact_explanation(self):
        out = run_main(load("ai/04_random_forest.py"))
        line = [l for l in out.splitlines() if "bias" in l][0]
        nums = [float(x) for x in line.replace("=", " ").replace("+", " ").split() if x.replace(".", "").isdigit()]
        assert abs(nums[0] + nums[1] - nums[2]) < 1e-3
        fixed = [l for l in out.splitlines() if "FIXED model:" in l][0]
        assert fixed.strip().endswith("0.0%")

    def test_fusion_grouping_escalation(self):
        m = load("ai/05_score_fusion_and_alerts.py")
        assert m.fuse(0, [], 0.05, 1.0)[0] == 65 and m.severity(65) == "MEDIUM"
        out = run_main(m)
        assert "ESCALATED alert #1: 40 MEDIUM -> 80 HIGH" in out and "3 alerts" in out

    def test_risk_flag_privacy(self):
        out = run_main(load("ai/06_salted_risk_flags.py"))
        assert "without salt : False" in out and "with salt   : True" in out


# ================================================================ 8 AI rules, one file each
RULE_FILES = [("rule_1_integrity_failure.py", "INTEGRITY_FAILURE", 80),
              ("rule_2_auth_failure_burst.py", "AUTH_FAILURE_BURST", 75),
              ("rule_3_early_release_probing.py", "EARLY_RELEASE_PROBING", 75),
              ("rule_4_blocked_paper_access.py", "BLOCKED_PAPER_ACCESS", 70),
              ("rule_5_role_probing.py", "ROLE_PROBING", 70),
              ("rule_6_off_hours_bulk_access.py", "OFF_HOURS_BULK_ACCESS", 65),
              ("rule_7_high_request_rate.py", "HIGH_REQUEST_RATE", 45),
              ("rule_8_repeated_denials.py", "REPEATED_DENIALS", 40)]


@pytest.mark.parametrize("fname,name,points", RULE_FILES)
def test_each_rule_file_quiet_on_normal_fires_on_attack(fname, name, points):
    sys.path.insert(0, str(EXTRA / "ai" / "rules"))
    m = load(f"ai/rules/{fname}")
    assert (m.NAME, m.POINTS) == (name, points)
    out = run_main(m)
    normal, attack = out.split("Attack:")
    assert "FIRES" not in normal
    assert "FIRES" in attack
