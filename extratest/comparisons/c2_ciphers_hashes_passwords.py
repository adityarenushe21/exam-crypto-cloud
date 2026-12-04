# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
"""Comparison 2: symmetric ciphers, hash functions and password hashing - why we chose what we chose.

    python extratest/comparisons/c2_ciphers_hashes_passwords.py
"""

import hashlib
import os
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from common import env_line, median_ms, save, table

PDF = os.urandom(2 * 1024 * 1024)        # a 2 MB "paper"


def mbps(ms):
    return f"{2 / (ms / 1000):,.0f}"


def ciphers():
    rows = []
    for name, key_bits, cls, pq in [("**AES-256-GCM** (ours)", 256, AESGCM, "~128-bit (still safe)"),
                                    ("AES-128-GCM", 128, AESGCM, "~64-bit (too weak long-term)"),
                                    ("ChaCha20-Poly1305", 256, ChaCha20Poly1305, "~128-bit (still safe)")]:
        key = AESGCM.generate_key(key_bits) if cls is AESGCM else ChaCha20Poly1305.generate_key()
        c, n = cls(key), os.urandom(12)
        ct = c.encrypt(n, PDF, b"aad")
        rows.append([name, key_bits, f"{median_ms(lambda: c.encrypt(n, PDF, b'aad'), runs=20):.2f}",
                     mbps(median_ms(lambda: c.encrypt(n, PDF, b'aad'), runs=20)),
                     f"{median_ms(lambda: c.decrypt(n, ct, b'aad'), runs=20):.2f}", len(ct) - len(PDF), pq])
    return rows


def hashes():
    rows = []
    for name, fn, note in [("**SHA3-256** (ours)", hashlib.sha3_256, "NIST FIPS 202, sponge, no length-extension"),
                           ("SHA-256", hashlib.sha256, "NIST FIPS 180-4, older Merkle-Damgard design"),
                           ("BLAKE2b-256", lambda d: hashlib.blake2b(d, digest_size=32), "fast, not a NIST standard"),
                           ("MD5 (broken)", hashlib.md5, "collisions found in seconds: never use")]:
        ms = median_ms(lambda: fn(PDF).digest(), runs=20)
        flips = []
        for i in range(500):
            a = int.from_bytes(fn(b"paper %d" % i).digest(), "big")
            b = int.from_bytes(fn(b"paper %d." % i).digest(), "big")
            flips.append(bin(a ^ b).count("1") / (8 * len(fn(b"").digest())))
        rows.append([name, 8 * len(fn(b"").digest()), f"{ms:.2f}", mbps(ms),
                     f"{100 * sum(flips) / len(flips):.1f} %", note])
    return rows


def passwords():
    rows = []
    salt = os.urandom(16)
    cases = [("SHA-256 (no salt, fast)", lambda p: hashlib.sha256(p).digest()),
             ("PBKDF2-SHA256, 100,000 rounds", lambda p: hashlib.pbkdf2_hmac("sha256", p, salt, 100_000)),
             ("**scrypt N=2^14, r=8** (ours, logins)", lambda p: hashlib.scrypt(p, salt=salt, n=2 ** 14, r=8, p=1)),
             ("**scrypt N=2^15, r=8** (ours, key files)",
              lambda p: hashlib.scrypt(p, salt=salt, n=2 ** 15, r=8, p=1, maxmem=128 * 1024 * 1024))]
    space = 62 ** 8                                   # 8 characters from a-z, A-Z, 0-9
    for name, fn in cases:
        runs = 2000 if "no salt" in name else 10
        t = time.perf_counter()
        for i in range(runs):
            fn(b"guess%d" % i)
        per = (time.perf_counter() - t) / runs
        mem = {"SHA": "~0", "PBK": "~0"}.get(name[:3], "16 MB" if "2^14" in name else "32 MB")
        years = space * per / (3600 * 24 * 365)
        rows.append([name, f"{per * 1000:.4f}", f"{1 / per:,.0f}", mem,
                     f"{years:,.0f} years" if years >= 1 else f"{years * 365:,.1f} days"])
    return rows


def main():
    c, h, p = ciphers(), hashes(), passwords()
    body = f"""
{env_line()} Median times; the test data is a 2 MB random file (about the size of a question paper PDF).

## A. Symmetric encryption of the paper (DEM)

{table(["Cipher", "Key (bits)", "Encrypt 2 MB (ms)", "Encrypt speed (MB/s)", "Decrypt 2 MB (ms)",
        "Size overhead (bytes)", "Strength against Grover (quantum)"], c,
       ["---", "---:", "---:", "---:", "---:", "---:", "---"])}

**Why AES-256-GCM:** it is the NIST standard, every CPU has AES hardware instructions (so it is extremely fast),
the 16-byte tag detects any change, and the 256-bit key keeps about 128-bit strength even against Grover's
quantum search. AES-128 would fall to about 64-bit strength. ChaCha20-Poly1305 is equally secure and is a good
choice on devices without AES hardware.

## B. Hash function for the fingerprint

{table(["Hash", "Output (bits)", "Hash 2 MB (ms)", "Speed (MB/s)", "Avalanche (bits changed, ideal 50 %)", "Note"], h,
       ["---", "---:", "---:", "---:", "---:", "---"])}

**Why SHA3-256:** a current NIST standard with a completely different internal design from SHA-2 (a "sponge"), so a
future weakness in SHA-2 would not affect it, and it has no length-extension weakness. It is slower than SHA-256
or BLAKE2 in software, but hashing a 2 MB paper still takes only milliseconds. All good hashes show the ideal
~50 % avalanche; the difference is security margin and standardisation, not output quality.

## C. Password and passphrase hashing (attacker's view)

{table(["Method", "Time per guess (ms)", "Guesses per second per core", "Memory per guess",
        "Time to try every 8-character a-z A-Z 0-9 password, 1 core"], p,
       ["---", "---:", "---:", "---", "---:"])}

**Why scrypt:** a plain fast hash lets an attacker test millions of guesses per second per core (billions on a GPU).
scrypt makes each guess take tens of milliseconds AND need 16-32 MB of memory, which also removes most of the
advantage of GPUs and custom chips. PBKDF2 is slow in time but needs almost no memory, so GPUs still help the
attacker a lot. (Real attackers use many cores and GPUs, so the absolute years shrink, but the RATIO between the
rows is what matters.)
"""
    save("c2_ciphers_hashes_passwords", "Comparison 2: symmetric ciphers, hashes and password hashing", body)


if __name__ == "__main__":
    main()
