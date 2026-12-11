# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# ExamVault capstone project | MIT World Peace University, Pune
"""Comparison 1: post-quantum algorithms (what we use) vs classical algorithms (what most systems use).

Measures real sizes and speeds on this machine (median of many runs) and lists quantum safety.
    python extratest/comparisons/c1_postquantum_vs_classical.py
"""

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

from common import env_line, median_ms, save, table

RAW, PUB = serialization.Encoding.Raw, serialization.PublicFormat.Raw
DER, SPKI = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
MSG = os.urandom(512)                     # roughly the size of a manifest


def kem_rows():
    rows = []
    # ML-KEM-768
    k = MLKEM768PrivateKey.generate(); pub = k.public_key()
    s, c = pub.encapsulate()
    rows.append(["**ML-KEM-768** (ours)", len(pub.public_bytes(RAW, PUB)), len(c),
                 f"{median_ms(MLKEM768PrivateKey.generate):.3f}", f"{median_ms(pub.encapsulate):.3f}",
                 f"{median_ms(lambda: k.decapsulate(c)):.3f}", "**Yes** (lattice, FIPS 203)"])
    # X25519 (ECDH): "encapsulate" = new ephemeral key + exchange
    xk = x25519.X25519PrivateKey.generate(); xpub = xk.public_key()
    eph = x25519.X25519PrivateKey.generate()
    rows.append(["X25519 (ECDH)", len(xpub.public_bytes(RAW, PUB)), 32,
                 f"{median_ms(x25519.X25519PrivateKey.generate):.3f}",
                 f"{median_ms(lambda: x25519.X25519PrivateKey.generate().exchange(xpub)):.3f}",
                 f"{median_ms(lambda: xk.exchange(eph.public_key())):.3f}", "No (Shor's algorithm)"])
    # RSA-3072 OAEP (wraps a 32-byte key)
    rk = rsa.generate_private_key(65537, 3072); rpub = rk.public_key()
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    wrapped = rpub.encrypt(s, oaep)
    rows.append(["RSA-3072 OAEP", len(rpub.public_bytes(DER, SPKI)), len(wrapped),
                 f"{median_ms(lambda: rsa.generate_private_key(65537, 3072), runs=5, warmup=0):.1f}",
                 f"{median_ms(lambda: rpub.encrypt(s, oaep)):.3f}",
                 f"{median_ms(lambda: rk.decrypt(wrapped, oaep)):.3f}", "No (Shor's algorithm)"])
    return rows


def sig_rows():
    rows = []
    k = MLDSA65PrivateKey.generate(); pub = k.public_key()
    sig = k.sign(MSG, b"ctx")
    rows.append(["**ML-DSA-65** (ours)", len(pub.public_bytes(RAW, PUB)), len(sig),
                 f"{median_ms(MLDSA65PrivateKey.generate):.3f}", f"{median_ms(lambda: k.sign(MSG, b'ctx')):.3f}",
                 f"{median_ms(lambda: pub.verify(sig, MSG, b'ctx')):.3f}", "**Yes** (lattice, FIPS 204)"])
    ek = ed25519.Ed25519PrivateKey.generate(); epub = ek.public_key(); esig = ek.sign(MSG)
    rows.append(["Ed25519", len(epub.public_bytes(RAW, PUB)), len(esig),
                 f"{median_ms(ed25519.Ed25519PrivateKey.generate):.3f}", f"{median_ms(lambda: ek.sign(MSG)):.3f}",
                 f"{median_ms(lambda: epub.verify(esig, MSG)):.3f}", "No (Shor's algorithm)"])
    pk = ec.generate_private_key(ec.SECP256R1()); ppub = pk.public_key()
    psig = pk.sign(MSG, ec.ECDSA(hashes.SHA256()))
    rows.append(["ECDSA P-256", len(ppub.public_bytes(DER, SPKI)), len(psig),
                 f"{median_ms(lambda: ec.generate_private_key(ec.SECP256R1())):.3f}",
                 f"{median_ms(lambda: pk.sign(MSG, ec.ECDSA(hashes.SHA256()))):.3f}",
                 f"{median_ms(lambda: ppub.verify(psig, MSG, ec.ECDSA(hashes.SHA256()))):.3f}", "No (Shor's algorithm)"])
    rk = rsa.generate_private_key(65537, 3072); rpub = rk.public_key()
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    rsig = rk.sign(MSG, pss, hashes.SHA256())
    rows.append(["RSA-3072 PSS", len(rpub.public_bytes(DER, SPKI)), len(rsig), "(see above)",
                 f"{median_ms(lambda: rk.sign(MSG, pss, hashes.SHA256())):.3f}",
                 f"{median_ms(lambda: rpub.verify(rsig, MSG, pss, hashes.SHA256())):.3f}", "No (Shor's algorithm)"])
    return rows


def main():
    kem = kem_rows()
    sig = sig_rows()
    body = f"""
{env_line()} Times are the **median** of 50 runs (5 for RSA key generation), in milliseconds.

## A. Key exchange / key wrapping (protects the 32-byte paper key)

{table(["Algorithm", "Public key (bytes)", "Ciphertext / capsule (bytes)", "Key generation (ms)",
        "Encapsulate / wrap (ms)", "Decapsulate / unwrap (ms)", "Safe against quantum computers?"], kem,
       ["---", "---:", "---:", "---:", "---:", "---:", "---"])}

## B. Digital signatures (protect the manifest and every audit event)

{table(["Algorithm", "Public key (bytes)", "Signature (bytes)", "Key generation (ms)", "Sign (ms)",
        "Verify (ms)", "Safe against quantum computers?"], sig,
       ["---", "---:", "---:", "---:", "---:", "---:", "---"])}

## What this shows

1. **Only ML-KEM-768 and ML-DSA-65 are safe against a future quantum computer.** RSA, X25519, ECDSA and Ed25519
   would all be broken by Shor's algorithm, and an attacker can store our encrypted papers today and break
   them later ("harvest now, decrypt later").
2. **The price is mainly size.** The ML-KEM capsule is 1,088 bytes and the ML-DSA signature 3,309 bytes,
   against 32-384 bytes for the classical algorithms. Per paper that is about 4.4 KB in total, which is
   under 1 % of a 500 KB PDF.
3. **Speed is comparable.** Every ML-KEM and ML-DSA operation takes around a millisecond or less here.
   Elliptic-curve algorithms are somewhat faster; RSA-3072 key generation and RSA private-key operations are
   slower. Post-quantum protection adds no noticeable delay to uploading or releasing a paper.
4. Exact milliseconds depend on the machine; run the script again to measure your own. Sizes never change.
"""
    save("c1_postquantum_vs_classical", "Comparison 1: post-quantum vs classical public-key algorithms", body)


if __name__ == "__main__":
    main()
