# Copyright (c) 2026 Aditya Renushe. ExamVault. MIT License (see LICENSE).
# Shamir secret sharing - split a key into 5 pieces, any 3 can rebuild it
# Real code in the project: blockchain/examvault/packages/crypto/src/shamir.js (ChronoSeal)
# Run: python extra/blockchain/02_shamir_secret_sharing.py

import itertools
import os

# Maths in GF(256): numbers 0-255, adding is XOR, multiply uses these tables.
EXP, LOG = [0] * 512, [0] * 256
x = 1
for i in range(255):
    EXP[i], LOG[x] = x, i
    x2 = x << 1
    if x2 & 0x100:
        x2 ^= 0x11B
    x ^= x2
for i in range(255, 512):
    EXP[i] = EXP[i - 255]


def mul(a, b):
    return 0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]]


def div(a, b):
    return 0 if a == 0 else EXP[LOG[a] + 255 - LOG[b]]


def split(secret, n, k):
    shares = [(x, bytearray(len(secret))) for x in range(1, n + 1)]
    for b, s in enumerate(secret):
        coeffs = [s] + list(os.urandom(k - 1))     # random curve with f(0) = secret byte
        for x, y in shares:
            acc = 0
            for c in reversed(coeffs):
                acc = mul(acc, x) ^ c
            y[b] = acc                               # point (x, f(x))
    return [(x, bytes(y)) for x, y in shares]


def combine(shares):
    out = bytearray(len(shares[0][1]))
    xs = [x for x, _ in shares]
    for i, (xi, yi) in enumerate(shares):
        num = den = 1
        for j, xj in enumerate(xs):
            if j != i:
                num, den = mul(num, xj), mul(den, xi ^ xj)
        weight = div(num, den)
        for b in range(len(out)):
            out[b] ^= mul(yi[b], weight)
    return bytes(out)


def main():
    key = os.urandom(32)
    shares = split(key, 5, 3)
    print("Key           :", key.hex()[:32], "...")
    for (x, y), name in zip(shares, ["C1", "C2", "C3", "C4", "C5"]):
        print(f"Share for {name} : {y.hex()[:32]} ...")

    print("Any 3 rebuild :", all(combine(list(c)) == key for c in itertools.combinations(shares, 3)))
    print("Only 2 shares :", combine(shares[:2]) == key)


if __name__ == "__main__":
    main()


# How it works
# ------------
# Idea
# - 2 points make a line. 3 points make a curve.
# - Hide the secret where a random curve crosses the y-axis.
# - Give each custodian one point.
#
# Result
# - Any 3 points -> rebuild the curve -> secret.
# - Only 2 points -> every secret still possible -> learn nothing.
#
# Steps (per byte)
# 1. Split: f(x) = secret + a*x + b*x^2 (a, b random). Share i = f(i).
# 2. Combine: any 3 shares -> Lagrange formula -> f(0) = secret.
#
# Maths note
# - Done in GF(256), so every value stays one byte.
#
# Where it fits
# - The ChronoSeal library (future version).
# - Today: 3-of-5 is done by contract votes.
# - Future: custodians hold real key pieces too.
#
# What the demo shows
# - All 10 groups of 3 rebuild the key. 2 shares do not.
