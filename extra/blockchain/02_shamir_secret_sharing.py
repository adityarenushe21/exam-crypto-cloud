# Shamir secret sharing - split a key into 5 pieces, any 3 can rebuild it
# Real code in the project: harsh/examvault/packages/crypto/src/shamir.js (ChronoSeal)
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
# Idea: 2 points make a line, 3 points make a curve (parabola).
# Hide the secret where a random curve crosses the y-axis. Give each of the 5
# custodians one other point on that curve.
# - With 3 points you can redraw the curve and read the secret.
# - With only 2 points, every secret is still possible, so they learn nothing.
#
# Steps for each byte of the key:
# 1. Split: pick a random curve f(x) = secret + a*x + b*x^2. Share i is f(i).
# 2. Combine: with any 3 shares, use Lagrange's formula to find f(0) = secret.
#
# The maths is done in GF(256) so every number stays one byte (0-255).
#
# Where it fits: this is part of Harsh's ChronoSeal library, the future version.
# In the running system the 3-of-5 rule is done by the smart contract (votes).
# With Shamir, the custodians would also hold real pieces of the key, so not even
# the server could open a paper without 3 of them.
#
# Example: Rohan bribes C4 and C5 and gets 2 shares. They tell him nothing. At
# 10:00, C1, C2 and C3 put their shares together and get the key back.
