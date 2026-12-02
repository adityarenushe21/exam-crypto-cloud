# ExamVault capstone project | MIT World Peace University, Pune
# Extra algorithm file: Shamir secret sharing (3-of-5 key split) over GF(2^8)
# Part of: blockchain integrity - ChronoSeal library (Harsh Kapile)
# Real project code: harsh/examvault/packages/crypto/src/shamir.js
#
# Run:  python extra/blockchain/02_shamir_secret_sharing.py   (standard library only)

import itertools
import os

# ---------------------------------------------------------------- GF(2^8) arithmetic
# Same field as AES: polynomial x^8 + x^4 + x^3 + x + 1 (0x11b), generator 3.
EXP, LOG = [0] * 512, [0] * 256
x = 1
for i in range(255):
    EXP[i], LOG[x] = x, i
    x2 = x << 1
    if x2 & 0x100:
        x2 ^= 0x11B
    x ^= x2                       # x * 3
for i in range(255, 512):
    EXP[i] = EXP[i - 255]


def mul(a, b):
    return 0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]]


def div(a, b):
    return 0 if a == 0 else EXP[LOG[a] + 255 - LOG[b]]


# ---------------------------------------------------------------- Shamir
def split(secret: bytes, n: int, k: int):
    assert 2 <= k <= n <= 255
    shares = [(x, bytearray(len(secret))) for x in range(1, n + 1)]
    for b, s in enumerate(secret):
        coeffs = [s] + list(os.urandom(k - 1))        # f(0) = secret byte, rest random
        for x, y in shares:
            acc = 0
            for c in reversed(coeffs):                # Horner's rule: f(x)
                acc = mul(acc, x) ^ c
            y[b] = acc
    return [(x, bytes(y)) for x, y in shares]


def combine(shares):
    xs = [x for x, _ in shares]
    out = bytearray(len(shares[0][1]))
    for i, (xi, yi) in enumerate(shares):
        num = den = 1                                 # Lagrange basis l_i(0)
        for j, xj in enumerate(xs):
            if j != i:
                num, den = mul(num, xj), mul(den, xi ^ xj)   # (0 - xj) = xj in GF(2^8)
        li = div(num, den)
        for b in range(len(out)):
            out[b] ^= mul(yi[b], li)
    return bytes(out)


def main():
    key = os.urandom(32)                              # e.g. the AES key of CS301
    shares = split(key, n=5, k=3)
    names = ["C1", "C2", "C3", "C4", "C5"]
    print("Secret key        :", key.hex())
    for (x, y), nm in zip(shares, names):
        print(f"Share for {nm}    : x={x}  {y.hex()[:40]}...")

    ok = all(combine(list(c)) == key for c in itertools.combinations(shares, 3))
    print("\nAny 3 of 5 rebuild:", ok, "(all 10 combinations tested)")
    print("All 5 rebuild     :", combine(shares) == key)
    two = combine(shares[:2])
    print("Only 2 shares     :", two == key, "-> gives a wrong, random-looking value")


if __name__ == "__main__":
    main()


# =====================================================================================
# HOW IT WORKS (detailed explanation)
# =====================================================================================
#
# THE IDEA (Adi Shamir, 1979)
#   Split a secret into n pieces ("shares") so that ANY k of them rebuild it, but k-1
#   pieces reveal NOTHING at all. We use k = 3, n = 5: matching the 3-of-5 custodians.
#
# THE GEOMETRY INTUITION
#   2 points define a line, 3 points define a parabola. Hide the secret as the point where
#   a random curve crosses the y-axis, f(0). Give each custodian one other point on the
#   curve. With 3 points you can redraw the parabola and read f(0). With 2 points there are
#   endless parabolas through them, each crossing the y-axis at a different place, so every
#   secret is equally likely. This is INFORMATION-THEORETIC security: it holds even against
#   a quantum computer or unlimited computing power.
#
# THE STEPS (for each byte of the secret)
#   SPLIT:   choose a random polynomial of degree k-1 = 2:
#              f(x) = secret + a1*x + a2*x^2     (a1, a2 random)
#            share i = (i, f(i)) for i = 1..5. Computed with Horner's rule.
#   COMBINE: Lagrange interpolation at x = 0:
#              f(0) = sum over shares of  y_i * l_i(0),
#              l_i(0) = product over j != i of  x_j / (x_i - x_j)
#
# WHY GF(2^8) ("Galois field of 256 elements")
#   Normal arithmetic would let numbers grow and leak information through their size. In
#   GF(2^8) every value is one byte (0-255) and every non-zero value can be divided by.
#   Addition and subtraction are both XOR. Multiplication uses log/exp tables built from
#   the AES polynomial 0x11b. So a 32-byte key gives 32-byte shares (plus 1 byte for x).
#
# WHERE IT FITS IN EXAMVAULT
#   This is part of Harsh's ChronoSeal library, the "future scope" design. In the running
#   system, the 3-of-5 rule is enforced by the SMART CONTRACT (custodians vote, the
#   contract changes the paper to Released). With Shamir, custodians would also hold actual
#   pieces of the key, so even someone who controls the server could not decrypt without
#   3 custodians handing over their shares. ChronoSeal currently wraps shares with RSA-OAEP
#   (classical, not post-quantum); moving that to ML-KEM is listed as future work.
#   The contract can already store a commitment (Merkle root) of the shares:
#   verifyShareCommitment.
#
# EXAMPLE STORY
#   The CS301 key is split into 5 shares for C1-C5. Rohan bribes C4 and C5 and gets two
#   shares: mathematically they tell him nothing. At 10:00 C1, C2 and C3 combine their
#   shares and the key comes back exactly.
# =====================================================================================
