#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
# model_verity1024.py -- word-level model of the two arithmetic kernels of
# ZKNOX_falcon1024_verity (verity/Emit1024.lean), with the worst-case analysis of every
# phase recovery. Each function below applies to 256-bit integers the operations the
# kernels apply to EVM words.
#
#   python3 pythonref/model_verity1024.py     the model against the scalar reference
#                                             (replay.py) and the 112 vectors of
#                                             test/falcon1024_vectors.json
#   python3 pythonref/check_verity1024.py     the generated kernels against this model
#
# Arithmetic. A lane is 32 bits, eight lanes per word, coefficient 8w + j in lane j of word
# w (ZKNOX_NTT_falcon1024.sol). A product by a constant w is the word multiplied by
# C(w) = ceil(2^32 w / q): the lane then holds 2^32 (x w mod q) / q plus an error. Sums of
# such products are sums of words. A recovery multiplies the top 18 bits of each lane by q
# and keeps the top 14 bits of that product, which is x w mod q when the error, times q,
# lies in [(2^14 - 1) q, 2^32) (verity/Words1024.lean, recoverLane). interval() bounds that
# error for the worst inputs, carries between lanes included; every recovery is checked
# against it here, by the Lean emitter on its own tables and by verity/Check1024.lean on
# the description of the kernels.
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sched1024  # noqa: E402
from replay import ref_fw_aligned, ref_inv_aligned, ref_product, ref_submul, subring_key, pack_key  # noqa: E402

S = sched1024.S
FW, INV, NAINV = S.FW, S.INV, S.NAINV
q = 12289
N = 1024
H = 6144
W256 = (1 << 256) - 1
L8 = sum(1 << (32 * k) for k in range(8))
F16 = sum(1 << (16 * k) for k in range(16))
MHI = 0xFFFFC000 * L8
M14 = 0x3FFF * L8
M16 = 0xFFFF * L8
SCALE = q << 224
Q8 = q * L8
C216 = pow(2, 16, q)
LO = ((1 << 14) - 1) * q
HI = 1 << 32
BIAS_F = 185088          # forward groups: phases are subtracted, the window is two-sided
BIAS_I = 65536           # everything else: sums only


def Cc(w):
    w %= q
    return (w * (1 << 32) + q - 1) // q


def theta(w):
    w %= q
    return Cc(w) * q - (w << 32)


def interval(terms, bias):
    """terms: (sign, xmax, w) for each product x * C(w) entering the recovered sum with that
    sign, x in [0, xmax] in every lane. Returns the range of q * (lane) - 2^32 * (true
    residue): products of the errors of the constants, carries from the lane below, bias."""
    amax = sum(x * Cc(w) for s, x, w in terms if s > 0) + bias
    amin = -sum(x * Cc(w) for s, x, w in terms if s < 0) + bias
    cmax = cmin = cM = cm = 0
    for _ in range(8):
        cmax = (amax + cmax) >> 32
        cmin = (amin + cmin) >> 32
        cM, cm = max(cM, cmax), min(cm, cmin)
    dmax = sum(x * theta(w) for s, x, w in terms if s > 0) + (cM + bias) * q
    dmin = -sum(x * theta(w) for s, x, w in terms if s < 0) + (cm + bias) * q
    return dmin, dmax


WORST = {}


class Acc:
    """a 256-bit sum of products by constants, with the terms it is made of"""

    def __init__(self, value, terms, bias=0):
        self.v, self.terms, self.bias = value & W256, list(terms), bias

    @staticmethod
    def mul(x, xmax, w):
        return Acc(x * Cc(w), [(1, xmax, w % q)])

    def __add__(self, o):
        return Acc(self.v + o.v, self.terms + o.terms, self.bias + o.bias)

    def __sub__(self, o):
        return Acc(self.v - o.v, self.terms + [(-s, x, w) for s, x, w in o.terms], self.bias - o.bias)

    def biased(self, b):
        return Acc(self.v + b * L8, self.terms, self.bias + b)

    def rec(self, tag):
        dmin, dmax = interval(self.terms, self.bias)
        assert LO <= dmin and dmax < HI, (tag, dmin, dmax)
        lo, hi = WORST.get(tag, (HI, 0))
        WORST[tag] = (min(lo, dmin), max(hi, dmax))
        return (((self.v & MHI) * SCALE) % W256) & M14


def lanes(x):
    return [(x >> (32 * k)) & 0xFFFFFFFF for k in range(8)]


def pack8(v):
    return sum(t << (32 * k) for k, t in enumerate(v))


# ---------------------------------------------------------------- spreads
SET1, SET2 = (0, 2, 5, 7), (1, 3, 4, 6)


def _set(fields, base):
    pre = sum(0xFFFF << (16 * (base + j)) for j in fields)
    k = sum(1 << (16 * ((base + j) % 16)) for j in fields)
    post = sum(0xFFFF << (32 * j) for j in fields)
    return pre, k, post


SPREAD = {half: (_set(SET1, 8 * half), _set(SET2, 8 * half)) for half in (0, 1)}


def spread14(word, half):
    """the eight fields 8 half .. 8 half + 7 of a compact word, each below 2^14, to eight
    lanes: two products modulo 2^256 - 1 (a field of the set lands twice its slot, the other
    products of the set land elsewhere and at most four fields share a slot)"""
    (p1, k1, w1), (p2, k2, w2) = SPREAD[half]
    return (((word & p1) * k1) % W256 & w1) | (((word & p2) * k2) % W256 & w2)


SP_A = ((1 << 64) - 1) << 64
SP_B = (((1 << 32) - 1) << 32) * (1 + (1 << 128))
SP_C = (0xFFFF << 16) * sum(1 << (64 * k) for k in range(4))


def spread16(x):
    """eight full 16-bit fields in the low 128 bits to eight lanes, three moves"""
    x = x + (x & SP_A) * ((1 << 64) - 1)
    x = x + (x & SP_B) * ((1 << 32) - 1)
    x = x + (x & SP_C) * ((1 << 16) - 1)
    return x


# ---------------------------------------------------------------- norms on 16-bit fields
H16 = H * F16
GUARD = ((1 << 15) - q) * F16
BIT15 = 0x8000 * F16
ONE16 = F16
COMP = 2 * H * F16
M16E = 0xFFFF * L8
X64 = ((1 << 64) - 1) * (1 + (1 << 128))
X32 = ((1 << 32) - 1) * sum(1 << (64 * k) for k in range(4))


def reflect(u):
    """the eight 32-bit lanes of a word in reverse order"""
    u = (u * (1 << 128)) % W256                       # rotation by 128 bits
    t = (u ^ (u >> 64)) & X64
    u ^= (t * ((1 << 64) + 1)) & W256
    t = (u ^ (u >> 32)) & X32
    u ^= (t * ((1 << 32) + 1)) & W256
    return u


def dot(ylo, yhi):
    """sum over the sixteen values of y (2H - y): ylo, yhi are two lane words below q"""
    yc = ylo | (yhi << 16)
    ur = reflect(COMP - yc)
    return (((ylo * (ur & M16E)) & W256) + ((yhi * ((ur >> 16) & M16E)) & W256) & W256) >> 224


def s2_word(x):
    """range flag bits and sum of y (2H - y), y = (x + H) mod q, on one compact word"""
    flags = x | ((x + GUARD) & W256)
    y = x + H16
    y = (y - (((y + GUARD) & BIT15) >> 15) * q) & W256
    return flags, dot(y & M16E, (y >> 16) & M16E)


# ---------------------------------------------------------------- radix-8 groups
def fw_group(x, tw, xmax=q - 1):
    """three Cooley-Tukey layers on eight lane words: tw = (alpha, beta0, beta1, gamma0..3)"""
    al, b0, b1, g0, g1, g2, g3 = tw
    m = lambda k, w: Acc.mul(x[k], xmax, w)
    t0 = m(0, 1).biased(BIAS_F)
    t4 = m(4, al)
    Ep, Em = t0 + t4, t0 - t4
    G0 = m(2, b0) + m(6, al * b0)
    G1 = m(2, b1) + m(6, -al * b1)
    V = (Ep + G0, Ep - G0, Em + G1, Em - G1)
    Q = (m(1, g0) + m(5, g0 * al) + m(3, g0 * b0) + m(7, g0 * b0 * al),
         m(1, g1) + m(5, g1 * al) + m(3, -g1 * b0) + m(7, -g1 * b0 * al),
         m(1, g2) + m(5, -g2 * al) + m(3, g2 * b1) + m(7, -g2 * b1 * al),
         m(1, g3) + m(5, -g3 * al) + m(3, -g3 * b1) + m(7, g3 * b1 * al))
    out = []
    for k in range(4):
        out += [(V[k] + Q[k]).rec("forward"), (V[k] - Q[k]).rec("forward")]
    return out


def inv_group(x, tw):
    """three Gentleman-Sande layers: tw = (gamma0..3, beta0, beta1, alpha), inverse roots.
    The sums and differences of the first two layers stay integers, kept positive by
    multiples of q, and the 22 products apply to them."""
    g0, g1, g2, g3, b0, b1, al = tw
    Dx = [x[2 * k] + Q8 - x[2 * k + 1] for k in range(4)]            # in [1, 2q - 1]
    Sx = [x[2 * k] + x[2 * k + 1] for k in range(4)]
    SS0, SD0 = Sx[0] + Sx[1] + Q8, Sx[0] + 2 * Q8 - Sx[1]            # SD in [2, 4q - 2]
    SS1, SD1 = Sx[2] + Sx[3] + Q8, Sx[2] + 2 * Q8 - Sx[3]
    Tp, Tm = SS0 + SS1, SS0 + 4 * Q8 - SS1                           # at most 10q - 8, 8q - 4
    d = lambda k, w: Acc.mul(Dx[k], 2 * q - 1, w)
    sd = lambda v, w: Acc.mul(v, 4 * q - 2, w)
    r = lambda a: a.biased(BIAS_I).rec("inverse")
    y = [None] * 8
    y[0] = r(Acc.mul(Tp, 10 * q - 8, 1))
    y[4] = r(Acc.mul(Tm, 8 * q - 4, al))
    y[2] = r(sd(SD0, b0) + sd(SD1, b1))
    y[6] = r(sd(SD0, b0 * al) + sd(SD1, -b1 * al))
    y[1] = r(d(0, g0) + d(1, g1) + d(2, g2) + d(3, g3))
    y[5] = r(d(0, g0 * al) + d(1, g1 * al) + d(2, -g2 * al) + d(3, -g3 * al))
    y[3] = r(d(0, g0 * b0) + d(1, -g1 * b0) + d(2, g2 * b1) + d(3, -g3 * b1))
    y[7] = r(d(0, g0 * b0 * al) + d(1, -g1 * b0 * al) + d(2, -g2 * b1 * al) + d(3, g3 * b1 * al))
    return y


# ---------------------------------------------------------------- subring product
def product(wd, key, zeta):
    """wd (lanes below 2q) times key (lanes below q) modulo X^8 - zeta, canonical lanes"""
    lo = (wd * key) & W256
    hi = (wd * key) % W256 - lo                # lanes 8..14 of the 512-bit product
    assert 0 <= hi
    lmax = 8 * (2 * q - 1) * (q - 1)
    hmax = 7 * (2 * q - 1) * (q - 1)
    acc = (Acc.mul(lo & M16, 0xFFFF, 1).biased(BIAS_I) + Acc.mul((lo >> 16) & M16, lmax >> 16, C216)
           + Acc.mul(hi & M16, 0xFFFF, zeta) + Acc.mul((hi >> 16) & M16, hmax >> 16, zeta * C216))
    return acc.rec("product")


# ---------------------------------------------------------------- kernels
def kernel_forward(s2w):
    """s2: 64 compact words. Returns the 128 lane words after six layers (canonical), the
    range flag and the squared norm of s2."""
    flags, nrm = 0, N * H * H
    for x in s2w:
        f, d = s2_word(x)
        flags |= f
        nrm -= d
    flags &= BIT15
    A = [None] * 128
    twA = (FW[1], FW[2], FW[3], FW[4], FW[5], FW[6], FW[7])
    for g in range(16):
        x = [spread14(s2w[(g >> 1) + 8 * k], g & 1) for k in range(8)]
        for k, v in enumerate(fw_group(x, twA)):
            A[g + 16 * k] = v
    for G in range(8):
        tw = (FW[8 + G], FW[16 + 2 * G], FW[17 + 2 * G], *[FW[32 + 4 * G + j] for j in range(4)])
        for r in range(2):
            idx = [16 * G + r + 2 * k for k in range(8)]
            for i, v in zip(idx, fw_group([A[i] for i in idx], tw)):
                A[i] = v
    return A, flags, nrm


def kernel_inverse(A, keyw, cw):
    """A: the 128 words of kernel_forward, keyw: the 64 key words (subring form), cw: the 64
    compact words of the hashed point (raw candidates below 5q). Returns the key range flag
    and the squared norm of hashed - s1."""
    flags = 0
    P = [None] * 128
    for u in range(64):
        a, b, z = A[2 * u], A[2 * u + 1], FW[64 + u]
        t = Acc.mul(b, q - 1, z).biased(BIAS_I).rec("layer7")
        rp, rm = a + t, a + Q8 - t
        kw = keyw[u]
        flags |= kw | ((kw + GUARD) & W256)
        P[2 * u] = product(rp, kw & M16, z)
        P[2 * u + 1] = product(rm, (kw >> 16) & M16, q - z)
    flags &= BIT15
    for G in range(16):
        tw = (*[INV[64 + 4 * G + j] for j in range(4)], INV[32 + 2 * G], INV[33 + 2 * G], INV[16 + G])
        P[8 * G:8 * G + 8] = inv_group(P[8 * G:8 * G + 8], tw)
    for Hh in range(2):
        tw = (*[INV[8 + 4 * Hh + j] for j in range(4)], INV[4 + 2 * Hh], INV[5 + 2 * Hh], INV[2 + Hh])
        for g in range(8):
            idx = [64 * Hh + g + 8 * k for k in range(8)]
            for i, v in zip(idx, inv_group([P[i] for i in idx], tw)):
                P[i] = v
    kap = (q - NAINV) % q
    kap1 = (q - NAINV * INV[1]) % q
    nrm = N * H * H
    for J in range(32):
        clo, chi = cw[J], cw[J + 32]
        for h in range(2):
            w = 2 * J + h
            a, b = P[w], P[w + 64]
            c0 = spread16((clo >> (128 * h)) & ((1 << 128) - 1))
            c1 = spread16((chi >> (128 * h)) & ((1 << 128) - 1))
            hterm = Acc(H * Cc(1) * L8, [(1, H, 1)])
            y0 = (Acc.mul(c0, 0xFFFF, 1) + Acc.mul(a + b, 2 * q - 2, kap) + hterm).biased(BIAS_I).rec("final")
            y1 = (Acc.mul(c1, 0xFFFF, 1) + Acc.mul(a + Q8 - b, 2 * q - 1, kap1) + hterm).biased(BIAS_I).rec("final")
            nrm -= dot(y0, y1)
    return flags, nrm


# ---------------------------------------------------------------- checks
def compact(coeffs):
    return [sum(coeffs[16 * c + i] << (16 * i) for i in range(16)) for c in range(N // 16)]


def centred(x):
    x %= q
    return x - q if x > H else x


def main():
    rng = random.Random(1024)
    # the pieces
    for _ in range(2000):
        f = [rng.choice([0, 1, q - 1, rng.randrange(q)]) for _ in range(16)]
        x = sum(v << (16 * j) for j, v in enumerate(f))
        assert lanes(spread14(x, 0)) == f[:8] and lanes(spread14(x, 1)) == f[8:]
        f = [rng.choice([0, 0xFFFF, 61444, rng.randrange(1 << 16)]) for _ in range(8)]
        assert lanes(spread16(sum(v << (16 * j) for j, v in enumerate(f)))) == f
        v = [rng.randrange(1 << 32) for _ in range(8)]
        assert lanes(reflect(pack8(v))) == v[::-1]
        y = [rng.choice([0, q - 1, rng.randrange(q)]) for _ in range(16)]
        assert dot(pack8(y[:8]), pack8(y[8:])) == sum(t * (2 * H - t) for t in y)
    print("spreads, reflection and dot product: 2000 cases each")
    # the kernels against the scalar reference
    vec = json.load(open(os.path.join(HERE, "..", "test", "falcon1024_vectors.json")))
    from Crypto.Hash import SHAKE256

    def hashed_raw(salt, msg):
        sh, out = SHAKE256.new(salt + msg), []
        while len(out) < N:
            b = sh.read(2)
            t = (b[0] << 8) | b[1]
            if t < 61445:
                out.append(t)
        return out

    cases = 0
    for v in vec["kat"] + vec["random"]:
        s2w = [int(x, 16) for x in v["s2"]]
        keyw = [int(x, 16) for x in v["ntth"]]
        raw = hashed_raw(bytes.fromhex(v["salt"][2:]), bytes.fromhex(v["msg"][2:]))
        A, f1, n2 = kernel_forward(s2w)
        f2, n1 = kernel_inverse(A, keyw, compact(raw))
        s2 = [(s2w[i >> 4] >> (16 * (i & 15))) & 0xFFFF for i in range(N)]
        ok_range = all(t < q for t in s2)
        assert (f1 == 0) == ok_range
        if ok_range and f2 == 0:
            assert n2 == sum(centred(t) ** 2 for t in s2)
            assert n1 + n2 == v["norm"], (v.get("count"), n1 + n2, v["norm"])
            cases += 1
    print(f"{cases} vectors of falcon1024_vectors.json: kernels == recorded norm")
    # saturated and random inputs against the scalar reference
    for trial in range(40):
        if trial < 4:
            s2 = [(q - 1) * ((trial >> 0) & 1)] * N if trial < 2 else [rng.choice([0, q - 1]) for _ in range(N)]
            hk = [(q - 1)] * N if trial % 2 == 0 else [rng.choice([0, q - 1]) for _ in range(N)]
            raw = [61444] * N if trial % 2 else [0] * N
        else:
            s2 = [rng.randrange(q) for _ in range(N)]
            hk = [rng.randrange(q) for _ in range(N)]
            raw = [rng.randrange(61445) for _ in range(N)]
        key = subring_key(S, hk)
        A, f1, n2 = kernel_forward(compact(s2))
        assert f1 == 0 and n2 == sum(centred(t) ** 2 for t in s2)
        ref6 = ref_fw_aligned(S, s2)
        f2, n1 = kernel_inverse(A, pack_key(S, key), compact(raw))
        s1 = ref_product(S, s2, hk)
        assert f2 == 0 and n1 == sum(centred(c - s) ** 2 for c, s in zip(raw, s1)), trial
    print("40 saturated and random triples: kernels == INTT(NTT(s2) o NTT(h)) and both norms")
    # out-of-range inputs are flagged
    for trial in range(200):
        s2 = [rng.randrange(q) for _ in range(N)]
        i = rng.randrange(N)
        s2[i] = rng.choice([q, q + 1, 0x7FFF, 0x8000, 0xFFFF, rng.randrange(q, 1 << 16)])
        assert kernel_forward(compact(s2))[1] != 0
    print("200 s2 with one field out of range: flagged")
    for tag, (lo, hi) in sorted(WORST.items()):
        print(f"  {tag:8s} error * q in [{lo}, {hi}]  window [{LO}, {HI})  margins {lo - LO} / {HI - hi}")


if __name__ == "__main__":
    main()
