#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
# gen_falcon512_kernel.py -- emits the arithmetic kernel of ZKNOX_falcon512
# (test/falcon512_kernel.hex): one EVM program without storage, without call and without branch
# on its input.
#
#   python3 pythonref/gen_falcon512_kernel.py > test/falcon512_kernel.hex
#   python3 pythonref/check_falcon512_kernel.py
#
# Calldata (2,688 bytes):
#   [0, 1024)     the hashed point as the hash-to-point kernel returns it (test/h2p512.hex): 512
#                 candidates below 5q on 16 bits, coefficient 16c + i in field i of the word at 992 - 32c
#   [1024, 1920)  the key: 28 words of sixteen 14-bit fields, the 2 bits above each field spelling
#                 one more word every seven (the format of ZKNOX_falcon512_shake4x)
#   [1920, 2688)  s2: chunk w of 12 bytes is the big-endian integer sum of (s2_(8w+j) + 2048) 2^(12 j)
# Returns 1 if every field of s2 is in [-2047, 2047], every field of the key is below q and
#         |hashed - s2 h|^2 + |s2|^2 <= 34034726, and 0 otherwise.
#
# Arithmetic: eight 32-bit lanes per word, coefficient 8w + j in lane j of word w, the roots of
# ZKNOX_falcon4x_512.sol. A product by a root w is the word multiplied by C(w) = ceil(2^32 w / q):
# each lane then holds the phase 2^32 (x w mod q) / q plus an error, and a sum of such products is a
# sum of words. One recovery turns eight lanes into residues: the top 18 bits of each lane times q,
# through one MULMOD by 2^256 - 1, of which 14 bits are kept. It is exact when q times the error is
# in [(2^14 - 1) q, 2^32): `interval` bounds it for the worst inputs, carries between lanes
# included, before every recovery that is emitted. The same construction serves
# ZKNOX_falcon1024_verity (branch falcon1024-verity).
import sys

q, HALF, N = 12289, 6144, 512
BOUND = 34034726
ALL = (1 << 256) - 1
L8 = ALL // (2**32 - 1)
F16 = ALL // (2**16 - 1)
MHI, M14, M16 = 0xFFFFC000 * L8, 0x3FFF * L8, 0xFFFF * L8
SCALE, Q8 = q << 224, q * L8
X64 = (2**64 - 1) * (1 + 2**128)
X32 = (2**32 - 1) * (ALL // (2**64 - 1))
LOW128 = 2**128 - 1
P48 = (2**48 - 1) * (1 + 2**128)
P24 = (2**24 - 1) * (ALL // (2**64 - 1))
P12 = 0xFFF * L8
S4096 = 0x1000 * F16
OFFS = (q - 2048) * L8
COMP = 2 * HALF * F16
K14 = 0x3FFF * F16
K14Q = (2**14 - q) * F16
BIT14 = 0x4000 * F16
WINDOW = ((2**14 - 1) * q, 2**32)
BIAS_F, BIAS_I = 185088, 65536

IN_HASH, IN_KEY, IN_S2, IN_SIZE = 0, 1024, 1920, 2688
# memory: the 64 lane words at 0, the 32 key words, then over them the phases of the 64 words of the
# hashed point, the flags and the squared norm of s2
M_KEY, M_HASH, M_BAD, M_N2 = 2048, 2048, 4096, 4128

OPS = {"add": (1, 2, 1, 3), "mul": (2, 2, 1, 5), "sub": (3, 2, 1, 3), "mulmod": (9, 3, 1, 8), "lt": (0x10, 2, 1, 3),
       "gt": (0x11, 2, 1, 3), "iszero": (0x15, 1, 1, 3), "and": (0x16, 2, 1, 3), "or": (0x17, 2, 1, 3),
       "xor": (0x18, 2, 1, 3), "shl": (0x1B, 2, 1, 3), "shr": (0x1C, 2, 1, 3), "calldataload": (0x35, 1, 1, 3),
       "pop": (0x50, 1, 0, 2), "mload": (0x51, 1, 1, 3), "mstore": (0x52, 2, 0, 3), "return": (0xF3, 2, 0, 0)}


def brv(i, bits):
    return int(format(i, f"0{bits}b")[::-1], 2)


FW = [pow(49, brv(i, 9), q) for i in range(N)]
INV = [pow(x, q - 2, q) for x in FW]
NINV = pow(64, q - 2, q)


def Cc(w):
    return ((w % q) * 2**32 + q - 1) // q


def interval(terms, bias):
    """terms: (sign, xmax, constant of the product). Range of q * lane - 2^32 * residue: errors of the
    constants, carries from the lane below, bias."""
    th = lambda K: K * q % 2**32
    amax = sum(x * K for s, x, K in terms if s > 0) + bias
    amin = bias - sum(x * K for s, x, K in terms if s < 0)
    cmax = cmin = cM = cm = 0
    for _ in range(8):
        cmax, cmin = (amax + cmax) >> 32, (amin + cmin) >> 32
        cM, cm = max(cM, cmax), min(cm, cmin)
    return ((cm + bias) * q - sum(x * th(K) for s, x, K in terms if s < 0),
            (cM + bias) * q + sum(x * th(K) for s, x, K in terms if s > 0))


class Asm:
    """Straight-line code. The stack is mirrored with one name per word ("" for a temporary); a
    constant of the frame out of the reach of DUP is pushed again."""

    def __init__(self):
        self.code, self.st, self.gas, self.worst, self.marks, self.const = bytearray(), [], 0, {}, [], {}

    def push(self, v, name=""):
        n = (v.bit_length() + 7) // 8
        self.code += bytes([0x5F + n]) + v.to_bytes(n, "big")
        self.gas += 3 if n else 2
        self.st.insert(0, name)

    def dup(self, k):
        assert 1 <= k <= 16 and k <= len(self.st), ("dup", k, self.st)
        self.code.append(0x7F + k)
        self.gas += 3
        self.st.insert(0, "")

    def swap(self, k):
        assert 1 <= k <= 16 and k < len(self.st), ("swap", k, self.st)
        self.code.append(0x8F + k)
        self.gas += 3
        self.st[0], self.st[k] = self.st[k], self.st[0]

    def op(self, *names):
        for o in names:
            b, p, r, g = OPS[o]
            assert all(n == "" for n in self.st[:p]) and len(self.st) >= p, (o, self.st)
            self.code.append(b)
            self.gas += g
            self.st[:p] = [""] * r

    def frame(self, **c):
        for k, v in c.items():
            self.const[k] = v
            self.push(v, k)

    def drop(self, names):
        for n in reversed(list(names)):
            assert self.st[0] == n
            self.st[0] = ""
            self.op("pop")
            self.const.pop(n, None)

    def get(self, name):
        d = self.st.index(name) + 1 if name in self.st else 99
        if d <= 16:
            self.dup(d)
        else:
            self.push(self.const[name])

    def lit(self, v):
        """a literal, by DUP if the frame holds it"""
        for n, c in self.const.items():
            if c == v:
                return self.get(n)
        self.push(v)

    def bind(self, *names):
        """top first"""
        for i, n in enumerate(names):
            assert self.st[i] == "" and n not in self.st, (n, self.st)
            self.st[i] = n

    def take(self, name):
        d = self.st.index(name)
        if d:
            self.swap(d)
        self.st[0] = ""

    def free(self, *names):
        for n in names:
            self.st[self.st.index(n)] = ""

    def label(self):
        self.code.append(0x5B)
        self.gas += 1
        self.lab = (len(self.code) - 1, self.gas - 1, list(self.st))

    def loop(self, turns):
        """[condition] -> []: back to the label while it holds"""
        pc, gas, st = self.lab
        self.push(pc)
        assert self.st[:2] == ["", ""] and self.st[2:] == st
        self.code.append(0x57)
        self.gas += 10
        del self.st[:2]
        self.gas = gas + turns * (self.gas - gas)

    def at(self, name, k):
        """the address `name` + k"""
        if k:
            self.push(k)
        self.get(name)
        if k:
            self.op("add")

    # ---- sequences
    def cload(self, a):
        self.push(a)
        self.op("calldataload")

    def ld(self, a):
        self.push(a)
        self.op("mload")

    def sto(self, a):
        self.push(a)
        self.op("mstore")

    def shr(self, k):
        self.push(k)
        self.op("shr")

    def shl(self, k):
        self.push(k)
        self.op("shl")

    def mulc(self, w):
        assert Cc(w)
        self.lit(Cc(w))
        self.op("mul")

    def check(self, tag, terms, bias):
        lo, hi = interval([(s, x, Cc(w)) for s, x, w in terms], bias)
        assert WINDOW[0] <= lo and hi < WINDOW[1], (tag, lo, hi)
        a, b = self.worst.get(tag, (lo, hi))
        self.worst[tag] = (min(a, lo), max(b, hi))

    def rec_pre(self):
        """[ALL, X] -> [residues]"""
        self.get("MHI")
        self.op("and")
        self.get("SCALE")
        self.op("mulmod")
        self.get("M14")
        self.op("and")

    def rec(self):
        """[X] -> [residues]"""
        self.get("MHI")
        self.op("and")
        self.get("ALL")
        self.swap(1)
        self.get("SCALE")
        self.op("mulmod")
        self.get("M14")
        self.op("and")

    def pair(self):
        """[a, b] -> [a + b, a - b]"""
        self.dup(2)
        self.dup(2)
        self.op("add")
        self.swap(2)
        self.op("sub")

    def spread(self, steps):
        for k, m in steps:
            self.dup(1)
            self.shl(k)
            self.op("or")
            self.lit(m)
            self.op("and")

    def reflect(self):
        """the eight lanes in reverse order"""
        self.get("ALL")
        self.swap(1)
        self.lit(2**128)
        self.op("mulmod")
        for k, m in ((64, X64), (32, X32)):
            self.dup(1)
            self.dup(1)
            self.shr(k)
            self.op("xor")
            self.lit(m)
            self.op("and")
            self.push(2**k + 1)
            self.op("mul", "xor")

    def dot(self):
        """[r, b, a] -> [lane 7 of a * (r & M16) + b * (r >> 16 & M16)], top first"""
        self.swap(1)  # b r a
        self.dup(2)
        self.shr(16)
        self.get("M16")
        self.op("and", "mul")
        self.swap(2)  # a r pb
        self.swap(1)
        self.get("M16")
        self.op("and", "mul", "add")
        self.shr(224)

    def mark(self, name):
        self.marks.append((name, self.gas, len(self.code)))


def fw_terms(tw):
    """Outputs of three Cooley-Tukey layers with the roots (al; b0, b1; g0..g3): (input, sign, root).
    Outputs 2k and 2k + 1 share their even part and differ by the sign of the odd part."""
    al, b, g, out = tw[0], tw[1:3], tw[3:], []
    for k in range(4):
        sa, sb, bb = 1 if k < 2 else -1, 1 if k % 2 == 0 else -1, b[k // 2]
        even = [(0, 1, 1), (4, sa, al), (2, sb, bb), (6, sb, sa * al * bb)]
        odd = [(1, 1, g[k]), (5, 1, sa * g[k] * al), (3, 1, sb * g[k] * bb), (7, 1, sa * sb * g[k] * bb * al)]
        out += [even + odd, even + [(i, -s, w) for i, s, w in odd]]
    return [[(i, s, w % q) for i, s, w in t] for t in out]


def fw_group(a, addr, tw, xmax):
    T = fw_terms(tw)
    root = [{i: w for i, _, w in t} for t in T]
    for k in (1, 3, 5, 7):
        a.ld(addr(k))
        a.bind(f"x{k}")
    for o in (0, 4):
        a.ld(addr(2))
        a.mulc(root[o][2])
        a.ld(addr(6))
        a.mulc(root[o][6])
        a.op("add")
    a.ld(addr(0))
    a.mulc(1)
    a.get("BIAS")
    a.op("add")
    a.ld(addr(4))
    a.mulc(root[0][4])
    a.pair()
    a.swap(3)  # Em, G1, Ep, G0

    def outs(k, last):
        for o in (2 * k, 2 * k + 1):
            a.check("forward", [(s, xmax, w) for _, s, w in T[o]], BIAS_F)
        for i in (1, 7, 5, 3) if last else (1, 5, 3, 7):
            (a.take if last else a.get)(f"x{i}")
            a.mulc(root[2 * k][i])
            if i != 1:
                a.op("add")
        a.get("ALL")
        a.dup(3)
        a.dup(3)
        a.op("add")
        a.rec_pre()
        a.sto(addr(2 * k))
        a.swap(1)
        a.op("sub")
        a.rec()
        a.sto(addr(2 * k + 1))

    a.pair()
    outs(1, False)
    outs(0, False)
    a.pair()
    outs(3, False)
    outs(2, True)


def inv_terms(tw, kap):
    """Outputs of three Gentleman-Sande layers with the inverse roots (g0..g3; b0, b1; al), times kap:
    operands 0..3 x_2k + q - x_2k+1, 4 and 5 the half differences, 6 the difference and 7 the sum of the
    halves."""
    g0, g1, g2, g3, b0, b1, al = tw
    T = [[(7, 1)], [(0, g0), (1, g1), (2, g2), (3, g3)], [(4, b0), (5, b1)],
         [(0, g0 * b0), (1, -g1 * b0), (2, g2 * b1), (3, -g3 * b1)], [(6, al)],
         [(0, g0 * al), (1, g1 * al), (2, -g2 * al), (3, -g3 * al)], [(4, b0 * al), (5, -b1 * al)],
         [(0, g0 * b0 * al), (1, -g1 * b0 * al), (2, -g2 * b1 * al), (3, g3 * b1 * al)]]
    return [[(i, w * kap % q) for i, w in t] for t in T]


OPMAX = [2 * q - 1] * 4 + [4 * q - 2] * 2 + [8 * q - 4, 10 * q - 8]


def inv_group(a, addr, tw, hashed=None):
    """hashed: the addresses of the phases of c + H with the bias, then the outputs are
    y = (c - s1 + H) mod q"""
    T = inv_terms(tw, q - NINV if hashed else 1)
    root = [dict(t) for t in T]

    def out(o, pre):
        """[phase sum] (above ALL if pre) -> []"""
        terms = [(1, OPMAX[k], w) for k, w in T[o]]
        if hashed:
            terms += [(1, 61444, 1), (1, HALF, 1)]
            a.ld(hashed(o))
        else:
            a.get("BIAS")
        a.op("add")
        a.check("final" if hashed else "inverse", terms, BIAS_I)
        (a.rec_pre if pre else a.rec)()
        a.sto(addr(o))

    def half(k):
        a.ld(addr(4 * k))
        a.get("Q8")
        a.op("add")
        a.ld(addr(4 * k + 1))
        a.dup(1)
        a.dup(3)
        a.op("sub")
        a.swap(2)
        a.op("add")  # S + q, D
        a.ld(addr(4 * k + 2))
        a.ld(addr(4 * k + 3))
        a.dup(2)
        a.dup(2)
        a.op("add")
        a.swap(2)
        a.get("Q8")
        a.op("add", "sub")  # D', S', S + q, D
        a.swap(2)
        a.dup(2)
        a.dup(2)
        a.op("add")
        a.swap(2)
        a.swap(1)
        a.get("Q8")
        a.op("add", "sub")

    half(0)
    a.bind("SD0", "SS0", "D1", "D0")
    half(1)
    a.bind("SD1", "SS1", "D3", "D2")
    a.swap(2)
    a.swap(5)
    a.free("SS0", "SS1")
    a.dup(2)
    a.dup(2)
    a.op("add")
    a.swap(2)
    a.swap(1)
    a.lit(4 * q * L8)
    a.op("add", "sub")  # T-, T+
    a.mulc(root[4][6])
    out(4, False)
    a.mulc(root[0][7])
    out(0, False)
    a.swap(1)
    a.swap(2)
    for o in (2, 6):
        last = o == 6
        if not last:
            a.get("ALL")
        for k in (4, 5):
            (a.take if last else a.get)(f"SD{k - 4}")
            a.mulc(root[o][k])
            if k == 5:
                a.op("add")
        out(o, not last)
    for o in (1, 5, 3):
        a.get("ALL")
        for k in range(4):
            a.get(f"D{k}")
            a.mulc(root[o][k])
            if k:
                a.op("add")
        out(o, True)
    for n, k in enumerate([int(s[1]) for s in a.st[:4]]):
        assert a.st.index(f"D{k}") == min(n, 1)
        a.take(f"D{k}")
        a.mulc(root[7][k])
        if n:
            a.op("add")
    out(7, False)


def product(a, z):
    """[W, K] -> [W K mod (X^8 - z)], W and K below q, canonical"""
    lmax, hmax = 8 * (q - 1) ** 2, 7 * (q - 1) ** 2
    c16 = 2**16
    a.check("product", [(1, 0xFFFF, 1), (1, lmax >> 16, c16), (1, 0xFFFF, z), (1, hmax >> 16, z * c16)], BIAS_I)
    a.dup(2)
    a.dup(2)
    a.op("mul")
    a.swap(2)
    a.get("ALL")
    a.swap(2)
    a.op("mulmod")
    a.dup(2)
    a.swap(1)
    a.op("sub")  # hi, lo
    a.dup(1)
    a.get("M16")
    a.op("and")
    a.mulc(z)
    a.swap(1)
    a.shr(16)
    a.get("M16")
    a.op("and")
    a.mulc(z * c16)
    a.op("add")
    a.swap(1)
    a.dup(1)
    a.get("M16")
    a.op("and")
    a.mulc(1)
    a.swap(1)
    a.shr(16)
    a.get("M16")
    a.op("and")
    a.mulc(c16)
    a.op("add", "add")
    a.get("BIAS")
    a.op("add")
    a.rec()


def build():
    a = Asm()
    # s2: spread to lanes, range (a field 0 sets bit 12 of 4096 - y), norm (s2^2 = 2^22 - y (4096 - y))
    f = dict(ALL=ALL, X64=X64, P128=2**128, X32=X32, S4096=S4096, M16=M16, OFFS=OFFS, P48=P48, P24=P24, P12=P12)
    a.frame(**f)
    a.push(0, "bad")
    a.push(0, "p")  # four turns of eight pairs of words, so that the code fits in 24,576 bytes
    a.push(IN_S2, "c")
    a.push(0, "sum")
    a.label()
    for w in range(8):
        for v in (w, w + 32):
            a.at("c", 12 * v)
            a.op("calldataload")
            a.shr(160)
            a.spread([(80, P48), (40, P24), (20, P12)])
            a.dup(1)
            a.lit(OFFS)
            a.op("add")
            a.at("p", 32 * v)
            a.op("mstore")
        a.dup(1)
        a.shl(16)
        a.dup(3)
        a.op("or")
        a.lit(S4096)
        a.op("sub")  # f, y, x
        a.dup(1)
        a.take("bad")
        a.op("or")
        a.bind("bad")  # bad, y, x, sum, c, p, f: the copy of f is where bad was
        a.swap(a.st.index("p") + 1)
        a.reflect()
        a.dot()
        a.free("sum")
        a.op("add")
        a.bind("sum")
    for n, k in (("c", 96), ("p", 256)):
        a.take(n)
        a.push(k)
        a.op("add")
        a.swap(1 if n == "c" else 2)
        a.st[0], a.st[1 if n == "c" else 2] = "sum", n
    a.get("p")
    a.push(1024)
    a.op("gt")
    a.loop(4)
    a.swap(2)
    for n in ("p", "c"):
        a.free(n)
        a.op("pop")
    a.free("sum")
    a.push(N * 2**22)
    a.op("sub")
    a.sto(M_N2)
    a.free("bad")
    a.lit(S4096)
    a.op("and")
    a.sto(M_BAD)
    a.drop(f)
    a.mark("s2: lanes, range, norm")
    # key
    f = dict(K14=K14, K14Q=K14Q)
    a.frame(**f)
    a.push(0)
    for g in range(4):
        a.push(0)
        for i in range(7):
            a.cload(IN_KEY + 32 * (7 * g + i))  # t last bad
            a.dup(1)
            a.lit(K14)
            a.op("and")
            a.dup(1)
            a.sto(M_KEY + 32 * (8 * g + i))  # v t last bad
            a.dup(1)
            a.lit(K14Q)
            a.op("add")
            a.dup(5)
            a.op("or")
            a.swap(4)
            a.op("pop")  # v t last bad
            a.op("xor", "or")
            a.shr(2)
        a.dup(1)
        a.sto(M_KEY + 32 * (8 * g + 7))
        a.lit(K14Q)
        a.op("add", "or")
    a.push(BIT14)
    a.op("and")
    a.ld(M_BAD)
    a.op("or")
    a.sto(M_BAD)
    a.drop(f)
    a.mark("key: fields, range")
    f = dict(M14=M14, ALL=ALL, SCALE=SCALE, MHI=MHI, BIAS=BIAS_F * L8)
    a.frame(**f)
    for g in range(8):
        fw_group(a, lambda k: 32 * (g + 8 * k), [FW[1], FW[2], FW[3], *FW[4:8]], q + 2047)
    for g in range(8):
        fw_group(a, lambda k: 32 * (8 * g + k), [FW[8 + g], FW[16 + 2 * g], FW[17 + 2 * g], *FW[32 + 4 * g:36 + 4 * g]], q - 1)
    a.mark("forward, two radix-8 passes")
    a.drop(f)
    f = dict(M14=M14, ALL=ALL, SCALE=SCALE, MHI=MHI, BIAS=BIAS_I * L8, M16=M16, C1=Cc(1), C16=Cc(2**16))
    a.frame(**f)
    for u in range(32):
        a.ld(M_KEY + 32 * u)
        for h in (0, 1):
            if h == 0:
                a.dup(1)
            else:
                a.shr(16)
            a.get("M16")
            a.op("and")
            a.ld(32 * (2 * u + h))
            product(a, FW[32 + u] if h == 0 else q - FW[32 + u])
            a.sto(32 * (2 * u + h))
    a.drop(f)
    a.mark("products")
    f = dict(M14=M14, ALL=ALL, SCALE=SCALE, MHI=MHI, Q84=4 * Q8, Q8=Q8, BIAS=BIAS_I * L8)
    a.frame(**f)
    for g in range(8):
        inv_group(a, lambda k: 32 * (8 * g + k), [*INV[32 + 4 * g:36 + 4 * g], INV[16 + 2 * g], INV[17 + 2 * g], INV[8 + g]])
    a.mark("inverse, first pass")
    a.drop(f)
    # the phases of c + H, sixteen candidates c per word
    f = dict(X64=X64, X32=X32, M16=M16, C1=Cc(1), BIASH=(BIAS_I + HALF * Cc(1)) * L8, LOW128=LOW128)
    a.frame(**f)
    for c in range(32):
        a.cload(IN_HASH + 992 - 32 * c)
        a.dup(1)
        a.get("LOW128")
        a.op("and")
        a.swap(1)
        a.shr(128)
        for h in (1, 0):
            a.spread([(64, X64), (32, X32), (16, M16)])
            a.get("C1")
            a.op("mul")
            a.get("BIASH")
            a.op("add")
            a.sto(M_HASH + 32 * (2 * c + h))
    a.drop(f)
    a.mark("hashed point to phases")
    f = dict(M14=M14, ALL=ALL, SCALE=SCALE, MHI=MHI, Q84=4 * Q8, Q8=Q8)
    a.frame(**f)
    for g in range(8):
        inv_group(a, lambda k: 32 * (g + 8 * k), [*INV[4:8], INV[2], INV[3], INV[1]], lambda k: M_HASH + 32 * (g + 8 * k))
    a.drop(f)
    a.mark("inverse, second pass with the hashed point")
    f = dict(ALL=ALL, X64=X64, P128=2**128, X32=X32, COMP=COMP, M16=M16)
    a.frame(**f)
    a.push(0)
    for w in range(32):
        a.ld(32 * w)
        a.ld(32 * (w + 32))  # b a
        a.dup(1)
        a.shl(16)
        a.dup(3)
        a.op("or")
        a.get("COMP")
        a.op("sub")
        a.reflect()  # r, b, a
        a.dot()
        a.op("add")
    a.ld(M_N2)
    a.push(N * HALF * HALF)
    a.op("add", "sub")
    a.mark("norm")
    a.push(BOUND + 1)
    a.op("gt")
    a.ld(M_BAD)
    a.op("iszero", "and")
    a.push(0)
    a.op("mstore")
    a.push(32)
    a.push(0)
    a.op("return")
    a.mark("decision")
    return a


if __name__ == "__main__":
    a = build()
    if sys.argv[1:] == ["--report"]:
        p = (0, 0)
        for n, g, b in a.marks:
            print(f"{n:50s} {g - p[0]:7d} gas {b - p[1]:6d} bytes")
            p = (g, b)
        print(f"{'total':50s} {a.gas:7d} gas {len(a.code):6d} bytes")
        for t, (lo, hi) in a.worst.items():
            print(f"  {t:8s} q * error in [{lo}, {hi}], window [{WINDOW[0]}, {WINDOW[1]})")
    else:
        sys.stdout.write(a.code.hex())
