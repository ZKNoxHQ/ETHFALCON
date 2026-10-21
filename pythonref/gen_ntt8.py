#!/usr/bin/env python3
# gen_ntt8.py -- emits src/ZKNOX_NTT_falcon8.sol: the Falcon-512 chain
# s1 = INTT(NTT(s2) o NTT(h)) on EIGHT 32-bit lanes per word, Montgomery reduction with
# R = 2^16, the product done in the 64 subrings X^8 - zeta_w with the key given in that
# form, the result in compact form (16-bit fields 2q - x) for the norm sampler. Biases
# and reductions come from the exact per-coefficient bound analysis of
# pythonref/sched512.py (pythonref/sched.py); pythonref/model_ntt8.py replays the schedule
# lane by lane against the scalar transforms.
#
#   python3 pythonref/gen_ntt8.py > src/ZKNOX_NTT_falcon8.sol && forge fmt src/ZKNOX_NTT_falcon8.sol
#
# Why eight lanes: with R = 2^16 the Montgomery correction multiply ((x & 0xffff) * 12287)
# fits a 32-bit lane, where a Barrett step needs 64 bits for x * M40. Half the
# word-butterflies of the four-lane transform in every word-aligned layer.
#
# Layout: 64 words, coefficient 8w + j in lane j (bits 32j .. 32j+31) of word w.
# Forward: pass A (t = 256, 128, 64) reads the compact s2 (16 x 16-bit fields per word)
# and spreads each half word to eight lanes; pass B (t = 32, 16, 8); the word w is then
# s2 mod X^8 - zeta_w (zeta_2u = fw[32 + u], zeta_2u+1 = -fw[32 + u]) and the kernel
# multiplies it in that ring by the key word (the key in the same form, two residues
# interleaved per word, fields < q, range-checked on the way): Barrett M = 21 to < 2q,
# the 512-bit product by the eight key fields on 32-bit lanes (mul, mulmod by 2^256 - 1)
# split into its low word (the accumulator) and its high word (the wrap, times zeta),
# REDC(hi) * zeta R + lo, REDC. Pass B' (t = 8, 16, 32) and pass A' (t = 64, 128, then
# t = 256 folded with 1/64 and the kernel's R) with the Barretts of the schedule; the
# fold stores 2q - x (x < 2q) gathered into the compact result.
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sched512 as S  # noqa: E402

q, R = S.q, S.R
FW, INV, ZETAM = S.FW, S.INV, S.ZETAM

# the tables of the four-lane packed transforms (test/ntt8.t.sol compares against them)
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "..", "src", "ZKNOX_NTT_falcon_packed.sol")).read()
ARRAYS = re.findall(r"uint256\[32\] memory psirev = \[(.*?)\];", SRC, re.S)


def parse(a):
    w = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", a)]
    return [(w[i >> 4] >> (16 * (i & 15))) & 0xFFFF for i in range(512)]


assert parse(ARRAYS[0]) == FW and parse(ARRAYS[1]) == INV, "psirev tables differ from sched512"


def mont(x):
    return (x * R) % q


# tables: aligned-layer entries (1..63) in Montgomery form, the rest plain (unused)
def table(t):
    return [mont(t[i]) if 1 <= i else t[i] for i in range(512)]


def hexbytes(tbl):
    return "".join(format(x, "04x") for x in tbl)


def rep8(v):
    return sum(v << (32 * i) for i in range(8))


def hx(v):
    return "0x" + format(v, "064x")


def indent(lines, n):
    pad = " " * n
    return "\n".join(pad + l if l else l for l in lines)


def RED(v):
    """Montgomery step, eight lanes, one statement"""
    return f"{v} := shr(16, add({v}, mul(and(mul(and({v}, _M16), 12287), _M16), 12289)))"


def BAR(v):
    """Barrett M = 21, eight lanes: x < 2^19 -> < 2q"""
    return f"{v} := sub({v}, mul(and(shr(18, mul({v}, 21)), _Q5), 12289))"


# ---- the schedule: biases per layer and the sums reduced on the way back ----
PROD = S.spec_product(S.PROD_PRE, S.PROD_RED)
BIAS, LOG, _ = S.analyze(PROD)
assert [st[0] for st in PROD] == ["ct"] * 6 + ["bar", "sub"] + ["gs"] * 5 + ["fold"]
FWK = BIAS[0:6]  # t = 256 .. 8
INVK = BIAS[6:11]  # t = 8 .. 128
FOLDK = BIAS[11]
RED_T = set(S.PROD_RED)
assert not S.PROD_PRE, "pre-Barretts in front of aligned layers are not emitted"
KS = sorted(set(FWK + INVK + [FOLDK]))
B = {k: f"_Q8_{k}" for k in KS}


def ct_octet(ld, st, tw, K):
    """Cooley-Tukey radix-8 body; K = biases of the three layers"""
    b1, b2, b3 = B[K[0]], B[K[1]], B[K[2]]
    L = ["let c0, c2, c4, c6", "{"]
    L += [
        f"    let u0 := {ld(0)}",
        f"    let t := mul({ld(4)}, {tw['S1']})",
        "    " + RED("t"),
        "    let a0 := add(u0, t)",
        f"    u0 := sub(add(u0, {b1}), t)",
        f"    let u2 := {ld(2)}",
        f"    t := mul({ld(6)}, {tw['S1']})",
        "    " + RED("t"),
        "    let a2 := add(u2, t)",
        f"    u2 := sub(add(u2, {b1}), t)",
        f"    t := mul(a2, {tw['S2a']})",
        "    " + RED("t"),
        "    c0 := add(a0, t)",
        f"    c2 := sub(add(a0, {b2}), t)",
        f"    t := mul(u2, {tw['S2b']})",
        "    " + RED("t"),
        "    c4 := add(u0, t)",
        f"    c6 := sub(add(u0, {b2}), t)",
        "}",
        "{",
        f"    let u1 := {ld(1)}",
        f"    let t := mul({ld(5)}, {tw['S1']})",
        "    " + RED("t"),
        "    let a1 := add(u1, t)",
        f"    let b1 := sub(add(u1, {b1}), t)",
        f"    u1 := {ld(3)}",
        f"    t := mul({ld(7)}, {tw['S1']})",
        "    " + RED("t"),
        "    let a3 := add(u1, t)",
        f"    u1 := sub(add(u1, {b1}), t)",
        f"    t := mul(a3, {tw['S2a']})",
        "    " + RED("t"),
        f"    a3 := sub(add(a1, {b2}), t)",
        "    a1 := add(a1, t)",
        f"    t := mul(u1, {tw['S2b']})",
        "    " + RED("t"),
        f"    u1 := sub(add(b1, {b2}), t)",
        "    b1 := add(b1, t)",
    ]
    for lo, hi, k in (("c0", "a1", 0), ("c2", "a3", 2), ("c4", "b1", 4), ("c6", "u1", 6)):
        L += [
            f"    t := mul({hi}, {tw['S3'][k // 2]})",
            "    " + RED("t"),
            f"    {st(k, f'add({lo}, t)')}",
            f"    {st(k + 1, f'sub(add({lo}, {b3}), t)')}",
        ]
    L.append("}")
    return L


def gather(x):
    """8 lanes (values < 2^16) -> half word of 8 fields of 16 bits: each step pulls the odd
    group down next to the even one, the vacated upper half of the pair masked off"""
    return [
        f"{x} := and(or({x}, shr(16, {x})), _G0246)",
        f"{x} := and(or({x}, shr(32, {x})), _G0145)",
        f"{x} := and(or({x}, shr(64, {x})), _LO128)",
    ]


def gs_octet(ld, st, tw, K, red, last=False):
    """Gentleman-Sande radix-8 body; K = biases, red = which layers Barrett their sums.
    If last, layer 3 is the fold: sums * CNR, differences * DNR, stored as 2q - x
    gathered into the compact output (st(k, expr) then stores a half word)."""
    b1, b2, b3 = B[K[0]], B[K[1]], B[K[2]]

    def S_(expr, layer):
        return f"sub({expr}, mul(and(shr(18, mul({expr}, 21)), _Q5), 12289))" if red[layer] else expr

    L = ["let b0, b1, b2, b3", "{"]
    L += [
        f"    let u := {ld(0)}",
        f"    let v := {ld(1)}",
        f"    let t := mul(sub(add(u, {b1}), v), {tw['S3'][0]})",
        "    " + RED("t"),
        f"    u := {S_('add(u, v)', 0)}",
        f"    v := {ld(2)}",
        f"    let w := {ld(3)}",
        f"    let s := mul(sub(add(v, {b1}), w), {tw['S3'][1]})",
        "    " + RED("s"),
        f"    v := {S_('add(v, w)', 0)}",
        f"    w := mul(sub(add(u, {b2}), v), {tw['S2a']})",
        "    " + RED("w"),
        f"    b0 := {S_('add(u, v)', 1)}",
        "    b2 := w",
        f"    w := mul(sub(add(t, {b2}), s), {tw['S2a']})",
        "    " + RED("w"),
        f"    b1 := {S_('add(t, s)', 1)}",
        "    b3 := w",
        "}",
        "{",
        f"    let u := {ld(4)}",
        f"    let v := {ld(5)}",
        f"    let t := mul(sub(add(u, {b1}), v), {tw['S3'][2]})",
        "    " + RED("t"),
        f"    u := {S_('add(u, v)', 0)}",
        f"    v := {ld(6)}",
        f"    let w := {ld(7)}",
        f"    let s := mul(sub(add(v, {b1}), w), {tw['S3'][3]})",
        "    " + RED("s"),
        f"    v := {S_('add(v, w)', 0)}",
        f"    w := mul(sub(add(u, {b2}), v), {tw['S2b']})",
        "    " + RED("w"),
        f"    u := {S_('add(u, v)', 1)}",
        f"    v := mul(sub(add(t, {b2}), s), {tw['S2b']})",
        "    " + RED("v"),
        f"    t := {S_('add(t, s)', 1)}",
    ]
    for lo, hi, k in (("b0", "u", 0), ("b1", "t", 1), ("b2", "w", 2), ("b3", "v", 3)):
        if last:
            L += [
                f"    s := mul(sub(add({lo}, {b3}), {hi}), {S.DNR})",
                "    " + RED("s"),
                "    s := sub(_Q8_2, s)",
                *["    " + g for g in gather("s")],
                f"    {st(k + 4, 's')}",
                f"    s := mul(add({lo}, {hi}), {S.CNR})",
                "    " + RED("s"),
                "    s := sub(_Q8_2, s)",
                *["    " + g for g in gather("s")],
                f"    {st(k, 's')}",
            ]
        else:
            L += [
                f"    s := mul(sub(add({lo}, {b3}), {hi}), {tw['S1']})",
                "    " + RED("s"),
                f"    {st(k + 4, 's')}",
                f"    {st(k, S_(f'add({lo}, {hi})', 2))}",
            ]
    L.append("}")
    return L


def ldp(k, stride):
    return "mload(p)" if k == 0 else f"mload(add(p, {hex(k * stride)}))"


def stp(k, e, stride):
    return f"mstore(p, {e})" if k == 0 else f"mstore(add(p, {hex(k * stride)}), {e})"


def sto(k, e):
    """the fold's store: the gathered half word of lane word i + 8k (k < 4: sums, else
    differences, 32 words further) OR-ed into half ks of compact word (i >> 1) + 4k"""
    off = 0x80 * (k % 4) + (0x200 if k >= 4 else 0)
    dst = "op" if off == 0 else f"add(op, {hex(off)})"
    return f"mstore({dst}, or(mload({dst}), shl(ks, {e})))"


# pass A reads the compact input: octet word i + 8k is half (i & 1) of compact
# word (i >> 1) + 4k; the half is spread from eight 16-bit fields to eight lanes
SPREAD = (
    "{{ let x := and(shr(shl(7, and(i, 1)), mload({src})), _LO128) "
    "x := or(and(x, _L64x8), shl(64, and(x, _H64))) "
    "x := or(and(x, _SA), shl(32, and(x, _SB))) "
    "x := or(and(x, _SC), shl(16, and(x, _SD))) "
    "mstore({dst}, x) }}"
)


def twp(ptr, off=0):
    """a 16-bit table entry at a running pointer (plus a small constant offset)"""
    src = ptr if off == 0 else f"add({ptr}, {off})"
    return f"and(shr(240, mload({src})), 0xffff)"


fwA = {"S1": hex(mont(FW[1])), "S2a": hex(mont(FW[2])), "S2b": hex(mont(FW[3])), "S3": [hex(mont(FW[4 + k])) for k in range(4)]}
# t1 -> entry 8+b (2 bytes per octet), t2 -> entries 16+2b, 17+2b (4 bytes), t3 -> entries 32+4b.. (8 bytes)
fwB = {"S1": twp("t1"), "S2a": twp("t2"), "S2b": twp("t2", 2), "S3": [twp("t3", 2 * k) for k in range(4)]}
invB = fwB
invA = {"S1": "0", "S2a": hex(mont(INV[2])), "S2b": hex(mont(INV[3])), "S3": [hex(mont(INV[4 + k])) for k in range(4)]}


def subring():
    """product of two words (the residues mod X^8 - zeta_2u and X^8 - zeta_2u+1) by the
    key word holding the two residues of the key interleaved (field 2j + s = coefficient
    j of residue 2u + s), the key word range-checked (bad accumulates a nonzero value iff
    a field is >= q), per word: Barrett to < 2q, the 512-bit product W * K (K the eight
    key fields on 32-bit lanes) split into its low word (lane k = the products with
    m + j = k) and high word (the lanes that fall off the top: the wrap, times zeta),
    hi = mulmod(W, K, 2^256 - 1) - lo - [mm < lo], REDC(hi) * zeta R + lo, REDC (the
    values carry R^-1, cancelled by the constants of the fold)."""
    L = [
        "let C := mload(kp)",
        # C >= q on a field  <=>  bit 15 or 14 of the field, or bit 14 of ((C & 0x3fff) + 2^14 - q)
        "bad := or(bad, or(and(C, _K_HI), and(add(and(C, _K_LO), _K_CQ), _K_B14)))",
    ]
    for s in (0, 1):
        pp = "p" if s == 0 else "add(p, 32)"
        zz = "zp" if s == 0 else "add(zp, 2)"
        L += [
            f"{'let ' if s == 0 else ''}W := mload({pp})",
            BAR("W"),
            f"{'let ' if s == 0 else ''}K := and({'C' if s == 0 else 'shr(16, C)'}, _M16)",
            f"{'let ' if s == 0 else ''}lo := mul(W, K)",
            f"{'let ' if s == 0 else ''}hi := mulmod(W, K, not(0))",
            "hi := sub(sub(hi, lo), lt(hi, lo))",
            RED("hi"),
            f"W := add(lo, mul(hi, shr(240, mload({zz}))))",
            RED("W"),
            f"mstore({pp}, W)",
        ]
    return L


def fmt_log():
    return [f"//     {label:<34} lanes <= {m} ({m / q:.3f} q)" for label, m in LOG]


out = f"""// SPDX-License-Identifier: MIT
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// FILE: ZKNOX_NTT_falcon8.sol
// GENERATED by pythonref/gen_ntt8.py -- do not edit by hand.
//
// s1 = INTT(NTT(s2) o NTT(h)) for Falcon-512 on EIGHT 32-bit lanes per word with a
// Montgomery reduction (R = 2^16, -q^-1 mod R = 12287): the correction multiply
// ((x & 0xffff) * 12287) fits a 32-bit lane, where the Barrett step of the
// four-lane transform needs 64 bits for x * M40. Half the word-butterflies in
// every word-aligned layer. The product is done in the 64 subrings reached after
// the t = 8 layer, with the key given in that form, and returned in compact form.
//
// Layout: 64 words, coefficient 8w + j in lane j (bits 32j..32j+31) of word w.
//   pass A   t = 256, 128, 64 read from the compact s2, biases {FWK[0]}q, {FWK[1]}q, {FWK[2]}q
//   pass B   t = 32, 16, 8, biases {FWK[3]}q, {FWK[4]}q, {FWK[5]}q
//   kernel   word w is s2 mod X^8 - zeta_w (zeta_2u = psirev[32 + u], zeta_2u+1 =
//            -psirev[32 + u]) and is multiplied by h mod X^8 - zeta_w, read from the
//            key word u (the residues 2u and 2u + 1 interleaved, field 2j + s =
//            coefficient j of residue 2u + s; the fields range-checked): Barrett M = 21
//            to < 2q, the 512-bit product by the eight key fields on 32-bit lanes (mul
//            and mulmod by 2^256 - 1) split into its low word (lane k = the products
//            with m + j = k) and its high word (the lanes that fall off the top: the
//            wrap, times zeta), REDC(hi) * zeta R + lo, REDC (the values then carry a
//            factor R^-1)
//   pass B'  t = 8, 16, 32, biases {INVK[0]}q, {INVK[1]}q, {INVK[2]}q{", sums Barrett at t = " + ", ".join(str(t) for t in (8, 16, 32) if t in RED_T) if any(t in RED_T for t in (8, 16, 32)) else ""}
//   pass A'  t = 64, 128, biases {INVK[3]}q, {INVK[4]}q{", sums Barrett at t = " + ", ".join(str(t) for t in (64, 128) if t in RED_T) if any(t in RED_T for t in (64, 128)) else ""}, then t = 256 folded
//            (bias {FOLDK}q) with 1/64 (six layers) and the missing R: sums * {S.CNR}
//            (= 1024R mod q), differences * {S.DNR} (= inv[1]*1024R mod q), stored as
//            2q - x (x < 2q congruent to s1_i) gathered into the compact result
// Biases, Barretts (M = 21) and REDC locality come from the exact per-coefficient bound
// analysis of pythonref/sched512.py (actual twiddle of every butterfly); maxima:
{chr(10).join(fmt_log())}
// Every bound is replayed by pythonref/model_ntt8.py.
// Twiddle tables: 2 x 512 big-endian uint16 in one constant (forward, then
// inverse; entries 1..511 in Montgomery form), then the 64 subring constants
// zeta_w R mod q, copied from code, read by unaligned mload at running pointers.
pragma solidity ^0.8.25;

uint256 constant _M16 = {hx(rep8(0xFFFF))};
uint256 constant _Q5 = {hx(rep8(0x1F))};
{chr(10).join(f"uint256 constant {B[k]} = {hx(rep8(k * q))};" for k in KS)}
// key range check on sixteen 16-bit fields
uint256 constant _K_HI = {hx(sum(0xC000 << (16 * i) for i in range(16)))};
uint256 constant _K_LO = {hx(sum(0x3FFF << (16 * i) for i in range(16)))};
uint256 constant _K_CQ = {hx(sum(((1 << 14) - q) << (16 * i) for i in range(16)))};
uint256 constant _K_B14 = {hx(sum(0x4000 << (16 * i) for i in range(16)))};
// gather of eight lanes into eight 16-bit fields
uint256 constant _G0246 = {hx(sum(0xFFFFFFFF << (64 * i) for i in range(4)))};
uint256 constant _G0145 = {hx(0xFFFFFFFFFFFFFFFF | (0xFFFFFFFFFFFFFFFF << 128))};
// spread of eight 16-bit fields (a half compact word) to eight lanes
uint256 constant _LO128 = 0xffffffffffffffffffffffffffffffff;
uint256 constant _L64x8 = 0xffffffffffffffff;
uint256 constant _H64 = 0xffffffffffffffff0000000000000000;
uint256 constant _SA = {hx(0xFFFFFFFF | (0xFFFFFFFF << 128))};
uint256 constant _SB = {hx((0xFFFFFFFF << 32) | (0xFFFFFFFF << 160))};
uint256 constant _SC = {hx(sum(0xFFFF << (64 * i) for i in range(4)))};
uint256 constant _SD = {hx(sum(0xFFFF0000 << (64 * i) for i in range(4)))};

// forward table (1,024 bytes), inverse table (1,024 bytes), subring constants (128 bytes)
bytes constant _TW8 = hex"{hexbytes(table(FW))}{hexbytes(table(INV))}{hexbytes(ZETAM)}";

/// @dev pass A: octets (i, i+8, ..., i+56) read from the compact s2 and spread
function _fw8PassA(uint256[] memory c) pure returns (uint256[] memory A) {{
    A = new uint256[](64);
    assembly ("memory-safe") {{
        let src := add(c, 32)
        let p := add(A, 32)
        for {{ let i := 0 }} lt(i, 8) {{ i := add(i, 1) }} {{
{indent([SPREAD.format(src=("src" if k == 0 else f"add(src, {hex(128 * k)})"), dst=("p" if k == 0 else f"add(p, {hex(256 * k)})")) for k in range(8)], 12)}
{indent(ct_octet(lambda k: ldp(k, 0x100), lambda k, e: stp(k, e, 0x100), fwA, FWK[0:3]), 12)}
            p := add(p, 32)
            src := add(src, mul(32, and(i, 1)))
        }}
    }}
}}

/// @dev pass B: octets of eight consecutive words, twiddles from the table
function _fw8PassB(uint256[] memory A, uint256 tb) pure {{
    assembly ("memory-safe") {{
        let p := add(A, 32)
        let t1 := add(tb, 16)
        let t2 := add(tb, 32)
        let t3 := add(tb, 64)
        for {{ let e := add(p, 0x800) }} lt(p, e) {{ p := add(p, 0x100) }} {{
{indent(ct_octet(lambda k: ldp(k, 0x20), lambda k, e: stp(k, e, 0x20), fwB, FWK[3:6]), 12)}
            t1 := add(t1, 2)
            t2 := add(t2, 4)
            t3 := add(t3, 8)
        }}
    }}
}}

/// @dev product kernel on the 64 words, two per iteration: word w (a residue mod
///      X^8 - zeta_w) times the key word in that ring, the key word u holding the residues
///      2u and 2u + 1 interleaved (field 2j + s = coefficient j of residue 2u + s), so
///      that the even fields are the key lanes of word 2u and the odd ones those of word
///      2u + 1. Per word: Barrett to < 2q, the 512-bit product by the key lanes split
///      into its low word (lane k = the products with m + j = k) and its high word (the
///      wrap, times zeta) with hi = mulmod(W, K, 2^256 - 1) - lo - [mm < lo],
///      REDC(hi) * zeta R + lo, REDC (the R^-1 it leaves is cancelled in the fold).
///      Returns nonzero iff a field of the key is >= q (the kernel sums eight products
///      per lane and needs the key canonical; the caller then rejects).
function _fw8Sub(uint256[] memory A, uint256[] memory pk, uint256 tb) pure returns (uint256 bad) {{
    assembly ("memory-safe") {{
        let p := add(A, 32)
        // key word at kp; zeta_2u R, zeta_2u+1 R at zp, zp + 2
        let kp := add(pk, 32)
        let zp := add(tb, 2048)
        for {{ let e := add(p, 0x800) }} lt(p, e) {{ p := add(p, 64) }} {{
{indent(subring(), 12)}
            zp := add(zp, 4)
            kp := add(kp, 32)
        }}
    }}
}}

/// @dev pass B': t = 8, 16, 32
function _inv8PassB(uint256[] memory A, uint256 tb) pure {{
    assembly ("memory-safe") {{
        let p := add(A, 32)
        let t1 := add(tb, 16)
        let t2 := add(tb, 32)
        let t3 := add(tb, 64)
        for {{ let e := add(p, 0x800) }} lt(p, e) {{ p := add(p, 0x100) }} {{
{indent(gs_octet(lambda k: ldp(k, 0x20), lambda k, e: stp(k, e, 0x20), invB, INVK[0:3], tuple(t in RED_T for t in (8, 16, 32))), 12)}
            t1 := add(t1, 2)
            t2 := add(t2, 4)
            t3 := add(t3, 8)
        }}
    }}
}}

/// @dev pass A': t = 64, 128, then t = 256 folded with 1/64 and the R of the kernel
///      (sums * {S.CNR}, differences * {S.DNR}); the output lanes 2q - x (x < 2q) are
///      gathered into the compact result: lane word w goes to half (w & 1) of word w >> 1
function _inv8PassA(uint256[] memory A, uint256[] memory out) pure {{
    assembly ("memory-safe") {{
        let p := add(A, 32)
        let op := add(out, 32)
        let ks := 0
        for {{ let i := 0 }} lt(i, 8) {{ i := add(i, 1) }} {{
{indent(gs_octet(lambda k: ldp(k, 0x100), sto, invA, INVK[3:5] + [FOLDK], tuple(t in RED_T for t in (64, 128)) + (False,), last=True), 12)}
            p := add(p, 32)
            op := add(op, shr(2, ks))
            ks := xor(ks, 128)
        }}
    }}
}}

/// @notice s1 = INTT(NTT(s2) o NTT(h)) for a compact s2 (16 coefficients of 16 bits
///         per word, canonical) and the key in its SUBRING form (the 64 residues h mod
///         X^8 - zeta_w after the six aligned NTT layers, zeta_2u = psirev[32 + u] and
///         zeta_2u+1 = -zeta_2u), word u holding the residues 2u and 2u + 1 interleaved:
///         field 2j + s (bits 32j + 16s ..) = coefficient j of residue 2u + s. The key
///         fields must be below q: badKey is nonzero otherwise (the result is then
///         meaningless and the caller rejects). Result in compact form (32 words,
///         coefficient 16c + i in field i of word c), each field holding 2q - x with
///         x < 2q congruent to s1_i (x <= {LOG[-1][1]}): the term the norm sampler
///         (ZKNOX_falcon_core8.sol) adds to a reduced hash candidate.
function falconProduct8(uint256[] memory s2, uint256[] memory h) pure returns (uint256[] memory out, uint256 badKey) {{
    require(s2.length == 32 && h.length == 32, "compact length");
    bytes memory tw = _TW8;
    uint256 tb;
    assembly ("memory-safe") {{
        tb := add(tw, 32)
    }}
    uint256[] memory A = _fw8PassA(s2);
    _fw8PassB(A, tb);
    badKey = _fw8Sub(A, h, tb);
    _inv8PassB(A, tb + 1024);
    out = new uint256[](32);
    _inv8PassA(A, out);
}}
"""
sys.stdout.write(out)
