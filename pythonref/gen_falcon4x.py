#!/usr/bin/env python3
# gen_falcon4x.py -- emits src/ZKNOX_falcon4x_512.sol and src/ZKNOX_falcon4x_1024.sol, the
# arithmetic of the hinted Falcon verifiers: s1 = INTT(NTT(s2) o NTT(h)) on eight 32-bit
# lanes per word, Montgomery R = 2^16, the subring product of gen_ntt8.py / gen_ntt1024.py.
#
#   python3 pythonref/gen_falcon4x.py && forge fmt src/ZKNOX_falcon4x_512.sol src/ZKNOX_falcon4x_1024.sol
#
# What changes with respect to these two generators:
#   - s2 is read from the calldata in 12-bit fields y = s2 + 2048 and never stored in compact
#     form. The first forward layer (t = n/2), the spread to lanes, the squared norm of s2 and
#     the check y != 0 are one pass. Lanes start at s2 + q <= q + 2047: the biases come from
#     the same exact analysis (sched.py) with that input bound.
#   - the kernel for a stored key reads K and zeta K: hi(W * zeta K) is added to lo(W * K)
#     and one REDC replaces two REDC and a product by zeta.
#   - s1 is written downwards, coefficient i at byte 2 (n - 1 - i) of the result, so that the
#     sixteen fields from any index are one unaligned mload.
import contextlib
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
with contextlib.redirect_stdout(io.StringIO()):
    import gen_ntt1024 as G
from sched import Sched  # noqa: E402

q, R = 12289, 1 << 16
# Iterations per turn of the first layer, of the kernel for a key in the calldata, of the kernel for a
# stored key. Measured: unrolling the first two makes via-IR code that costs more for a calldata key.
UA, UW, US = 1, 1, 2
indent, hx, rep8, RED, BAR, C, BQ8 = G.indent, G.hx, G.rep8, G.RED, G.BAR, G.C, G.BQ8


def mont(x):
    return x * R % q


def ct_quad(ld, st, S1, S2a, S2b, K):
    """Cooley-Tukey radix-4 body"""
    b1, b2 = BQ8(K[0]), BQ8(K[1])
    return [
        f"let u0 := {ld(0)}",
        f"let t := mul({ld(2)}, {S1})",
        RED("t"),
        "let a0 := add(u0, t)",
        f"u0 := sub(add(u0, {b1}), t)",
        f"let u1 := {ld(1)}",
        f"t := mul({ld(3)}, {S1})",
        RED("t"),
        "let a1 := mul(add(u1, t), " + S2a + ")",
        RED("a1"),
        f"u1 := mul(sub(add(u1, {b1}), t), {S2b})",
        RED("u1"),
        st(0, "add(a0, a1)"),
        st(1, f"sub(add(a0, {b2}), a1)"),
        st(2, "add(u0, u1)"),
        st(3, f"sub(add(u0, {b2}), u1)"),
    ]


def spread12(x):
    """eight 12-bit fields (bits 0..95) -> eight lanes"""
    return [
        f"{x} := and(or({x}, shl(80, {x})), {C('_F10_P48', sum(((1 << 48) - 1) << (128 * i) for i in range(2)))})",
        f"{x} := and(or({x}, shl(40, {x})), {C('_F10_P24', sum(((1 << 24) - 1) << (64 * i) for i in range(4)))})",
        f"{x} := and(or({x}, shl(20, {x})), {C('_F10_P12', rep8(0xFFF))})",
    ]


def emit(N):
    G.CONSTS.clear()
    S = Sched(N)
    W = N // 8  # lane words
    n = str(N)
    first = q + 2047
    steps = S.spec_product(S.PROD_PRE, S.PROD_RED)
    bias, log, _ = S.analyze(steps, [first] * N)
    na = len(S.FW_ALIGNED)
    fk, ik, fold = bias[:na], bias[na:-1], bias[-1]
    red = [t in S.PROD_RED for t in S.PROD_INV_LAYERS]
    # the stored-key kernel: lane k of lo(W K) + hi(W zeta K) is a sum of eight products
    wmax = dict(log)["Barrett"]
    assert 8 * wmax * (q - 1) + (R - 1) * q < 1 << 32
    assert (8 * wmax * (q - 1) + (R - 1) * q) >> 16 <= dict(log)["subring product (key < q)"]
    for name, v in (("_F10_M16", rep8(0xFFFF)), ("_F10_Q5", rep8(0x1F)), ("_F10_M0246", G.lanes(0xFFFFFFFF, (0, 2, 4, 6))),
                    ("_F10_M0145", G.lanes(0xFFFFFFFF, (0, 1, 4, 5))), ("_F10_LO128", (1 << 128) - 1)):
        C(name, v)
    fw, inv = S.FWM, S.INVM
    E = N // 8  # table entries used by the aligned layers
    table = "".join(format(x, "04x") for x in [0] + fw[1:E] + [0] + inv[1:E] + S.ZETAM)
    half = 32 * W // 2
    M16 = "_F10_M16"

    def step0(u):
            o = lambda b, k: b if k == 0 else f"add({b}, {hex(k)})"
            return [
            f"let x := shr(160, calldataload({o('sp', 12 * u)}))",
            *spread12("x"),
            f"let y := shr(160, calldataload({o('sp', 12 * (W // 2 + u))}))",
            *spread12("y"),
            "// 4096 - s2 - 2048 of the sixteen coefficients; bit 12 set iff the field is 0",
            f"let f := sub({C('_F10_4096', sum(4096 << 16 * i for i in range(16)))}, or(x, shl(16, y)))",
            "bad := or(bad, f)",
            "f := or(shl(128, f), shr(128, f))",
            f"f := or(shl(64, and(f, {C('_F10_LO64', G.lanes(0xFFFFFFFF, (0, 1, 4, 5)))})), and(shr(64, f), _F10_LO64))",
            "f := or(shl(32, and(f, _F10_M0246)), and(shr(32, f), _F10_M0246))",
            f"norm := sub(norm, shr(224, add(mul(x, and(f, {M16})), mul(y, and(shr(16, f), {M16})))))",
            f"y := mul(add(y, {C('_F10_BIAS', rep8(q - 2048))}), {hex(fw[1])})",
            RED("y"),
            "x := add(x, _F10_BIAS)",
            f"mstore({o('p', 32 * u)}, add(x, y))",
            f"mstore({o('p', half + 32 * u)}, sub(add(x, {BQ8(fk[0])}), y))",
        ]

    a0 = [x for u in range(UA) for x in ["{"] + step0(u) + ["}"]]

    def ld(stride):
        return lambda k: G.ldp(k, stride)

    def st(stride):
        return lambda k, e: G.stp(k, e, stride)

    A = []
    for b in (0, 1):
        if N == 512:
            body = ct_quad(ld(0x100), st(0x100), hex(fw[2 + b]), hex(fw[4 + 2 * b]), hex(fw[5 + 2 * b]), fk[1:3])
        else:
            tw = {"S1": hex(fw[2 + b]), "S2a": hex(fw[4 + 2 * b]), "S2b": hex(fw[5 + 2 * b]), "S3": [hex(fw[8 + 4 * b + k]) for k in range(4)]}
            body = G.ct_octet(ld(0x100), st(0x100), tw, fk[1:4])
        A += ["{", f"    let p := add(A, {hex(half * b)})", "    for { let e := add(p, 0x100) } lt(p, e) { p := add(p, 32) } {", indent(body, 8), "    }", "}"]
    fwB = G.ct_octet(ld(0x20), st(0x20), G.TWB, fk[-3:])
    ivB = G.gs_octet(ld(0x20), st(0x20), G.TWB, ik[:3], red[:3])

    def passB(name, doc, body, off):
        o = E // 8 * 2
        return f"""
/// @dev {doc}
function {name}(uint256 A, uint256 tb) pure {{
    assembly ("memory-safe") {{
        let p := A
        let t1 := add(tb, {off + o})
        let t2 := add(tb, {off + 2 * o})
        let t3 := add(tb, {off + 4 * o})
        for {{ let e := add(p, {hex(32 * W)}) }} lt(p, e) {{ p := add(p, 0x100) }} {{
{indent(body, 12)}
            t1 := add(t1, 2)
            t2 := add(t2, 4)
            t3 := add(t3, 8)
        }}
    }}
}}
"""

    def kernel1(stored, v):
        o = lambda b, k: b if k == 0 else f"add({b}, {hex(k)})"
        key = 64 if stored else 32
        L = [f"let c := mload({o('kp', key * v)})"]
        if stored:
            L += [f"let z := mload({o('kp', key * v + 32)})"]
        else:
            L += [f"bad := or(bad, or(c, add(c, {C('_F10_K_ADD', sum(((1 << 15) - q) << (16 * i) for i in range(16)))})))"]
        for s in (0, 1):
            pp = o("p", 64 * v + 32 * s)
            let = "let " if s == 0 else ""
            fld = lambda v: f"and({v}, {M16})" if s == 0 else f"and(shr(16, {v}), {M16})"
            L += [f"{let}w := mload({pp})", BAR("w")]
            if stored:
                L += [
                    f"{let}k := {fld('z')}",
                    f"{let}lo := mul(w, k)",
                    f"{let}hi := mulmod(w, k, not(0))",
                    f"w := add(sub(sub(hi, lo), lt(hi, lo)), mul(w, {fld('c')}))",
                ]
            else:
                zz = o("zp", 4 * v + 2 * s)
                L += [
                    f"{let}k := {fld('c')}",
                    f"{let}lo := mul(w, k)",
                    f"{let}hi := mulmod(w, k, not(0))",
                    "hi := sub(sub(hi, lo), lt(hi, lo))",
                    RED("hi"),
                    f"w := add(lo, mul(hi, shr(240, mload({zz}))))",
                ]
            L += [RED("w"), f"mstore({pp}, w)"]
        return L

    def kernel(stored):
        return [x for v in range(US if stored else UW) for x in ["{"] + kernel1(stored, v) + ["}"]]

    cs, cd = S.CNR, S.DNR
    Q2 = BQ8(2)
    if N == 512:
        # t = 64, 128, 256 folded; octet word i + 8k is the half word (i & 1) of compact word (i >> 1) + 4k
        b1, b2 = ik[3], ik[4]
        inv8 = {"S1": "0", "S2a": hex(inv[2]), "S2b": hex(inv[3]), "S3": [hex(inv[4 + k]) for k in range(4)]}
        body = G.gs_octet(ld(0x100), lambda k, e: f"@{k}@{e}", inv8, [b1, b2, fold], (red[3], red[4], False))
        # replace the last layer by the fold
        cutat = next(i for i, l in enumerate(body) if "s := mul(sub(add(b0" in l)
        body = body[:cutat]
        for lo, hi, k in (("b0", "u", 0), ("b1", "t", 1), ("b2", "w", 2), ("b3", "v", 3)):
            for kk, e, c in ((k + 4, f"sub(add({lo}, {BQ8(fold)}), {hi})", cd), (k, f"add({lo}, {hi})", cs)):
                dst = "op" if kk == 0 else f"sub(op, {hex(0x80 * kk)})"
                body += [f"    s := mul({e}, {c})", "    " + RED("s"), f"    s := sub({Q2}, s)", *["    " + g for g in G.gather("s")],
                         f"    mstore({dst}, or(mload({dst}), shl(ks, s)))"]
        body.append("}")
        ivA = f"""
/// @dev inverse t = 64, 128, then t = 256 with 1/64 and the R of the kernel folded, stored as
///      2q - x (x < 2q congruent to s1_i) in 16-bit fields, downwards. out: zero words
function _f4x{n}InvA(uint256 A, uint256 out) pure {{
    assembly ("memory-safe") {{
        let p := A
        let op := add(out, {32 * (N // 16 - 1)})
        let ks := 0
        for {{ let e := add(p, 0x100) }} lt(p, e) {{ p := add(p, 32) }} {{
{indent(body, 12)}
            op := sub(op, shr(2, ks))
            ks := xor(ks, 128)
        }}
    }}
}}
"""
    else:
        blocks = []
        for b in (0, 1):
            tw = {"S1": hex(inv[2 + b]), "S2a": hex(inv[4 + 2 * b]), "S2b": hex(inv[5 + 2 * b]), "S3": [hex(inv[8 + 4 * b + k]) for k in range(4)]}
            body = G.gs_octet(ld(0x100), st(0x100), tw, ik[3:6], red[3:6])
            blocks += ["{", f"    let p := add(A, {hex(half * b)})", "    for { let e := add(p, 0x100) } lt(p, e) { p := add(p, 32) } {", indent(body, 8), "    }", "}"]
        fo = []
        for w in (0, 1):
            off = "" if w == 0 else "x"
            a, d = ("p", f"add(p, {hex(half)})") if w == 0 else ("add(p, 32)", f"add(p, {hex(half + 32)})")
            let = "let " if w == 0 else ""
            fo += [f"{let}u := mload({a})", f"{let}v := mload({d})",
                   f"let s{w} := mul(add(u, v), {cs})", RED(f"s{w}"), f"s{w} := sub({Q2}, s{w})", *G.gather(f"s{w}"),
                   f"let d{w} := mul(sub(add(u, {BQ8(fold)}), v), {cd})", RED(f"d{w}"), f"d{w} := sub({Q2}, d{w})", *G.gather(f"d{w}")]
        fo += ["mstore(op, or(s0, shl(128, s1)))", f"mstore(sub(op, {hex(half // 2)}), or(d0, shl(128, d1)))"]
        ivA = f"""
/// @dev inverse t = 64, 128, 256
function _f4x{n}InvA(uint256 A) pure {{
    assembly ("memory-safe") {{
{indent(blocks, 8)}
    }}
}}

/// @dev inverse t = 512 with 1/128 and the R of the kernel folded, stored as 2q - x (x < 2q
///      congruent to s1_i) in 16-bit fields, downwards
function _f4x{n}InvA0(uint256 A, uint256 out) pure {{
    assembly ("memory-safe") {{
        let op := add(out, {32 * (N // 16 - 1)})
        for {{ let p := A let e := add(p, {hex(half)}) }} lt(p, e) {{ p := add(p, 64) }} {{
{indent(fo, 12)}
            op := sub(op, 32)
        }}
    }}
}}
"""
    kw, ks_ = indent(kernel(False), 12), indent(kernel(True), 12)
    maxima = "\n".join(f"//     {label:<34} lanes <= {m} ({m / q:.3f} q)" for label, m in log)
    finish = (f"_f4x{n}InvA(A, out);" if N == 512 else f"_f4x{n}InvA(A);\n    _f4x{n}InvA0(A, out);")
    src = f"""// SPDX-License-Identifier: MIT
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// FILE: ZKNOX_falcon4x_{n}.sol
// GENERATED by pythonref/gen_falcon4x.py -- do not edit by hand.
//
// s1 = INTT(NTT(s2) o NTT(h)) and the squared norm of s2 for Falcon-{n}, s2 read from the
// calldata in 12-bit fields. Eight 32-bit lanes per word, coefficient 8w + j in lane j of
// word w, Montgomery R = 2^16, subring product mod X^8 - zeta_w: see ZKNOX_NTT_falcon8.sol
// and ZKNOX_NTT_falcon1024.sol, from which these passes are derived. Biases and Barretts from
// the exact analysis of pythonref/sched.py with input lanes <= q + 2047:
{maxima}
pragma solidity ^0.8.25;

@CONSTS@
// Montgomery twiddles of the aligned layers, forward then inverse ({E} entries each), then the
// {W} subring constants zeta_w, big-endian uint16
bytes constant _F4X{n}_TW = hex"{table}";

/// @dev Forward t = {N // 2}, fused with the spread of s2 to lanes, its squared norm and its range
///      check. s2 is {12 * N // 8} bytes of calldata at sp: chunk w of 12 bytes is the big-endian integer
///      sum of (s2_(8w+j) + 2048) 2^(12 j). Any field in 1..4095 is a coefficient the Falcon
///      encoding can hold (-2047..2047); bad has bit 12 of a 16-bit field set iff a field is 0.
///      norm: for y = s2 + 2048, s2^2 = 2^22 - y (4096 - y).
function _f4x{n}FwA0(uint256 sp, uint256 A) pure returns (uint256 bad, uint256 norm) {{
    assembly ("memory-safe") {{
        norm := {N << 22}
        let p := A
        for {{ let e := add(p, {hex(half)}) }} lt(p, e) {{ p := add(p, {32 * UA}) }} {{
{indent(a0, 12)}
            sp := add(sp, {12 * UA})
        }}
        bad := and(bad, 0x{'1000' * 16})
    }}
}}

/// @dev forward t = {', '.join(str(S.FW_ALIGNED[i][1]) for i in range(1, na - 3))}
function _f4x{n}FwA(uint256 A) pure {{
    assembly ("memory-safe") {{
{indent(A, 8)}
    }}
}}
{passB(f'_f4x{n}FwB', 'forward t = 32, 16, 8', fwB, 0)}
/// @dev Subring product, key in 16-bit fields (word u = residues 2u, 2u + 1 interleaved, field
///      2j + s = coefficient j of residue 2u + s). Nonzero iff a key field is >= q.
function _f4x{n}Sub(uint256 A, uint256 kp, uint256 zp) pure returns (uint256 bad) {{
    assembly ("memory-safe") {{
        let p := A
        for {{ let e := add(p, {hex(32 * W)}) }} lt(p, e) {{ p := add(p, {64 * UW}) }} {{
{kw}
            zp := add(zp, {4 * UW})
            kp := add(kp, {32 * UW})
        }}
        bad := and(bad, 0x{'8000' * 16})
    }}
}}

/// @dev Subring product with a prepared key: {W // 2} pairs (word u of the key as above, the same word
///      for zeta_w K_w mod q). Lane k of w = lo(W K) + hi(W zeta K) is a sum of eight products
///      of a value <= {wmax} by a value < q, below 2^32 - 2^16 q. The key fields must be below q.
function _f4x{n}SubStored(uint256 A, uint256 kp) pure {{
    assembly ("memory-safe") {{
        let p := A
        for {{ let e := add(p, {hex(32 * W)}) }} lt(p, e) {{ p := add(p, {64 * US}) }} {{
{ks_}
            kp := add(kp, {64 * US})
        }}
    }}
}}
{passB(f'_f4x{n}InvB', 'inverse t = 8, 16, 32', ivB, 2 * E)}{ivA}
/// @notice s1 = s2 h for s2 at calldata offset sp and the key at kp in memory.
/// @param stored the key is prepared (_f4x{n}SubStored) or not (_f4x{n}Sub)
/// @return out {N // 16} words: 2q - x_i, x_i < 2q congruent to s1_i, in 16-bit fields, coefficient i
///         at byte {2 * N - 2} - 2 i
/// @return norm squared norm of s2
/// @return bad nonzero iff s2 or the key is out of range
function f4x{n}Product(uint256 sp, uint256 kp, bool stored) pure returns (uint256 out, uint256 norm, uint256 bad) {{
    bytes memory tw = _F4X{n}_TW;
    uint256 tb;
    uint256 A;
    assembly ("memory-safe") {{
        tb := add(tw, 32)
        A := mload(0x40)
        out := add(A, {hex(32 * W)})
        mstore(0x40, add(out, {hex(2 * N)}))
        calldatacopy(out, calldatasize(), {hex(2 * N)})
    }}
    (bad, norm) = _f4x{n}FwA0(sp, A);
    _f4x{n}FwA(A);
    _f4x{n}FwB(A, tb);
    if (stored) _f4x{n}SubStored(A, kp);
    else bad |= _f4x{n}Sub(A, kp, tb + {4 * E});
    _f4x{n}InvB(A, tb);
    {finish}
}}

/// @notice the {n} coefficients of h (eight 32-bit lanes per word, below q) at A to the subring
///         form, in place; lanes below {dict(S.analyze(S.FW_ALIGNED)[1])[f'ct t=8 bias {S.analyze(S.FW_ALIGNED)[0][-1]}q']} , not reduced
function f4x{n}KeyForward(uint256 A) pure {{
    bytes memory tw = _F4X{n}_TW;
    uint256 tb;
    assembly ("memory-safe") {{
        tb := add(tw, 32)
        for {{ let p := A let e := add(p, {hex(half)}) }} lt(p, e) {{ p := add(p, 32) }} {{
            let x := mload(p)
            let y := mul(mload(add(p, {hex(half)})), {hex(fw[1])})
            {RED("y")}
            mstore(p, add(x, y))
            mstore(add(p, {hex(half)}), sub(add(x, {BQ8(fk[0])}), y))
        }}
    }}
    _f4x{n}FwA(A);
    _f4x{n}FwB(A, tb);
}}

/// @notice zeta_w (Montgomery form) of the subring w
function f4x{n}Zeta(uint256 w) pure returns (uint256 z) {{
    bytes memory tw = _F4X{n}_TW;
    assembly ("memory-safe") {{
        z := shr(240, mload(add(add(tw, {32 + 4 * E}), shl(1, w))))
    }}
}}
"""
    consts = "\n".join(f"uint256 constant {k} = {hx(v)};" for k, v in G.CONSTS.items() if src.count(k) or k in src)
    src = src.replace("@CONSTS@", consts).replace("_F10_", f"_F4X{n}_")
    path = os.path.join(HERE, "..", "src", f"ZKNOX_falcon4x_{n}.sol")
    open(path, "w").write(src)
    print("wrote", os.path.relpath(path), "biases", bias)


if __name__ == "__main__":
    emit(512)
    emit(1024)
