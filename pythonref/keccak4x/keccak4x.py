# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
"""Four Keccak-f[1600] permutations at once, as EVM bytecode.

Layout (as src/ZKNOX_shake4x.sol): 25 memory words at A, word i holds lane i
(i = x + 5y) of the four states, state k in bits 64k .. 64k+63. The result is
written back at A. B is a second area of 25 words used as work space. Nothing
else in memory is read or written. Nothing below the stack level at entry is
read or changed, and the stack is back at that level at exit.

perm(A, B, variant, rot) -> Kernel(code, relocs, ...)
  variant "loop":     a body of two rounds (A to B, then B to A) run 12 times.
                      The 24 round constants are pushed at entry and consumed.
                      relocs: offsets of the PUSH2 immediates holding the
                      address of the loop head, relative to the kernel start.
  variant "unrolled": 24 rounds, straight-line, no jump.
  rot: the lanes are held rotated left by `rot` bits. Theta, rho, pi and chi
       commute with a rotation applied to every lane, so only the round
       constants change.

One round, for each 4-way word (SWAR over four 64-bit lanes):
  C[x] = xor of the column, D[x] = C[x-1] ^ rotl(C[x+1], 1)
  b = rotl(A[x,y] ^ D[x], r[x,y]) for the five lanes of an output plane,
  chi on the plane, store, then iota on lane 0.
A 4-way rotation by s takes one mask M (the low 64-s bits of each lane):
  rotl(v) = (a << s) | ((v ^ a) >> (64 - s)) with a = v & M.
"""

MASK64 = (1 << 64) - 1
import os
RESIDENT_DIR = "."  # resident.py is next to this file
RES_HORIZON = 0
SEGMENT = 12
REP = sum(1 << (64 * k) for k in range(4))

RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]

# rotation offsets r[x][y] (FIPS 202, rho)
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def rotl64(v, s):
    s %= 64
    return ((v << s) | (v >> (64 - s))) & MASK64 if s else v


def lane_mask(s):
    return REP * ((1 << (64 - s)) - 1)


class Emitter:
    def __init__(self):
        self.code = bytearray()
        self.stack = []      # names, top last
        self.relocs = []
        self.labels = {}

    # raw ops -------------------------------------------------------------
    def op(self, b, pops, pushes, name=None):
        self.code.append(b)
        for _ in range(pops):
            self.stack.pop()
        for _ in range(pushes):
            self.stack.append(name)

    def push(self, v, name=None, width=None):
        if v == 0 and width is None:
            self.code.append(0x5F)
        else:
            n = width or max(1, (v.bit_length() + 7) // 8)
            self.code.append(0x5F + n)
            self.code += v.to_bytes(n, "big")
        self.stack.append(name)

    def depth(self, name):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i] == name:
                return len(self.stack) - i
        raise KeyError(name)

    def dup(self, name):
        d = self.depth(name)
        assert 1 <= d <= 16, (name, d)
        self.code.append(0x7F + d)
        self.stack.append(name)

    def dupn(self, d):
        assert 1 <= d <= 16, d
        self.code.append(0x7F + d)
        self.stack.append(self.stack[-d])

    def swap(self, k):
        assert 1 <= k <= 16
        self.code.append(0x8F + k)
        s = self.stack
        s[-1], s[-1 - k] = s[-1 - k], s[-1]

    def rename(self, name):
        self.stack[-1] = name

    def pop(self):
        self.op(0x50, 1, 0)

    def mload(self, addr, name):
        self.push(addr)
        self.op(0x51, 1, 1, name)

    def mstore(self, addr):
        self.push(addr)
        self.op(0x52, 2, 0)

    def xor(self, name=None):
        self.op(0x18, 2, 1, name)

    def and_(self, name=None):
        self.op(0x16, 2, 1, name)

    def or_(self, name=None):
        self.op(0x17, 2, 1, name)

    def not_(self, name=None):
        self.op(0x19, 1, 1, name)

    def shl(self, s, name=None):
        self.push(s)
        self.op(0x1B, 2, 1, name)

    def shr(self, s, name=None):
        self.push(s)
        self.op(0x1C, 2, 1, name)

    mask_base = None
    bits = False

    def rotl(self, s, name):
        """Top of stack v -> rotl(v, s) on each 64-bit lane."""
        if s == 0:
            self.rename(name)
            return
        if self.bits:
            # interleaved: the four lanes rotate with the whole word, by 4s
            self.dupn(1)
            self.shl(4 * s)
            self.swap(1)
            self.shr(256 - 4 * s)
            self.or_(name)
            return
        if self.mask_base is None:
            self.push(lane_mask(s))       # v M
        else:
            self.mload(self.mask_base + 32 * s, None)
        self.dupn(2)                      # v M v
        self.and_()                       # v a
        self.dupn(1)                      # v a a
        self.shl(s)                       # v a a<<s
        self.swap(2)                      # a<<s a v
        self.xor()                        # a<<s v^a
        self.shr(64 - s)                  # a<<s hi
        self.or_(name)


def round_(e, src, dst, rc_const=None):
    """One round from 25 words at src to 25 words at dst.
    rc_const: replicated round constant pushed inline; None: it is the item
    right below the frame (consumed at the end)."""
    base = len(e.stack)
    # theta: column parities
    for x in range(5):
        e.mload(src + 32 * x, f"C{x}")
        for y in range(1, 5):
            e.mload(src + 32 * (x + 5 * y), None)
            e.xor(f"C{x}")
    # D[x] = C[x-1] ^ rotl(C[x+1], 1). The C words stay below as dead items.
    for x in range(5):
        e.dup(f"C{(x + 1) % 5}")
        e.rotl(1, "R")
        e.dup(f"C{(x - 1) % 5}")
        e.xor(f"D{x}")
    for x in range(5):
        e.stack[base + x] = "deadC"
    for Y in range(5):
        for X in range(5):
            x, y = (3 * (Y - 3 * X)) % 5, X
            e.mload(src + 32 * (x + 5 * y), None)
            e.dup(f"D{x}")
            e.xor()
            e.rotl(ROT[x][y], f"b{X}")
        for X in range(5):
            e.dup(f"b{(X + 1) % 5}")
            e.not_()
            e.dup(f"b{(X + 2) % 5}")
            e.and_()
            e.dup(f"b{X}")
            e.xor()
            if Y == 0 and X == 0 and rc_const is not None:
                e.push(rc_const)
                e.xor()
            e.mstore(dst + 32 * (X + 5 * Y))
        for _ in range(5):
            e.pop()
    for _ in range(10):
        e.pop()
    assert len(e.stack) == base
    if rc_const is None:
        # iota from the constant below the frame, consumed
        e.mload(dst, None)
        e.xor()
        e.mstore(dst)


def interleave(lanes):
    """Four 64-bit lanes -> one word, bit z of lane k at 4z + k."""
    w = 0
    for k, v in enumerate(lanes):
        for z in range(64):
            if (v >> z) & 1:
                w |= 1 << (4 * z + k)
    return w


def deinterleave(w):
    return [sum(((w >> (4 * z + k)) & 1) << z for z in range(64)) for k in range(4)]


def round_constants(rot, layout):
    if layout == "bits":
        return [interleave([rotl64(rc, rot)] * 4) for rc in RC]
    return [REP * rotl64(rc, rot) for rc in RC]


def perm(A, B, variant="loop", rot=0, layout="fields"):
    """layout "fields": state k in bits 64k..64k+63 of each word.
    layout "bits": bit z of state k at bit 4z + k (rotations need no mask)."""
    assert layout in ("fields", "bits")
    rcs = round_constants(rot, layout)
    e = Emitter()
    e.bits = layout == "bits"
    if variant == "resident":
        return resident(A, B, rot, layout=layout)
    if variant == "unrolled":
        for i in range(24):
            src, dst = (A, B) if i % 2 == 0 else (B, A)
            round_(e, src, dst, rcs[i])
        return Kernel(bytes(e.code), [], variant, rot, A, B, layout=layout)
    assert variant == "loop"
    # constants: sentinel 0, then round 23 .. 0 so that round 0 is on top
    e.push(0, "end")
    for i in reversed(range(24)):
        e.push(rcs[i], f"rc{i}", width=32)
    head = len(e.code)
    e.code.append(0x5B)
    round_(e, A, B)
    round_(e, B, A)
    # the next constant is on top; zero ends the loop
    e.dupn(1)
    e.relocs.append(len(e.code) + 1)
    e.push(head, None, width=2)
    e.op(0x57, 2, 0)
    e.pop()
    return Kernel(bytes(e.code), e.relocs, variant, rot, A, B, layout=layout)


class Kernel:
    def __init__(self, code, relocs, variant, rot, A, B, peak=None, layout="fields"):
        self.code, self.relocs, self.variant, self.rot, self.A, self.B = code, relocs, variant, rot, A, B
        self.peak, self.layout = peak, layout

    def at(self, offset):
        """Code placed at `offset` in its contract: the loop head is relocated."""
        c = bytearray(self.code)
        for r in self.relocs:
            v = int.from_bytes(c[r:r + 2], "big") + offset
            c[r:r + 2] = v.to_bytes(2, "big")
        return bytes(c)


# ---- reference -----------------------------------------------------------

def keccak_f(lanes):
    a = list(lanes)
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(a[x + 5 * y] ^ d[x], ROT[x][y])
        a = [b[i] ^ (~b[(i % 5 + 1) % 5 + 5 * (i // 5)] & b[(i % 5 + 2) % 5 + 5 * (i // 5)]) & MASK64
             for i in range(25)]
        a[0] ^= rc
    return a


SHIFTS = sorted({1} | {r for col in ROT for r in col if r})


def resident(A, B, rot=0, seg=SEGMENT, layout="fields"):
    """EIP-8024 variant: the unrolled kernel cut into segments of `seg`
    rounds. Each segment is rewritten by bench/key-specific/deep/resident.py,
    so that every word written and read back inside it stays on the stack;
    the segment reads its input from memory and writes its output there. The
    items it leaves dead on the stack are popped at its end."""
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent / RESIDENT_DIR))
    import resident as res
    rcs = round_constants(rot, layout)
    out = bytearray()
    peak = 0
    for s0 in range(0, 24, seg):
        e = Emitter()
        e.bits = layout == "bits"
        for i in range(s0, min(24, s0 + seg)):
            src, dst = (A, B) if i % 2 == 0 else (B, A)
            round_(e, src, dst, rcs[i])
        code = bytes(e.code)
        new = res.translate(code, init=0, msize=0, live_out=((dst, dst + 800),), horizon=RES_HORIZON)
        res.check(code + RET(dst), new + RET(dst))
        h, top = stack_profile(new)
        peak = max(peak, top)
        out += new + bytes([0x50]) * h
    return Kernel(bytes(out), [], "resident", rot, A, B, peak=peak, layout=layout)


def RET(dst):
    return bytes([0x61, 0x03, 0x20, 0x61]) + dst.to_bytes(2, "big") + bytes([0xF3])


def stack_profile(code):
    """Final and peak stack height of straight-line code."""
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent / RESIDENT_DIR))
    import resident as res
    h = top = 0
    eff = {0x50: -1, 0x51: 0, 0x52: -2, 0x19: 0, 0x5B: 0}
    for pc, op, v, n in res.ops(code):
        if 0x5F <= op <= 0x7F or 0x80 <= op <= 0x8F or op == res.DUPN:
            h += 1
        elif 0x90 <= op <= 0x9F or op in (res.SWAPN, res.EXCHANGE):
            pass
        elif op in eff:
            h += eff[op]
        elif op in (0x16, 0x17, 0x18, 0x1B, 0x1C, 0x01, 0x02):
            h -= 1
        else:
            raise ValueError(hex(op))
        top = max(top, h)
    return h, top




# ---- layout conversions ----------------------------------------------------

def _index_swaps(target):
    """Delta swaps (d, m) that move the bit at index i to index sigma(i),
    where sigma permutes the 8 index bits: index bit j goes to target[j]."""
    cur = list(range(8))          # cur[pos] = original index bit now at pos
    swaps = []
    for pos in range(8):
        want = target.index(pos)  # original bit that must end at pos
        at = cur.index(want)
        if at != pos:
            a, b = sorted((pos, at))
            d = (1 << b) - (1 << a)
            m = sum(1 << i for i in range(256) if (i >> a) & 1 and not (i >> b) & 1)
            swaps.append((d, m))
            cur[a], cur[b] = cur[b], cur[a]
    return swaps


# bits -> fields: index (z << 2 | k) -> (k << 6 | z)
DEINT = _index_swaps([6, 7, 0, 1, 2, 3, 4, 5])


def emit_delta_swaps(e, swaps):
    """Top of stack x -> x with the delta swaps applied."""
    for d, m in swaps:
        e.dupn(1)
        e.shr(d)
        e.dupn(2)
        e.xor()
        e.push(m)
        e.and_()
        e.dupn(1)
        e.shl(d)
        e.xor()
        e.xor()


def apply_swaps(x, swaps):
    for d, m in swaps:
        t = ((x >> d) ^ x) & m
        x ^= t ^ ((t << d) & ((1 << 256) - 1))
    return x


def helper_runtime(variant, layout="bits", rot=0):
    """Runtime of the 4-way helper. Calldata: the 800-byte state (25 words, in
    `layout`). Returns 1,472 bytes: the permuted state, then the 21 rate lanes
    in the fields layout (state k in bits 64k..64k+63), whatever the layout."""
    e = Emitter()
    e.push(800, width=2)
    e.push(0)
    e.push(0)
    e.op(0x37, 3, 0)               # CALLDATACOPY(0, 0, 800)
    k = perm(0, 800, variant, rot, layout)
    code = bytes(e.code) + k.at(len(e.code))
    e2 = Emitter()
    for i in range(21):
        e2.mload(32 * i, None)
        if layout == "bits":
            emit_delta_swaps(e2, DEINT)
        e2.mstore(800 + 32 * i)
    e2.push(1472, width=2)
    e2.push(0)
    e2.op(0xF3, 2, 0)
    return code + bytes(e2.code)


def init_code(runtime):
    """Creation code: copies `runtime` (at most 65,535 bytes) and returns it."""
    n = len(runtime)
    off = 11
    pre = bytes([0x61]) + n.to_bytes(2, "big") + bytes([0x80, 0x61]) + off.to_bytes(2, "big") + bytes([0x5F, 0x39, 0x5F, 0xF3])
    return pre + runtime
