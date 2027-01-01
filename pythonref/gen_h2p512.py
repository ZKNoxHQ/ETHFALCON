#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# gen_h2p512.py -- emits the Falcon hash-to-point kernel (test/h2p512.hex): SHAKE256
# absorption of salt || message, then the rejection sampling of the n = 512 candidates,
# inside one stateless EVM program. Its calldata is the hashed string; it returns the
# 512 accepted 16-bit candidates (each below 5q = 61445, not reduced), 1,024 bytes, as
# 32 words in the compact convention of the verifier (coefficient 16c + i in field i of
# word c, word c at offset 992 - 32c of the return data: the stream is laid backwards).
#
#   python3 pythonref/gen_h2p512.py > test/h2p512.hex
#   python3 pythonref/check_falcon512_kernel.py
#
# Keccak-f[1600] core, sponge and packing (Packed, load_grev, read_grev, swap_halves,
# pack_sponge, fresh, middle_chi, inner, and the absorption paths of build) are taken
# unchanged from ZKNoxHQ/ETHDILITHIUM, branch mldsa-verity, pythonref/gen_f1600_65.py at
# 742604e (V23), itself adapted from evgk, pq-ratchets PR #943, revision
# 4cbbf925e33218d49451dcee0a054873360b7002 (MIT elected), with thanks to banse for PR #652
# and the preceding work referenced there. The emitter classes come from
# gen_keccak_diagonal.py (same base as ETHDILITHIUM gen_f1600_170.py).
# This file is pythonref/gen_h2p1024.py of the branch falcon1024-verity with n = 512.
# What is specific to both: the squeeze handler SQ (lane dump in descending order,
# candidates least significant first, rejection, backward stream) and the loop on blocks.
#
# MIT License
#
# Copyright (c) 2018 Thomas Prest
# Copyright (c) 2026 ZKNox & pq-ratchets contributors (@evgk, @playfaculty, @using-system, @riudor, @kirilaa, @instasamer, @akwayi20)
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
"""Falcon-512 hash-to-point kernel.

Each permutation retains seven packed state words on the EVM stack. The sponge
stores every 64-bit lane rotated by 32 bits (see ETHDILITHIUM gen_f1600_65.py).
After each permutation the seventeen rate lanes are written to memory in
descending order, so that a 32-byte load holds sixteen candidates with the
first one in the least significant field. Rejected candidates are dropped
field by field and the accepted ones are appended to a stream laid backwards.
The kernel permutes again only when the 68 candidates of a block are consumed
and fewer than 512 have been accepted: the number of permutations is the
one of the definition.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_keccak_diagonal import (  # noqa: E402
    Emitter as Base, K8, K16, K32, M02, M64, PAIR, RC, REP,
    W256, packed,
)

# ---------------------------------------------------------------------------
# From ETHDILITHIUM gen_f1600_65.py (742604e), unchanged.
# ---------------------------------------------------------------------------
def load_grev(e, addr):
    # Read each 16-bit pair with its upper and lower bytes exchanged.
    # The unaligned reads extend one byte past each end of the word.
    # Both external bytes are masked, even if a neighbour was overwritten.
    # Select bytes from the two windows using their masked difference,
    # leaving a stack slot for a repeated rho multiplier.
    e.load(addr - 1)
    e.push(K8)
    e.dup(2)
    e.load(addr + 1)
    e.xor()
    e.and_()
    e.xor()
    swap_halves(e)


def read_grev(e, offset):
    # For complete fixed length blocks, read both shifted windows
    # directly from calldata. The byte outside either end is masked.
    if offset == 0:
        e.push(0)
        e.op(0x35, 0)
        e.shr(8)
    else:
        e.push(offset - 1)
        e.op(0x35, 0)
    e.push(K8)
    e.dup(2)
    e.push(offset + 1)
    e.op(0x35, 0)
    e.xor()
    e.and_()
    e.xor()
    swap_halves(e)


def swap_halves(e):
    # Duplicate each 16-bit difference into its adjacent half using
    # a multiplication with disjoint copies, then apply both with XOR.
    e.dup(1)
    e.dup(1)
    e.shr(16)
    e.xor()
    e.push(W256 ^ K16)
    e.and_()
    e.mul(0x10001)
    e.xor()


class Packed(Base):
    """Cache repeated constants below the state, relative to its stack base."""
    base = 0
    values = (PAIR << 2, M64 << 128, K8, REP, W256 ^ K16,
              M64 << 192, REP ^ W256, W256 ^ (PAIR << 129), M02)

    def initialize(self):
        self.base = 0
        for v in self.values:
            self.push(v)
        self.base = len(self.values)

    def push(self, v):
        if self.base and v in self.values and self.h - self.values.index(v) <= 16:
            self.dup(self.h - self.values.index(v))
        else:
            super().push(v)

    def copy(self, slot):
        self.dup(self.h - slot - self.base)



# Absorb starts above the sentinel at [64,72). Squeeze may overwrite
# that sentinel after the last round. The loop offset lives at [288,320).
SCR = 80
OFF_SLOT = 288
order = 'geadcfb'
perm = [list(reversed([d['lane'] for d in x['sublanes']])) for x in packed(order, 0)]

def pack_sponge(e, n=17, start=0):
    # Offset partial windows by one lane. The three suffixes handle
    # [7,13), [3,7) and [0,3) on disjoint words. The last window starts
    # at byte 72 and leaves the theta sentinel at [64,72) intact.
    pad = 0 if n == 17 else 1
    assert (start + pad) % 4 == 0 or start == 0
    if n < 17:
        for k in range((start + pad) // 4, (n + pad + 3) // 4):
            addr = SCR + 32*k - 8
            load_grev(e, addr)
            e.store(addr)
    else:
        # Keep the last reversed lane on the stack. Window 8 must
        # precede windows 0 and 4, which absorb lanes 11 and 10.
        load_grev(e, SCR + 128)
        e.push(M64 << 192)
        e.and_()
        e.xor()
        for addr in (SCR + 64, SCR + 96):
            load_grev(e, addr)
            e.store(addr)
    if n < 17 and not start:
        # The final partial window sets the terminal bit in lane 16.
        e.push(1)
        e.shl(223)
        e.xor()
    # The G word uses only the low and third lanes. The other
    # row-1 lanes live in F. Skip swaps on untouched stack words.
    # C,D,A,E emerge in one cycle. The first update on full blocks
    # must cover lanes 0 and 4 before their windows are shared.
    order = {17: (1, 4, 3, 2, 0, 5, 6), 3: (4, 3, 2, 1, 6)}.get(n, range(7))
    state = [0, 4, 1, 2, 3, 5, 6] if n in (17, 7, 3) else list(range(7))
    for i in order:
        lanes = perm[i]
        cells = [(t, lane) for t, lane in enumerate(lanes)
                 if (i or t % 2) and start <= lane < min(n, 16)]
        if not cells and n != 3:
            continue
        j = state.index(i)
        if j != 6:
            e.swap(6-j)
            state[-1], state[j] = state[j], state[-1]
        if n == 17 and i in (1, 3):
            # First use of windows 0 and 4 consumes the reversed
            # word directly. Keep a copy for later cells.
            t, lane = cells.pop()
            assert t == 3 and lane in (0, 4)
            addr = SCR + 8*lane
            load_grev(e, addr)
            e.dup(1)
            e.store(addr)
            e.shr(192)
            e.xor()
        for t, lane in cells:
            # The low cell can be taken from the high end of a
            # shifted window. SHR avoids materializing a mask.
            if t == 3:
                e.load(SCR + 8*lane)
                e.shr(192)
            else:
                e.push(M64 << (192-64*t))
                e.load(SCR + 8*(lane-t))
                e.and_()
            e.xor()
        j = j if n == 7 else i
        if j != 6:
            e.swap(6-j)
            state[-1], state[j] = state[j], state[-1]
    if n != 7:
        assert state == list(range(7))


def fresh(e, n, direct=False):
    # Build all seven words directly, without swaps or XORs into
    # a zero state. Only the low and third lanes of G are live.
    assert n in (7, 8, 12, 13, 17)
    pad = 1 if n == 7 else 0
    if direct:
        # On the 98-byte path one load supplies lanes 7 and 8 and
        # another supplies lanes 11 and 0. For the 64-byte path zero
        # gaps isolate lanes 0, 4 and 7 without shifts or masks.
        assert n in (8, 12)
        starts = (160, 72, 120) if n == 12 else (160, 104)
    for i in range((n + 3) // 4):
        addr = SCR + 32*i - 8*pad
        if direct:
            addr = starts[i]
            read_grev(e, 32*i)
        else:
            load_grev(e, addr)
        e.store(addr)
    for i, lanes in enumerate(perm):
        first = True
        for t, lane in enumerate(lanes):
            if (not i and t % 2 == 0) or lane >= n:
                continue
            if direct:
                if n == 12 and lane in (8, 0):
                    continue
                addr = starts[lane // 4] + (lane % 4)*8 - 8*t
                if n == 12 and lane == 11:
                    e.load(addr)
                    e.push(M02)
                    e.and_()
                elif (n == 12 and lane == 7) or (n == 8 and lane in (0, 4, 7)):
                    e.load(addr)
                elif t == 3:
                    e.load(addr + 24)
                    e.shr(192)
                else:
                    e.load(addr)
                    e.push(M64 << (192 - 64*t))
                    e.and_()
            elif lane == 16:
                e.load(SCR + 8*lane)
                assert not direct
            elif t == 3:
                e.load(SCR + 8*lane)
                e.shr(192)
            else:
                e.push(M64 << (192 - 64*t))
                e.load(SCR + 8*(lane - t))
                e.and_()
            if not first:
                e.or_()
            first = False
        if i == 2 and n == 12:
            # The last two message bytes and the delimiter form lane 12
            # in A. Replication by 0x10001 exposes the two middle bytes
            # in reversed order at bits 160..175.
            e.push(96)
            e.op(0x35, 0)
            e.shr(240)
            e.mul(0x10001 << 152)
            e.push(0xffff << 160)
            e.and_()
            e.push(0x1f << 176)
            e.or_()
            e.or_()
        if i == 5 and n == 8:
            # The 64-byte path puts the delimiter in lane 8 directly.
            e.push(0x1f << 32)
            e.or_()
        if n < 17 and i == 6:
            e.push(1 << 223)
            if not first:
                e.or_()
            first = False
        if first:
            e.push(0)

def middle_chi(e, a, b, edge, wrap, rc, c=72, d=0, last=False):
    # Complemented inputs allow OR to implement the five main chi terms.
    # Loading D first on the last round changes the output order from
    # G,E,A,D,C,F,B to G,C,E,A,D,F,B without any extra instructions.
    if last:
        e.load(d)
    e.load(a)
    e.load(edge[0])
    e.dup(1)
    e.store(wrap)
    e.load(edge[2])
    if not last:
        e.load(d)
    e.load(edge[4])
    e.dup(2 if last else 3)
    e.inv()
    e.dup(4 if last else 5)
    e.or_()
    e.xor()
    e.load(b)
    e.load(c)
    e.dup(6 if last else 7)
    e.dup(3)
    e.inv()
    e.dup(3)
    e.or_()
    e.xor()
    e.swap(5 if last else 6)
    e.dup(4)
    e.dup(9 if last else 6)
    e.dup(11)
    e.dup(9 if last else 10)
    e.dup(7)
    e.or_()
    e.xor()
    e.dup(1)
    # This copy of E becomes the final state. The adjacent uncorrected
    # E stays available for chi of D, before the iota adjustment.
    e.push(rc)
    e.xor()
    e.swap(10 if last else 11)
    e.or_()
    e.xor()
    e.swap(6 if last else 7)
    e.or_()
    e.shr(64)
    e.xor()
    e.swap(8)
    e.dup(5 if last else 6)
    e.or_()
    e.xor()
    e.dup(1)
    e.swap(7 if last else 4)
    e.or_()
    e.xor()


def inner(e, rc, first, last=False):
    # The C/F pair overwrites three slots of G, retaining its low lane.
    # Each successive word overlaps a shifted four-lane parity window.
    # The second correction word is stored at offset 144 in both paths.
    base = 80
    e.copy(0)
    e.store(base+128)
    e.copy(5)
    e.copy(4)
    e.xor()
    e.store(base+120)
    e.copy(1)
    e.load(base+128)
    e.xor()
    e.store(base+88)
    e.copy(6)
    e.load(base+96)
    e.xor()
    e.store(base+56)
    e.copy(3)
    e.load(base+64)
    e.xor()
    e.store(base+24)
    e.copy(2)
    e.load(base+32)
    e.xor()
    e.dup(1)
    e.store(base-8)
    # The dense correction uses C0,C2,C4,C1 and rol1(C2,C4,C1,C3).
    e.load(base)
    e.shl(1)
    e.push(REP)
    e.or_()
    e.load(base)
    e.shr(63)
    e.push(REP ^ W256)
    e.or_()
    e.xor()
    e.xor()
    e.dup(1)
    e.store(base+32)
    e.xor()
    # The high lane of the shifted window receives the fifth correction.
    # G reads only the two even lanes, so the resulting complete window
    # is also its correction. Keep it on the stack for E and G.
    e.load(base+24)
    # For x = C0, the sentinel makes the operand 2**127 + x.
    # Multiplication by 1 + (PAIR << 129) has top word rol1(x)
    # modulo 2**256. Its low 192 bits are strictly between 0 and
    # 2**192 since they are (x mod 2**63)*2**129 + 2**127 + x.
    # Negation thus complements the top word, as required by theta.
    e.load(base-32)
    e.push(W256 ^ (PAIR << 129))
    e.op(2, -1)
    e.push(M64 << 192)
    e.and_()
    e.xor()
    e.dup(1)
    e.store(base+64)
    e.dup(2)
    e.push(M02)
    e.and_()
    # Relative to the later rounds, the first rho uses sixteen extra
    # bits of rotation. When this moves the second replicated lane one
    # cell earlier, compensate by moving the memory window eight bytes.
    bias = 16 if first else 0
    off = 8 if first else 0
    e.mul(PAIR << (19+bias))
    e.swap(6)
    e.load(base+48)
    e.xor()
    e.load(base+56)
    e.dup(2)
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((37+bias)%64))
    e.swap(9)
    e.dup(4)
    e.xor()
    e.swap(5)
    e.dup(2)
    e.xor()
    e.swap(6)
    e.xor()
    e.dup(5)
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((4+bias)%64))
    e.swap(7)
    e.load(base+40)
    e.xor()
    e.dup(2)
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((33+bias)%64))
    e.swap(5)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((39+bias)%64))
    e.dup(8)
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((14+bias)%64))
    e.dup(3)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((15+bias)%64))
    e.dup(11)
    e.store(72)
    e.dup(3)
    e.shl(101)
    e.store(80)
    e.dup(2)
    e.shl(163-8*off)
    e.store(88)
    e.store(96)
    e.store(125-off)
    e.store(133-off)
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((61+bias)%64))
    e.dup(5)
    e.shl(117)
    e.store(141-off)
    e.store(149-off)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((9+bias)%64))
    e.dup(1)
    e.store(0)
    e.dup(8)
    e.store(168)
    e.shl(179-8*off)
    e.store(176)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((35+bias)%64))
    e.swap(8)
    e.xor()
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((38+bias)%64))
    e.store(184)
    e.dup(6)
    e.shl(150-8*off)
    e.store(8)
    e.store(16)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.mul(PAIR << ((2+bias)%64))
    e.store(207)
    if first:
        e.shr(192)
        e.mul(PAIR << 144)
    e.store(237-off)
    e.dup(4)
    e.store(245-off)
    e.shl(182-8*off)
    e.store(253-off)
    e.load(229-off)
    e.swap(3)
    e.shl(101)
    e.store(24)
    e.shl(165-8*off)
    e.store(215)
    e.store(223)
    middle_chi(e, 160, 199, (117-off, 125-off, 133-off, 141-off, 149-off), 157-off, rc, last=last)


# ---------------------------------------------------------------------------
# Falcon-512 hash-to-point: squeeze handler and block loop.
# ---------------------------------------------------------------------------
Q = 12289
N_OUT = 512
WP_SLOT = 320          # next store address of the stream, kept across permutations
# The 1,024 returned bytes are [STREAM, END). A block starts with at most 511
# candidates and its last group with at most 575, so the lowest store is at
# END - 32 - 2 * 575 = STREAM - 158 = 354: above both slots and the lane dump.
STREAM = 512
END = STREAM + 2 * N_OUT
A0 = 272               # rate lane k is dumped at [A0 - 8k, A0 - 8k + 8)

REP16 = W256 // 0xFFFF
M7FFF = 0x7FFF * REP16
C0FFB = 0x0FFB * REP16   # 2^16 - 5q = 4091: bit 15 of (low15 + 0x0ffb) is set iff low15 >= 0x7005
H16 = 0x8000 * REP16
LOW32 = W256 ^ K32       # the low 32 bits of each 64-bit lane

# After the last round and the return jump the stack holds B,G,C,E,A,D,F
# (F on top). Depth of each state word from the top of that frame.
DEPTH = {"F": 1, "D": 2, "A": 3, "E": 4, "C": 5, "G": 6, "B": 7}
WORDS = dict(zip("geadcfb".upper(), perm))


def lane_source(lane):
    """The word and the right shift that bring a rate lane to the low 64 bits.
    Lane 6 is read in G, whose second slot duplicates the third slot of F."""
    for name in "EABCDGF":
        lanes = WORDS[name]
        for slot, held in enumerate(lanes):
            if held != lane or (name == "G" and slot in (0, 2)):
                continue
            return name, 64 * (3 - slot)
    raise AssertionError(lane)


def dump_lanes(e):
    # Ascending lane order: each store leaves its lane in the last eight bytes
    # and writes three slots of other data below it, at the addresses of the
    # next three lanes, which the following stores overwrite. The seven state
    # words are only duplicated: the permutation resumes from them.
    frame = e.h
    # Lane 16 is the top slot of its word: its store, the last one, clears the
    # 24 bytes below it, so the fifth group reads four candidates followed by
    # twelve zero fields.
    assert lane_source(16)[1] == 192
    for lane in range(17):
        name, shift = lane_source(lane)
        e.dup(DEPTH[name])
        e.shr(shift)
        e.store(A0 - 8 * lane - 24)
        assert e.h == frame


def load_candidates(e, group):
    # Lanes 4g+3 .. 4g from the top of the word. Internally a lane holds the
    # bytes s3 s2 s1 s0 s7 s6 s5 s4 of the stream. Exchanging the bytes of
    # each pair (two unaligned loads, as in load_grev) and then the two halves
    # of each lane gives s6 s7 s4 s5 s2 s3 s0 s1: candidate j of the lane, the
    # big-endian pair (s2j, s2j+1), in field j counted from the bottom.
    addr = A0 - 24 - 32 * group
    e.load(addr - 1)
    e.push(K8)
    e.dup(2)
    e.load(addr + 1)
    e.xor()
    e.and_()
    e.xor()
    e.dup(1)
    e.dup(1)
    e.shr(32)
    e.xor()
    e.push(LOW32)
    e.and_()
    e.push((1 << 32) + 1)
    e.op(0x02, -1)
    e.xor()


def sample_group(e, group, fields):
    """[sp, L] -> [sp']: drop the rejected fields of L (candidates >= 5q), store
    the word at sp (field k of the stored word is coefficient n + k of the
    stream, n the count before the group), and move sp down by two bytes per
    accepted candidate. Fields past `fields` are zero and never rejected."""
    frame = e.h
    e.dup(1)
    e.push(M7FFF)
    e.and_()
    e.push(C0FFB)
    e.op(0x01, -1)
    e.dup(2)
    e.and_()
    e.push(H16)
    e.and_()                      # sp, L, b: bit 15 of each rejected field
    e.dup(1)
    e.jumpi(f"SLOW{group}")
    e.op(0x50, -1)                # no rejection
    e.dup(2)
    e.op(0x52, -2)
    e.push(2 * fields)
    e.swap(1)
    e.op(0x03, -1)
    assert e.h == frame - 1
    e.jump(f"NEXT{group}")
    e.h = frame + 1
    e.label(f"SLOW{group}")
    e.shr(15)                     # one flag per field, at its bit 0
    e.push(2 * fields - 1)
    e.op(0x19, 0)                 # r = -2 * fields, plus two per rejection
    e.swap(1)                     # sp, L, r, b
    e.label(f"LOOP{group}")
    e.dup(1)
    e.push(0)
    e.op(0x03, -1)
    e.dup(2)
    e.and_()                      # sp, L, r, b, f: lowest flag
    e.swap(1)
    e.dup(2)
    e.xor()
    e.shr(16)                     # sp, L, r, f, b'
    e.swap(3)                     # sp, b', r, f, L
    e.dup(1)
    e.shr(16)                     # sp, b', r, f, L, u
    e.swap(2)                     # sp, b', r, u, L, f
    e.push(1)
    e.swap(1)
    e.op(0x03, -1)                # sp, b', r, u, L, m: the fields below the rejected one
    e.swap(1)
    e.dup(3)
    e.xor()                       # sp, b', r, u, m, L ^ u
    e.and_()
    e.xor()                       # sp, b', r, L'
    e.swap(2)                     # sp, L', r, b'
    e.swap(1)
    e.push(2)
    e.op(0x01, -1)
    e.swap(1)                     # sp, L', r + 2, b'
    e.dup(1)
    e.jumpi(f"LOOP{group}")
    e.op(0x50, -1)
    e.swap(1)                     # sp, r, L'
    e.dup(3)
    e.op(0x52, -2)
    e.op(0x01, -1)                # sp + r
    assert e.h == frame - 1
    e.label(f"NEXT{group}")


def build():
    e = Packed()
    e.initialize()
    # One slot below the seven state words holds the return label.
    e.base += 1
    # The unaligned theta load at 48 sees the sentinel as bit 127.
    # The rho store at 24 ends at 56 with its low 101 bits clear.
    # No other round or absorb write reaches [48,72), and the squeeze
    # handler below works in [119, 281).
    e.push(0x80)
    e.push(64)
    e.op(0x53, -2)
    e.push(END - 32)
    e.store(WP_SLOT)
    # Single-block inputs with room for the delimiter in the first
    # thirteen lanes start from the zero state.
    e.push(104)
    e.op(0x36, 1)
    e.op(0x10, -1)
    e.jumpi("FRESH")
    e.push(136)
    e.op(0x36, 1)
    e.op(0x10, -1)
    e.jumpi("MEDIUM")
    e.push_label("CONTINUE")
    e.push(136)
    e.store(OFF_SLOT)
    e.jump("COPY_FIRST")
    e.h = e.base - 1
    e.label("MEDIUM")
    e.push_label("SQ")
    # At lengths 104..135 the delimiter and final bit fit in the
    # last rate window. They may occupy the same byte.
    e.op(0x36, 1)
    e.push(0)
    e.push(SCR)
    e.op(0x37, -3)
    e.push(0x1F)
    e.op(0x36, 1)
    e.push(SCR)
    e.op(0x01, -1)
    e.op(0x53, -2)
    e.load(SCR + 104)
    e.push(0x80)
    e.xor()
    e.store(SCR + 104)
    e.jump("FIRST_FULL")
    e.h = e.base + 6
    e.label("CONTINUE")
    e.push_label("CONTINUE")
    e.swap(7)
    e.load(OFF_SLOT)
    e.push(136)
    e.dup(2)
    e.push(SCR)
    e.op(0x37, -3)
    # Retain this offset so a partial block can compute its length
    # directly. Full blocks advance it after checking the boundary.
    e.dup(1)
    e.push(136)
    e.op(0x01, -1)
    e.op(0x36, 1)
    e.op(0x10, -1)
    e.jumpi("SHORT")
    e.push(136)
    e.op(0x01, -1)
    e.store(OFF_SLOT)
    e.label("FULL")
    pack_sponge(e)
    # Start with effective rotation +10, then use -6 for each later
    # round. The round constants carry the same rotation as the state.
    e.label('R0')
    for iteration, value in enumerate(RC):
        shift = ((23 - iteration) * 6 + 32) % 64
        rc = ((value << shift) | (value >> (64 - shift))) & M64
        inner(e, rc, iteration == 0, iteration == 23)
    assert e.h == e.base + 7
    # Each call stacks a constant return label just below the seven
    # state words. SWAP7 and JUMP consume it.
    e.swap(7)
    e.op(0x56, -1)

    e.h = e.base + 6
    e.label("SQ")
    dump_lanes(e)
    e.load(WP_SLOT)
    for group in range(5):
        load_candidates(e, group)
        sample_group(e, group, 16 if group < 4 else 4)
    # sp is the store address of the next group: END - 32 - 2n after n
    # accepted candidates. Another block is needed while n < 512.
    e.dup(1)
    e.push(END - 32 - 2 * N_OUT)
    e.op(0x10, -1)
    e.jumpi("MORE")
    e.push(2 * N_OUT)
    e.push(STREAM)
    e.op(0xF3, -2)
    e.h = e.base + 7
    e.label("MORE")
    e.store(WP_SLOT)
    e.push_label("SQ")
    e.swap(7)
    # The last round leaves G,C,E,A,D,F,B: rotate C,E,A,D back in order.
    for depth in (5, 2, 3, 4, 5):
        e.swap(depth)
    e.jump("R0")

    e.h = e.base + 8
    e.label("SHORT")
    # Remaining length = calldatasize - current offset.
    e.op(0x36, 1)
    e.op(0x03, -1)
    # Replace CONTINUE by SQ for the last, partial block.
    e.swap(8)
    e.op(0x50, -1)
    e.push_label("SQ")
    e.swap(8)
    e.push(0x1F)
    e.dup(2)
    e.push(SCR)
    e.op(0x01, -1)
    e.op(0x53, -2)
    # Finish tiny tails directly. Longer tails append lanes 7..12
    # only when needed, sharing that suffix with the fresh-state path.
    e.dup(1)
    e.push(24)
    e.op(0x11, -1)
    e.jumpi("LAST3")
    e.push(104)
    e.op(0x11, -1)
    e.jumpi("PACK7")
    e.load(SCR + 104)
    e.push(0x80)
    e.xor()
    e.store(SCR + 104)
    e.jump("FULL")
    e.h = e.base + 8
    e.label("LAST3")
    e.jumpi("PACK3")
    # Rotate C,D,A,E back in order while applying the padding.
    for depth in (5, 2, 3, 4):
        e.swap(depth)
    e.push(0x1f << 32)
    e.xor()
    e.swap(5)
    e.push(1)
    e.shl(223)
    e.xor()
    e.jump("R0")
    e.label("PACK7")
    pack_sponge(e, 7, 3)
    e.label("PACK3")
    pack_sponge(e, 3, 0)
    e.push(56)
    e.push(136)
    e.op(0x36, 1)
    e.op(0x06, -1)
    e.op(0x10, -1)
    e.jumpi("R0")
    e.jump("PACK13")
    e.h = e.base - 1
    e.label("FRESH")
    e.push_label("SQ")
    # Fresh memory is zero above the sentinel, including the rest of
    # the partial rate block. OFF_SLOT is already zero.
    e.op(0x36, 1)
    e.push(0)
    e.push(SCR)
    e.op(0x37, -3)
    e.push(0x1F)
    e.op(0x36, 1)
    e.push(SCR)
    e.op(0x01, -1)
    e.op(0x53, -2)
    e.push(56)
    e.op(0x36, 1)
    e.op(0x10, -1)
    e.jumpi("FRESH7")
    fresh(e, 13)
    e.jump("R0")
    e.h = e.base
    e.label("FRESH7")
    fresh(e, 7)
    e.jump("R0")
    e.label("PACK13")
    pack_sponge(e, 13, 7)
    e.jump('R0')
    e.h = e.base
    e.label("COPY_FIRST")
    e.push(136)
    e.push(0)
    e.push(SCR)
    e.op(0x37, -3)
    e.label("FIRST_FULL")
    fresh(e, 17)
    e.jump("R0")
    e.patch()
    return bytes(e.code), e.labels


if __name__ == "__main__":
    if sys.argv[1:]:
        raise SystemExit("usage: gen_h2p512.py")
    sys.stdout.write(build()[0].hex())
