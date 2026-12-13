#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Core from Th0rgal, pq-ratchets PR #615 (5828aadb), MIT elected.
# Dual-entry relocation & parameterized Z3 wrapper proof design: @using-system
# (commit 533f731, MIT), integrating the MIT SHAKE256 sponge wrapper from
# @MuncleUscles (ETHDILITHIUM PR #44, 92db3e48) with tightened scratch layout
# ([864, 1056) directly above the [0, 864) diagonal core).
# - Descends from ZKNoxHQ/ETHFALCON pythonref/gen_keccak_helper.py (Q-form
#   replicated-lane helper and dual raw-permutation / SHAKE256 calldata
#   interface, MIT).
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
"""Keccak-f[1600] using stride-two diagonal words.

Derived from banse PR 524 and MuncleUscles PR 322. Row order is
3,2,4,0 with row 1 in overlapping windows. Each round decreases
the common rotation by six. Four replicated products each supply
two lanes with one store. Read W4 before W1 overwrites its prefix.
"""
import json
import sys

M64 = (1 << 64) - 1
W256 = (1 << 256) - 1
M02 = M64 | (M64 << 128)
REP = 1 + (1 << 64) + (1 << 128) + (1 << 192)
PAIR = 1 + (1 << 64)
RC = (
    0x1, 0x8082, 0x800000000000808A, 0x8000000080008000,
    0x808B, 0x80000001, 0x8000000080008081, 0x8000000000008009,
    0x8A, 0x88, 0x80008009, 0x8000000A,
    0x8000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008,
)
ZERO_WORDS = (*range(88, 280, 32), *range(504, 792, 32))
rows = (3, 2, 4, 0)

class CoreEmitter:
    def __init__(self):
        self.code = bytearray()
        self.h = self.top = 0

    @property
    def msize(self):
        return (self.top + 31) // 32 * 32

    def op(self, opcode, delta):
        self.code.append(opcode)
        self.h += delta
        assert 0 <= self.h <= 1024

    @property
    def pc(self):
        return len(self.code)

    def dup(self, depth):
        assert 1 <= depth <= min(self.h, 16)
        self.op(0x7f + depth, 1)

    def copy(self, slot): self.dup(self.h - slot)

    def swap(self, depth):
        assert 1 <= depth <= min(self.h - 1, 16)
        self.op(0x8f + depth, 0)

    def load(self, a):
        self.push(a); self.op(0x51, 0)
        self.top = max(self.top, a + 32)

    def store(self, a):
        self.push(a); self.op(0x52, -2)
        self.top = max(self.top, a + 32)

    dup_abs = copy
    mload_at = load
    mstore_at = store

    def xor(self): self.op(0x18, -1)
    def and_(self): self.op(0x16, -1)
    def or_(self): self.op(0x17, -1)
    def inv(self): self.op(0x19, 0)

    def shl(self, n):
        if n == 1: self.dup(1); self.op(0x01, -1)
        elif n: self.push(n); self.op(0x1b, -1)

    def shr(self, n):
        if n: self.push(n); self.op(0x1c, -1)

    def mul(self, k):
        assert 0 < k.bit_count() <= 2
        self.push(k); self.op(0x02, -1)

    def label(self, name):
        self.labels[name] = len(self.code)
        self.op(0x5B, 0)

    def push_label(self, name):
        self.code.append(0x61)
        self.fixups.append((len(self.code), name))
        self.code += b"\x00\x00"
        self.h += 1

    def jump(self, name):
        self.push_label(name)
        self.op(0x56, -1)

    def jumpi(self, name):
        self.push_label(name)
        self.op(0x57, -2)

    def patch(self):
        for pos, name in self.fixups:
            off = self.labels[name]
            assert self.code[off] == 0x5B
            self.code[pos] = off >> 8
            self.code[pos + 1] = off & 0xFF


def clean_mem_spec():
    return [
        {"off": 32 * i, "word": {"sublanes": [{"lane": i}, "zero", "zero", "zero"]}}
        for i in range(25)
    ]


def cut(e, stack, mem, stage=True):
    c = {'pc':len(e.code), 'msize':e.msize, 'stack':stack, 'mem':mem}
    if stage: c['rounds'] = 1
    return c

def packed(order,rotation):
    lanes = {chr(97+column):[(column+2*slot)%5+5*row for slot,row in enumerate(rows)]
             for column in range(5)}
    lanes.update(f=[5+(2+2*slot)%5 for slot in range(4)],g=[5+(4+2*slot)%5 for slot in range(4)])
    return [dict(sublanes=[dict(lane=index,rotl=rotation) for index in reversed(lanes[key])]) for key in order]

def entry(e):
    # The final overlapping load at 784 extends 16 bytes past the state.
    e.push(0)
    e.store(800)
    e.load(640)
    e.load(384)
    e.load(784)
    e.or_()
    e.load(320)
    e.load(352)
    e.load(752)
    e.or_()
    e.load(512)
    e.load(112)
    e.or_()
    e.load(160)
    e.load(0)
    e.load(480)
    e.load(704)
    e.load(304)
    e.or_()
    e.load(224)
    e.load(464)
    e.or_()
    e.load(192)
    e.load(592)
    e.or_()
    e.load(672)
    e.load(432)
    e.or_()
    e.load(272)
    e.load(32)
    e.or_()
    e.load(544)
    e.load(144)
    e.or_()
    e.load(64)
    e.load(624)
    e.or_()
    # All input lanes are now on the stack. Restore the two zero regions
    # required by every round, including on repeated sponge calls. Copying
    # from the end of calldata yields zeros for either entry point.
    for start, length in ((88, 192), (504, 288)):
        e.push(length)
        e.op(0x36, 1)
        e.push(start)
        e.op(0x37, -3)
    e.copy(3)
    e.copy(4)
    e.xor()
    e.copy(10)
    e.xor()
    e.copy(11)
    e.xor()
    e.copy(12)
    e.xor()
    e.copy(0)
    e.copy(2)
    e.xor()
    e.copy(5)
    e.xor()
    e.copy(6)
    e.xor()
    e.copy(7)
    e.xor()
    e.copy(1)
    e.copy(8)
    e.xor()
    e.copy(9)
    e.xor()
    e.copy(13)
    e.xor()
    e.copy(14)
    e.xor()
    e.dup(1)
    e.shl(128)
    e.dup(3)
    e.or_()
    e.dup(2)
    e.mul(PAIR << 1)
    e.shr(64)
    e.xor()
    e.push(M02)
    e.and_()
    e.swap(1)
    e.shl(64)
    e.dup(4)
    e.mul(PAIR << 129)
    e.xor()
    e.shr(192)
    e.swap(15)
    e.dup(2)
    e.xor()
    e.mul(PAIR << 2)
    e.dup(1)
    e.shl(146)
    e.store(392)
    e.store(448)
    e.swap(12)
    e.copy(3)
    e.xor()
    e.mul(PAIR << 174)
    e.store(336)
    e.shl(128)
    e.dup(2)
    e.shr(128)
    e.or_()
    e.mul(PAIR << 1)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.xor()
    e.swap(15)
    e.copy(3)
    e.xor()
    e.mul(PAIR << 156)
    e.store(400)
    e.copy(0)
    e.xor()
    e.mul(PAIR << 18)
    e.dup(1)
    e.store(344)
    e.shl(118)
    e.store(352)
    e.copy(0)
    e.xor()
    e.mul(PAIR << 37)
    e.dup(1)
    e.store(280)
    e.shl(116)
    e.store(800)
    e.copy(5)
    e.xor()
    e.mul(PAIR << 1)
    e.dup(1)
    e.store(408)
    e.shl(138)
    e.store(808)
    e.copy(5)
    e.xor()
    e.mul(PAIR << 35)
    e.dup(1)
    e.store(288)
    e.shl(105)
    e.store(296)
    e.copy(5)
    e.xor()
    e.mul(PAIR << 31)
    e.dup(1)
    e.shl(151)
    e.store(304)
    e.store(416)
    e.copy(0)
    e.xor()
    e.mul(PAIR << 49)
    e.dup(1)
    e.shl(95)
    e.store(456)
    e.store(816)
    e.copy(0)
    e.xor()
    e.mul(PAIR << 30)
    e.dup(1)
    e.shl(105)
    e.store(0)
    e.store(8)
    e.copy(3)
    e.xor()
    e.mul(PAIR << 179)
    e.store(464)
    e.copy(3)
    e.xor()
    e.mul(PAIR << 138)
    e.store(472)
    e.xor()
    e.mul(PAIR << 38)
    e.dup(1)
    e.shl(145)
    e.store(16)
    e.store(24)
    e.xor()
    e.mul(PAIR << 141)
    e.store(32)
    e.xor()
    e.mul(PAIR << 24)
    e.dup(1)
    e.shl(157)
    e.store(360)
    e.store(824)
    e.load(448)
    e.load(280)
    e.load(0)
    e.dup(1)
    e.dup(1)
    e.store(40)
    e.load(24)
    e.inv()
    e.load(8)
    e.and_()
    e.xor()
    e.swap(1)
    e.load(16)
    e.inv()
    e.and_()
    e.load(32)
    e.xor()
    e.load(336)
    e.inv()
    e.dup(5)
    e.dup(5)
    e.dup(3)
    e.or_()
    e.xor()
    e.push(115792089237316195423570985008687907853269984665640564039457584007913129638911)
    e.xor()
    e.load(800)
    e.dup(7)
    e.inv()
    e.load(392)
    e.dup(3)
    e.inv()
    e.dup(2)
    e.dup(2)
    e.or_()
    e.dup(10)
    e.dup(8)
    e.dup(5)
    e.and_()
    e.xor()
    e.swap(7)
    e.xor()
    e.swap(10)
    e.and_()
    e.xor()
    e.swap(7)
    e.and_()
    e.xor()

def diagonal(e,rc):
    e.copy(1)
    e.store(832)
    e.copy(3)
    e.store(792)
    e.copy(5)
    e.copy(2)
    e.xor()
    e.store(800)
    e.copy(0)
    e.load(808)
    e.xor()
    e.store(808)
    e.copy(6)
    e.load(816)
    e.xor()
    e.store(816)
    e.copy(4)
    e.load(824)
    e.xor()
    e.store(824)
    e.load(792)
    e.load(832)
    e.xor()
    e.dup(1)
    e.store(792)
    e.load(768)
    e.mul(PAIR << 129)
    e.load(824)
    e.xor()
    e.store(32)
    e.load(800)
    e.shl(1)
    e.load(800)
    e.shr(63)
    e.dup(2)
    e.xor()
    e.push(REP)
    e.and_()
    e.xor()
    e.xor()
    e.dup(1)
    e.store(0)
    e.dup(1)
    e.store(40)
    e.xor()
    e.swap(1)
    e.load(24)
    e.xor()
    e.dup(1)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 4)
    e.dup(1)
    e.store(280)
    e.swap(7)
    e.load(32)
    e.xor()
    e.dup(1)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 39)
    e.dup(1)
    e.shl(101)
    e.store(288)
    e.swap(5)
    e.load(16)
    e.xor()
    e.dup(1)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 14)
    e.dup(1)
    e.shl(163)
    e.store(296)
    e.dup(5)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 15)
    e.store(304)
    e.store(333)
    e.swap(7)
    e.load(16)
    e.xor()
    e.dup(1)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 33)
    e.swap(6)
    e.store(341)
    e.dup(6)
    e.shl(117)
    e.store(349)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 9)
    e.swap(3)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 61)
    e.store(357)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 19)
    e.dup(1)
    e.store(376)
    e.dup(3)
    e.shl(179)
    e.store(384)
    e.swap(5)
    e.load(24)
    e.xor()
    e.push(M02)
    e.and_()
    e.mul(PAIR << 38)
    e.store(392)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 2)
    e.store(415)
    e.store(800)
    e.load(8)
    e.xor()
    e.dup(1)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 37)
    e.dup(1)
    e.shl(150)
    e.store(808)
    e.swap(4)
    e.store(445)
    e.shr(64)
    e.push(M02)
    e.and_()
    e.mul(PAIR << 35)
    e.dup(1)
    e.store(453)
    e.swap(4)
    e.shl(182)
    e.store(461)
    e.store(816)
    e.load(437)
    e.swap(3)
    e.shl(101)
    e.store(824)
    e.shl(165)
    e.store(423)
    e.store(431)
    e.load(368)
    e.load(325)
    e.dup(1)
    e.dup(1)
    e.store(365)
    e.load(349)
    e.inv()
    e.load(333)
    e.and_()
    e.xor()
    e.swap(1)
    e.load(341)
    e.inv()
    e.and_()
    e.load(357)
    e.xor()
    e.load(407)
    e.inv()
    e.dup(5)
    e.dup(5)
    e.dup(3)
    e.or_()
    e.xor()
    e.push(rc ^ W256)
    e.xor()
    e.load(800)
    e.dup(7)
    e.inv()
    e.load(280)
    e.dup(3)
    e.inv()
    e.dup(2)
    e.dup(2)
    e.or_()
    e.dup(10)
    e.dup(8)
    e.dup(5)
    e.and_()
    e.xor()
    e.swap(7)
    e.xor()
    e.swap(10)
    e.and_()
    e.xor()
    e.swap(7)
    e.and_()
    e.xor()

def finish(e,cuts):
    e.copy(6)
    e.store(128)
    e.copy(6)
    e.push(6277101735386680763495507056286727952638980837032266301440)
    e.and_()
    e.store(336)
    e.copy(6)
    e.store(600)
    e.push(340282366920938463444927863358058659840)
    e.and_()
    e.store(712)
    e.copy(5)
    e.push(M64)
    e.and_()
    e.store(0)
    e.copy(5)
    e.push(6277101735386680763495507056286727952638980837032266301440)
    e.and_()
    e.store(368)
    e.copy(5)
    e.shr(192)
    e.store(608)
    e.copy(4)
    e.store(776)
    e.push(340282366920938463444927863358058659840)
    e.and_()
    e.shl(128)
    e.store(760)
    e.copy(4)
    e.push(M64)
    e.and_()
    e.store(32)
    e.copy(4)
    e.push(6277101735386680763495507056286727952638980837032266301440)
    e.and_()
    e.store(400)
    e.shr(192)
    e.store(480)
    e.copy(2)
    e.store(208)
    e.copy(3)
    e.shr(192)
    e.store(224)
    e.shl(192)
    e.store(280)
    e.copy(2)
    e.shl(192)
    e.store(184)
    e.push(115792089237316195417293883273301227089434195242432897623355228563449095127040)
    e.and_()
    e.store(312)
    e.copy(1)
    e.shl(192)
    e.store(120)
    e.copy(1)
    e.push(6277101735386680763495507056286727952638980837032266301440)
    e.and_()
    e.store(464)
    e.copy(0)
    e.store(536)
    e.copy(1)
    e.shr(192)
    e.store(544)
    e.push(340282366920938463444927863358058659840)
    e.and_()
    e.store(680)
    e.copy(0)
    e.push(M64)
    e.and_()
    e.store(64)
    e.copy(0)
    e.push(6277101735386680763495507056286727952638980837032266301440)
    e.and_()
    e.store(432)
    e.push(340282366920938463444927863358058659840)
    e.and_()
    e.store(648)
    cuts.append(cut(e, ['any'] * e.h, clean_mem_spec(), False))


K8 = 0xFF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00
K16 = 0xFFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000
K32 = 0xFFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000
SCR = 0x360       # 160-byte SHAKE256 rate block buffer in [864, 1024), disjoint from [0, 864)
OFF_SLOT = 0x400  # current calldata offset for batched SHAKE256 in [1024, 1056)

def emit_grev(e, k8_idx, k16_idx, k32_idx):
    """Reverse byte order within each of the four 64-bit lanes of top-of-stack."""
    for k_idx, s in ((k8_idx, 8), (k16_idx, 16), (k32_idx, 32)):
        e.dup(1)
        e.dup_abs(k_idx)
        e.op(0x16, -1)
        e.dup(1)
        e.push(s)
        e.op(0x1C, -1)
        e.swap(2)
        e.op(0x18, -1)
        e.push(s)
        e.op(0x1B, -1)
        e.op(0x17, -1)


class Emitter(CoreEmitter):
    def __init__(self):
        CoreEmitter.__init__(self)
        self.labels = {}
        self.fixups = []

    def push(self, value):
        # The dual entry does not imply CALLDATASIZE == 800. PC and MSIZE
        # shortcuts are intentionally disabled so all core constants are literal.
        size = (value.bit_length() + 7) // 8
        self.op(0x5F + size, 1)
        self.code += value.to_bytes(size, "big")


def build():
    e = Emitter()
    cuts = []
    # Dispatch: calldatasize == 800 -> raw 25-lane Keccak-f[1600], 801 -> replicated, otherwise SHAKE256
    e.op(0x36, 1)
    e.push(800)
    e.op(0x03, -1)
    e.jumpi("NONRAW")
    # Raw 800-byte entry: copy the 25 clean lanes to memory words 0..24 (calldatasize == 800 here)
    e.op(0x36, 1)
    e.push(0)
    e.push(0)
    e.op(0x37, -3)
    # Give raw and sponge paths the same memory size at the shared cut.
    e.push(0)
    e.mstore_at(OFF_SLOT)
    e.label("BODY")
    e.top = OFF_SLOT + 32
    cuts.append(cut(e, [], clean_mem_spec()))
    entry(e)
    for iteration in range(1, 24):
        zero = [dict(off=off, word=dict(const='0x0')) for off in ZERO_WORDS]
        cuts.append(cut(e, packed('bcgfaed', (24 - iteration) * 6 % 64), zero))
        shift = (23 - iteration) * 6 % 64
        value = RC[iteration]
        diagonal(e, ((value << shift) | (value >> (64 - shift))) & M64)
    finish(e, cuts)
    dead = e.h
    # Exit dispatch: calldatasize == 800 returns [0, 800) directly; 801 re-replicates, else continue sponge
    e.op(0x36, 1)
    e.push(800)
    e.op(0x03, -1)
    e.jumpi("NONRAW_OUT")
    e.op(0x36, 1)  # calldatasize == 800 here
    e.push(0)
    e.op(0xF3, -2)

    # ETHFALCON compatibility. 801 bytes: each i-th word contains
    # four identical copies of lane i. Ignore the final byte.
    e.h = 0
    e.label("NONRAW")
    e.op(0x36, 1)
    e.push(801)
    e.op(0x03, -1)
    e.jumpi("SPONGE")
    e.push(M64)
    for k in range(25):
        e.push(32 * k)
        e.op(0x35, 0)
        e.dup(2)
        e.and_()
        e.mstore_at(32 * k)
    e.op(0x50, -1)
    e.push(0)
    e.mstore_at(OFF_SLOT)
    e.jump("BODY")

    e.h = dead
    e.label("NONRAW_OUT")
    e.op(0x36, 1)
    e.push(801)
    e.op(0x03, -1)
    e.jumpi("SPONGE_CONT")
    e.push(REP)
    for k in range(25):
        e.mload_at(32 * k)
        e.dup(2)
        e.op(0x02, -1)
        e.mstore_at(32 * k)
    e.push(800)
    e.push(0)
    e.op(0xf3, -2)

    # ---- Batched SHAKE256(calldata) -> first 136 squeezed bytes ----
    e.h = 0
    e.label("SPONGE")
    e.push(0)
    e.mstore_at(OFF_SLOT)
    e.label("LOOP")
    e.mload_at(OFF_SLOT)
    e.push(136)
    e.dup(2)
    e.push(SCR)
    e.op(0x37, -3)             # CALLDATACOPY(SCR, off, 136), zero-filled past calldatasize
    e.op(0x36, 1)
    e.op(0x03, -1)             # rem = calldatasize - off
    e.dup(1)
    e.push(136)
    e.op(0x11, -1)             # 136 > rem
    e.op(0x15, 0)              # rem >= 136
    e.jumpi("FULL_BLK")
    # Final block (0 <= rem <= 135): FIPS 202 SHAKE domain 0x1f at rem, ^= 0x80 at byte 135
    e.push(0x1F)
    e.swap(1)
    e.push(SCR)
    e.op(0x01, -1)
    e.op(0x53, -2)
    e.mload_at(SCR + 104)
    e.push(0x80)
    e.op(0x18, -1)
    e.mstore_at(SCR + 104)
    e.jump("ABSORB")

    e.h = 1
    e.label("FULL_BLK")
    e.op(0x50, -1)

    e.label("ABSORB")
    assert e.h == 0
    e.push(M64)
    e.push(K8)
    e.push(K16)
    e.push(K32)
    for k in range(4):
        e.mload_at(SCR + 32 * k)
        emit_grev(e, 1, 2, 3)
        for m in range(3):
            e.dup(1)
            e.push(192 - 64 * m)
            e.op(0x1C, -1)
            if m > 0:
                e.dup_abs(0)
                e.op(0x16, -1)
            e.mload_at(32 * (4 * k + m))
            e.op(0x18, -1)
            e.mstore_at(32 * (4 * k + m))
        e.dup_abs(0)
        e.op(0x16, -1)
        e.mload_at(32 * (4 * k + 3))
        e.op(0x18, -1)
        e.mstore_at(32 * (4 * k + 3))
    e.mload_at(SCR + 128)
    emit_grev(e, 1, 2, 3)
    e.push(192)
    e.op(0x1C, -1)
    e.mload_at(32 * 16)
    e.op(0x18, -1)
    e.mstore_at(32 * 16)
    for _ in range(4):
        e.op(0x50, -1)
    assert e.h == 0
    e.jump("BODY")

    e.h = dead
    e.label("SPONGE_CONT")
    e.mload_at(OFF_SLOT)
    e.dup(1)
    e.op(0x36, 1)
    e.op(0x03, -1)
    e.push(136)
    e.op(0x11, -1)
    e.jumpi("SQUEEZE")
    e.push(136)
    e.op(0x01, -1)
    e.mstore_at(OFF_SLOT)
    for _ in range(dead):
        e.op(0x50, -1)
    assert e.h == 0
    e.jump("LOOP")

    e.h = dead + 1
    e.label("SQUEEZE")
    base = e.h
    e.push(K8)
    e.push(K16)
    e.push(K32)
    for k in range(4):
        e.mload_at(32 * (4 * k))
        e.push(192)
        e.op(0x1B, -1)
        e.mload_at(32 * (4 * k + 1))
        e.push(128)
        e.op(0x1B, -1)
        e.op(0x17, -1)
        e.mload_at(32 * (4 * k + 2))
        e.push(64)
        e.op(0x1B, -1)
        e.op(0x17, -1)
        e.mload_at(32 * (4 * k + 3))
        e.op(0x17, -1)
        emit_grev(e, base, base + 1, base + 2)
        e.mstore_at(SCR + 32 * k)
    e.mload_at(32 * 16)
    e.push(192)
    e.op(0x1B, -1)
    emit_grev(e, base, base + 1, base + 2)
    e.mstore_at(SCR + 128)
    e.push(136)
    e.push(SCR)
    e.op(0xF3, -2)

    e.patch()
    return bytes(e.code), cuts, e.labels


if __name__ == "__main__":
    code, cuts, labels = build()
    if sys.argv[1:] == ["--cuts"]:
        print(json.dumps(cuts, indent=2))
    elif sys.argv[1:] == ["--labels"]:
        print(json.dumps(labels, indent=2))
    else:
        sys.stdout.write(code.hex())
