# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
"""Assembler and sponge entry of the hinted SHAKE256 helpers: the parts of
bench/key-specific/hinted/helper.py of ZKNoxHQ/ETHDILITHIUM that do not depend
on ML-DSA (interleaved states, hint words, first pass, long inputs)."""
from asm import Asm
from lanes import FULL, MASK, ONES, compress, gather, scatter, spread, weave

# Opcodes and their stack effect (pops, pushes).
EFFECT = dict(ADD=(0x01, 2, 1), MUL=(0x02, 2, 1), SUB=(0x03, 2, 1), LT=(0x10, 2, 1), GT=(0x11, 2, 1), EQ=(0x14, 2, 1), ISZERO=(0x15, 1, 1),
              AND=(0x16, 2, 1), OR=(0x17, 2, 1), XOR=(0x18, 2, 1), BYTE=(0x1A, 2, 1), SHL=(0x1B, 2, 1), SHR=(0x1C, 2, 1), NOT=(0x19, 1, 1),
              ADDRESS=(0x30, 0, 1), CALLDATALOAD=(0x35, 1, 1), CALLDATASIZE=(0x36, 0, 1), CALLDATACOPY=(0x37, 3, 0),
              POP=(0x50, 1, 0), MLOAD=(0x51, 1, 1), MSTORE=(0x52, 2, 0), MSTORE8=(0x53, 2, 0), JUMP=(0x56, 1, 0),
              JUMPI=(0x57, 2, 0), GAS=(0x5A, 0, 1), MCOPY=(0x5E, 3, 0), RETURN=(0xF3, 2, 0), STATICCALL=(0xFA, 6, 1),
              REVERT=(0xFD, 2, 0))
RATE = 17                                                       # lanes per block
HINTED = ONES * 14                                              # states 1, 2, 3
DIFFER = ONES * 7                                               # states 0, 1, 2
CONSTANTS = tuple(MASK[7::-1]) + (ONES, HINTED)                   # bottom of the stack
BYTES = [(8, 0x00FF00FF00FF00FF), (16, 0x0000FFFF0000FFFF), (32, 0x00000000FFFFFFFF)]


class Code(Asm):
    """Assembler that knows its stack height. CONSTANTS stay at the bottom:
    a push of one of them is a DUP while it can be reached."""

    def __init__(self, small=False):
        super().__init__()
        self.h, self.calls = 0, 0
        self.small, self.shared = small, {}

    def do(self, *names):
        for n in names:
            code, pops, pushes = EFFECT[n]
            assert self.h >= pops, (n, self.h)
            self.op(code)
            self.h += pushes - pops
        return self

    def constants(self):
        assert self.h == 0
        if self.small:
            # MASK[d] = MASK[d + 1] ^ (MASK[d + 1] << 2^d) from d = 6 down, then ONES and its complement
            assert CONSTANTS[:3] == (MASK[7], MASK[6], MASK[5])
            super().push(MASK[7])
            self.h = 1
            for d in reversed(range(7)):
                self.dup().dup().push(1 << d, 'SHL', 'XOR')
            self.dup().dup(3).do('AND').dup().do('NOT')
        else:
            for v in CONSTANTS:
                super().push(v)
        self.h = len(CONSTANTS)

    def share(self, name, emit, results, anywhere=False):
        """emit() replaces the top item by `results` items. If the code has to
        be small the uses share one copy, which returns with the top result
        moved below the others. The copy sees the constants at one height, or
        does not use them (anywhere)."""
        if not self.small:
            emit()
            return
        self.calls += 1
        back, height = f'back{self.calls}', None if anywhere else self.h
        assert self.shared.setdefault(name, (emit, results, height))[1:] == (results, height)
        self.ref(back).swap().jump(f'shared {name}').label(back)
        self.h += results - 2

    def routines(self):
        """The shared copies: [return address, item] -> [results]."""
        for name, (emit, results, height) in self.shared.items():
            self.h = height + 1 if height else 2
            self.label(f'shared {name}')
            emit()
            self.swap(results).do('JUMP')

    def push(self, v, *names):
        if v in CONSTANTS and len(CONSTANTS) <= self.h <= 16 + CONSTANTS.index(v):
            self.dup(self.h - CONSTANTS.index(v))
        elif self.small and FULL ^ v in CONSTANTS and self.h <= 14:
            self.push(FULL ^ v, 'NOT')
        elif self.small and v >> 200 and not v & (1 << 200) - 1:
            self.push(v >> 200).push(200, 'SHL')
        else:
            super().push(v)
            self.h += 1
        return self.do(*names)

    def dup(self, n=1):
        assert 1 <= n <= 16 and self.h >= n
        self.op(0x7F + n)
        self.h += 1
        return self

    def swap(self, n=1):
        assert 1 <= n <= 16 and self.h > n
        self.op(0x8F + n)
        return self

    def ref(self, name):
        self.to(name)
        self.h += 1
        return self

    def jump(self, name):
        return self.ref(name).do('JUMP')

    def jumpi(self, name):
        return self.ref(name).do('JUMPI')

    def copy(self, dst, src, size, op='MCOPY'):
        return self.push(size).push(src).push(dst).do(op)

    def permute(self):
        self.calls += 1
        self.ref(f'back{self.calls}').ref('permute').do('JUMP').label(f'back{self.calls}')
        self.h -= 1

    def store(self, at):
        return self.push(at, 'MSTORE')


FIRST, LAST = 0x11111, 1 << 252                                 # 0x1f and 0x80 << 56, state 0


def lanes_of(ts):
    """Mask of the lanes ts of a word, lane 0 first."""
    return sum((1 << 64) - 1 << 64 * (3 - t) for t in ts)


def each_lane(c, loads, sink, msg=None, blocks=None):
    """sink(i, there, padding) for the 25 lanes; `there`: the message is on the
    top of the stack. loads(g): what gather takes for lanes g .. g + 3."""
    for g in range(0, 16, 4):
        load = loads(g)
        if load:
            (scatter if list(load) == [0] else gather)(c, load, lambda t: sink(g + t, True))
        else:
            for t in range(4):
                sink(g + t, False)
    sink(16, msg is not None and msg.sixteenth(blocks))
    for i in range(17, 25):
        sink(i, False)


class Hint:
    """The words H_i of the hint at `at` in the calldata."""

    def __init__(self, c, at, kept):
        self.c, self.at, self.kept, self.done = c, at, kept, set()

    def push(self, i):
        """Push H_i; bit 0 of its nibbles is arbitrary."""
        c, q, j = self.c, i // 4, i % 4
        if j < 3 and i < 24:
            c.push(self.at + 96 * q + 32 * j, 'CALLDATALOAD')
            return
        slot = self.kept + 32 * q + (32 if i == 24 else 0)
        if i in self.done:
            c.push(slot, 'MLOAD')
            return
        self.done.add(i)
        if i < 24:
            for k in range(3):
                c.push(self.at + 96 * q + 32 * k, 'CALLDATALOAD').push(ONES, 'AND').push(k + 1, 'SHL')
                if k:
                    c.do('OR')
        else:
            free = ONES & (1 << 64) - 1
            c.push(self.at + 568, 'CALLDATALOAD').push(64, 'SHL')
            c.dup().push(HINTED, 'AND')
            for k in range(3):
                c.dup(2).push(63 * (k + 1), 'SHR').push(free << k + 1, 'AND', 'OR')
            c.swap().do('POP')
        c.dup().store(slot)


def loop(c, name, count, body):
    """body with the offset 32 i on top, i = 0 .. count - 1; it must leave it there."""
    c.push(0).label(name)
    body()
    c.push(32, 'ADD').dup().push(32 * count, 'XOR').jumpi(name).do('POP')


def long_transcript_by_call(c, m, start):
    """The same with one call of the embedded helper per full block. The whole
    last block goes to the 25 clean lanes at m.RAW, but for the padding of lane
    16, and BUF stays empty."""
    c.label('long')
    c.push(start).dup().do('CALLDATASIZE', 'SUB').label('block')                 # [p, n]
    c.push(136).dup(3).push(m.BLOCK, 'CALLDATACOPY')                             # zeros behind the calldata
    c.push(135).dup(2).do('GT').jumpi('full')
    c.push(0x1F).dup(2).push(m.BLOCK, 'ADD', 'MSTORE8').label('full')

    def absorb():
        c.dup().push(2, 'SHR').push(m.BLOCK, 'ADD', 'MLOAD').push(192, 'SHR')
        for bits, mask in BYTES:
            c.dup().dup().push(bits, 'SHR', 'XOR').push(mask, 'AND').push((1 << bits) + 1, 'MUL', 'XOR')
        c.dup(2).push(m.RAW, 'ADD').dup().do('MLOAD').dup(3).do('XOR').swap().do('MSTORE', 'POP')
    loop(c, 'absorb', RATE, absorb)
    c.dup().push(136, 'GT').jumpi('absorbed')
    c.push(800).push(m.RAW).push(800).push(m.RAW).do('ADDRESS', 'GAS', 'STATICCALL', 'ISZERO').jumpi('fail')
    c.push(136).swap().do('SUB').swap().push(136, 'ADD').swap()
    c.jump('block')
    c.label('absorbed').do('POP', 'POP')
    c.jump('assemble')
    chained(c, m, spread)


def chained(c, m, convert):
    """The transcript was long: XOR the state at m.RAW into state 0."""
    c.label('chained')

    def row():
        c.dup().push(m.RAW, 'ADD', 'MLOAD')
        convert(c)
        c.dup(2).push(m.A, 'ADD').dup().do('MLOAD').dup(3).do('XOR').swap().do('MSTORE', 'POP')
    loop(c, 'chain', 25, row)
    c.jump('first')


def pass_one(c, m, start, hint, ball=None):
    """Transcript, hint and (87) SampleInBall seed to the state, then the permutation."""
    c.push(start + 127).do('CALLDATASIZE', 'GT').jumpi('long')
    c.push(128).push(start).push(m.BUF, 'CALLDATACOPY')                          # zeros behind the calldata
    c.push(0x1F).push(start).do('CALLDATASIZE', 'SUB').push(m.BUF, 'ADD', 'MSTORE8')
    c.label('assemble')
    seed = seed_words(c, ball) if ball is not None else lambda g: {}

    def loads(g):
        return {0: lambda: c.push(m.BUF + 8 * g, 'MLOAD')} | seed(g)

    def sink(i, there):
        hint.push(i)
        c.push(HINTED if ball is None else ONES * 6, 'AND')
        if there:
            c.do('OR')
        v = LAST if i == RATE - 1 else 0
        if ball is not None:
            v |= (v | (FIRST if i == 8 else 0)) << 3
        if v:
            c.push(v, 'OR')
        c.store(m.A + 32 * i)
    each_lane(c, loads, sink)
    c.push(start + 127).do('CALLDATASIZE', 'GT').jumpi('chained')
    c.label('first')
    c.permute()


def relocate(code, rels, base):
    out = bytearray(code)
    for p in rels:
        out[p:p + 2] = (int.from_bytes(code[p:p + 2], 'big') + base).to_bytes(2, 'big')
    return bytes(out)
