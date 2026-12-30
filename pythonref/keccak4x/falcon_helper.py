# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
"""SHAKE256 helper of the hinted Falcon verifiers (hash-to-point).

Falcon hashes salt || message with one SHAKE256 and reads 68 candidates of 16
bits per block: 8 or 9 blocks for Falcon-512, 16 or 17 for Falcon-1024. That is
a chain of permutations. The sender adds three states of the chain to the
signature (the hint, 600 bytes, falcon_hint.py). The chain is then cut in four pieces
of L permutations that run side by side in one four-way Keccak-f, L = 2 for
Falcon-512 and 4 for Falcon-1024.

S_k is the state that leaves permutation k of the squeezing chain: S_1 gives
the first block. S_0 is the state with the last block of the input absorbed.

  piece        0          1          2          3
  starts at    S_0        S_L        S_2L       S_3L     (the last three: the hint)
  ends at      S_L        S_2L       S_3L       S_4L
  blocks       1..L       L+1..2L    2L+1..3L   3L+1..4L

The ends of pieces 0, 1, 2 are compared in full with the hint. If they agree the
blocks are the ones of SHAKE256(salt || message), by induction from S_0. Nothing
is assumed about Keccak-f.

Interfaces (calldata -> returndata), by first byte t:

  t = 16 + L, L = 1 .. 4:  t || hint (600) || input
      -> differ (32) || state (800) || blocks 4L .. 1 (136 bytes each)
      differ is zero if and only if the hint is right. state is S_4L in state 3 of
      the interleaved words.
  t = 1:  t || state (800), as returned above
      -> S_(k+1) (800, 25 lanes in 32-byte words) || block k + 1 (136)
  t = 2:  t || S_k (800, 25 lanes in 32-byte words)   -> the same
  t = 0, 800 bytes: Keccak-f on 25 lanes in 32-byte words

A block is written for the sampler: the word at distance 32 (g + 1) below the
end of the blocks holds candidates 16 g .. 16 g + 15 in its 16-bit fields, the
first in the lowest one, each candidate being the big-endian byte pair of the
Falcon specification. The groups run across the blocks without a gap, and the
next block goes right below the last one.
"""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import keccak4x
from asm4x import CONSTANTS, DIFFER, RATE, Code, Hint, long_transcript_by_call, loop, pass_one, relocate
from lanes import MASK, ONES, chain, exchange

LIMIT = {'osaka': 24576, 'bogota': 65536}


class Memory:
    KEPT = 0                        # words of the hint in pieces (8)
    AT = 256                        # four write pointers, then the pass counter
    COUNT = 384
    B = 416                         # work area of the permutation
    BUF = B                         # last block of the input, before the first permutation
    DIFFER = B + 800
    A = DIFFER + 32
    OUT = A + 800                   # the blocks
    RAW = OUT                       # clean lanes, before the first permutation
    BLOCK = RAW + 800


# Index bits: word (lane) w1w0, position = (bit z5..z0, state s1s0). Wanted: word = state,
# position = (lane, z5 z4 not-z3 z2 z1 z0).  See lanes.py for the notation.
HIGH, LOW = ((7, 0), (5, 0), (3, 1), (1, 0)), ((6, 0), (4, 0), (2, 0), (0, 0))
# Inside one word: state s goes to lane s ^ 2.
ONE = ((7, 5, 0), (7, 3, 1), (7, 1, 1), (6, 4, 0), (6, 2, 0), (6, 0, 0))
# The same without the byte order: four integers of 64 bits, state s in lane s.
CLEAN = ((7, 5, 0), (7, 3, 0), (7, 1, 0), (6, 4, 0), (6, 2, 0), (6, 0, 0))


ORDER = (3, 2, 0, 1)            # states of the words of ungather, from the top


def within(c, steps):
    for s, m in exchange(steps):
        c.dup().push(s, 'SHR').dup(2).do('XOR').push(m, 'AND')
        c.dup().push(s, 'SHL', 'XOR', 'XOR')


def ungather(c):
    """[address of four interleaved words, lanes 0 .. 3] -> the words of the four
    lanes of states 1, 0, 2, 3, the last on the top."""
    for n, (v, u) in enumerate(((2, 0), (3, 1))):
        c.dup(1 + 2 * n).push(32 * v, 'ADD', 'MLOAD').dup(2 + 2 * n)
        if u:
            c.push(32 * u, 'ADD')
        c.do('MLOAD')
        chain(c, HIGH, v == 2)
    # [at, a, b, d, c] -> [c, a, d, b]
    c.swap(4).do('POP').swap()
    chain(c, LOW, False)
    # [c, a, x, y] -> [y, x, c, a]
    c.swap(3).swap().swap(2)
    chain(c, LOW, False)


def emit(c, m):
    """The blocks of the four states at the four write pointers."""
    def store(s, off):
        c.push(m.AT + 32 * s, 'MLOAD')
        if off:
            c.push(off, 'ADD')
        c.do('MSTORE')
    c.push(m.A + 32 * 16, 'MLOAD')
    within(c, ONE)
    for t in range(4):
        if t < 3:
            c.dup()
        if t < 3:
            c.push(192 - 64 * t, 'SHL')
        store(t ^ 2, 0)
    for g in range(0, 16, 4):
        c.push(m.A + 32 * g)
        c.share('ungather', lambda: ungather(c), 4)
        for s in ORDER[1:] + ORDER[:1] if c.small else ORDER:                    # see Code.share
            store(s, 104 - 8 * g)


def compare(c, m, hint):
    c.push(0)
    for i in range(25):
        hint.push(i)
        c.push(1, 'SHR').push(m.A + 32 * i, 'MLOAD', 'XOR')
        c.do('OR')
    c.push(DIFFER, 'AND')


def chain_entry(c, m):
    """[t]"""
    # L: number of passes; the block 4L ends the memory from OUT up
    c.push(15, 'AND').dup().push(m.COUNT, 'MSTORE')
    c.push(136, 'MUL')                                                           # [D]
    c.dup().push(2, 'SHL').push(m.OUT - 136, 'ADD')                              # [D, x0]
    for s in range(4):
        c.dup().push(m.AT + 32 * s, 'MSTORE')
        if s < 3:
            c.dup(2).swap().do('SUB')
    c.do('POP', 'POP')
    c.constants()
    hint = Hint(c, 1, m.KEPT)
    pass_one(c, m, 601, hint)
    c.label('emit')
    emit(c, m)
    c.push(m.COUNT, 'MLOAD').push(1).swap().do('SUB').dup().push(m.COUNT, 'MSTORE')
    c.jumpi('again')
    compare(c, m, hint)
    c.store(m.DIFFER)
    # 832 + 4 * 136 L bytes, L from the first byte of the calldata
    c.push(0, 'CALLDATALOAD').push(248, 'SHR').push(15, 'AND').push(544, 'MUL').push(832, 'ADD')
    c.push(m.DIFFER, 'RETURN')
    c.h = len(CONSTANTS)
    c.label('again')
    for s in range(4):
        c.push(136).push(m.AT + 32 * s, 'MLOAD', 'SUB').push(m.AT + 32 * s, 'MSTORE')
    c.permute()
    c.jump('emit')
    c.h = len(CONSTANTS)
    long_transcript_by_call(c, m, 601)


def single(c, m):
    """One more permutation of state 3, or of clean lanes. RAW: the state, then the block."""
    M64 = (1 << 64) - 1
    c.h = 0
    c.label('state3')
    c.constants()
    for g in range(0, 24, 4):
        for t in range(4):
            c.push(1 + 32 * (g + t), 'CALLDATALOAD').push(ONES << 3, 'AND')
            if t < 3:
                c.push(3 - t, 'SHR')
            if t:
                c.do('OR')
        c.share('clean', lambda: within(c, CLEAN), 1)
        for t in range(4):
            c.dup() if t < 3 else None
            c.push(64 * t, 'SHR') if t else None
            c.push(M64, 'AND') if t < 3 else None
            c.push(m.RAW + 32 * (g + t), 'MSTORE')
    c.push(1 + 32 * 24, 'CALLDATALOAD').push(ONES << 3, 'AND').push(3, 'SHR')
    c.share('clean', lambda: within(c, CLEAN), 1)
    c.push(M64, 'AND').push(m.RAW + 32 * 24, 'MSTORE')
    c.label('squeeze')
    c.h = 0
    c.push(800).push(m.RAW).push(800).push(m.RAW).do('ADDRESS', 'GAS', 'STATICCALL', 'ISZERO').jumpi('fail')
    B8 = sum(0xFF << 16 * i for i in range(16))
    out = m.RAW + 800

    def swap16():
        c.dup().push(8, 'SHR').push(B8, 'AND').swap().push(B8, 'AND').push(8, 'SHL', 'OR')
    c.push(m.RAW + 512, 'MLOAD')
    swap16()
    c.push(192, 'SHL').push(out, 'MSTORE')
    for g in range(0, 16, 4):
        for t in range(4):
            c.push(m.RAW + 32 * (g + t), 'MLOAD')
            if t:
                c.push(64 * t, 'SHL', 'OR')
        swap16()
        c.push(out + 104 - 8 * g, 'MSTORE')
    c.push(936).push(m.RAW, 'RETURN')
    c.h = 0
    c.label('clean')
    c.push(800).push(1).push(m.RAW, 'CALLDATACOPY')
    c.jump('squeeze')


def build(fork):
    m = Memory
    k = keccak4x.perm(m.A, m.B, 'loop' if fork == 'osaka' else 'resident', layout='bits')
    legacy = json.loads((HERE / 'f1600_65.json').read_text())
    c = Code(small=fork == 'osaka')
    c.push(0, 'CALLDATALOAD').push(248, 'SHR')                                  # [t]
    c.dup().push(4, 'SHR').jumpi('hinted')
    c.push(800).do('CALLDATASIZE', 'XOR', 'ISZERO').jumpi('legacy')
    c.dup().push(1, 'EQ').jumpi('state3x')
    c.push(2, 'EQ').jumpi('clean')
    c.h = 0
    c.label('fail').push(0).push(0).do('REVERT')
    c.h = 1
    c.label('state3x').do('POP').jump('state3')
    single(c, m)
    c.h = 1
    c.label('hinted')
    chain_entry(c, m)
    c.routines()
    # the embedded one-way permutation starts on an empty stack
    c.h = 1
    c.label('legacy').do('POP')
    c.raw(relocate(bytes.fromhex(legacy['code']), legacy['relocations'], c.size()))
    c.label('permute')
    c.raw(relocate(k.code, k.relocs, c.size())).op(0x56)
    code = c.bytes()
    assert len(code) <= LIMIT[fork], len(code)
    return code


if __name__ == '__main__':
    out = HERE.parents[1] / 'test'
    for fork, name in (('osaka', 'f1600x4_falcon.hex'), ('bogota', 'f1600x4_falcon_8024.hex')):
        code = build(fork)
        (out / name).write_text(code.hex())
        print(name, len(code), 'bytes, spare', LIMIT[fork] - len(code))
