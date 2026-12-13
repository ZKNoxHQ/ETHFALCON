#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Replay the three interfaces using the project's mini-EVM and Python Keccak."""
from hashlib import shake_256
from pathlib import Path
from random import Random
from check_keccak_helper import run, keccak_f
from gen_keccak_diagonal import build

def main():
    assert __debug__
    raw = (Path(__file__).resolve().parents[1] / 'test/f1600_zknox.hex').read_text()
    code = bytes.fromhex(raw)
    assert build()[0] == code and len(code) <= 24576
    rng = Random(0x7ab3)
    patterns = [[0]*25, [(1<<64)-1]*25]
    patterns += [[1 << (i%64) if j==i//64 else 0 for j in range(25)] for i in range(1600)]
    patterns += [[rng.getrandbits(64) for _ in range(25)] for _ in range(64)]
    for state in patterns:
        ref = keccak_f(state[:])
        for resident in [False, True]:
            def pack(v):
                return b''.join(x.to_bytes(8,'big')*4 if resident else x.to_bytes(32,'big') for x in v)
            data = pack(state) + (rng.randbytes(1) if resident else b'')
            out, gas = run(code, data)
            assert out == pack(ref) and gas == (22737 if resident else 21811)
    print(f'{len(patterns)} states in each mode, including all 1600 single-bit states, OK', flush=True)
    lengths = list(range(273)) + [407,408,409,798,799,802,803,815,816,817,832,1023,2048,3300]
    for n in lengths:
        message = rng.randbytes(n)
        assert run(code, message)[0] == shake_256(message).digest(136)
    print(f'{len(lengths)} SHAKE256 messages, including padding and dispatch boundaries, OK')

if __name__ == '__main__':
    main()
