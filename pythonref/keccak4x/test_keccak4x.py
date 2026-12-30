# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
"""Kernels and helper runtimes of keccak4x.py against the Python Keccak-f[1600],
on four random states, with the interpreter of minievm.py. Prints size and gas.

    python3 bench/key-specific/keccak4x/test_keccak4x.py
"""
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from keccak4x import MASK64, deinterleave, helper_runtime, interleave, keccak_f, perm, rotl64  # noqa: E402
from minievm import run  # noqa: E402


def to_word(lanes, layout):
    return interleave(lanes) if layout == "bits" else sum(v << (64 * k) for k, v in enumerate(lanes))


def from_word(w, layout):
    return deinterleave(w) if layout == "bits" else [(w >> (64 * k)) & MASK64 for k in range(4)]


def check(variant, rot, A, B, trials=3, layout="fields"):
    k = perm(A, B, variant, rot, layout)
    rng = random.Random(1)
    for _ in range(trials):
        states = [[rng.getrandbits(64) for _ in range(25)] for _ in range(4)]
        mem = bytearray(4096)
        for i in range(25):
            w = to_word([rotl64(states[s][i], rot) for s in range(4)], layout)
            mem[A + 32 * i:A + 32 * i + 32] = w.to_bytes(32, "big")
        guard = [0xDEAD, 0xBEEF]
        st = list(guard)
        gas = run(k.code, st, mem)
        assert st == guard, "stack not restored"
        ref = [keccak_f(s) for s in states]
        for i in range(25):
            got = from_word(int.from_bytes(mem[A + 32 * i:A + 32 * i + 32], "big"), layout)
            assert got == [rotl64(ref[s][i], rot) for s in range(4)], (variant, layout, i)
    return len(k.code), gas


def check_helper(variant, layout):
    rt = helper_runtime(variant, layout)
    rng = random.Random(7)
    states = [[rng.getrandbits(64) for _ in range(25)] for _ in range(4)]
    cd = b"".join(to_word([states[k][i] for k in range(4)], layout).to_bytes(32, "big") for i in range(25))
    out = []
    gas = run(rt, [], bytearray(2048), calldata=cd, out=out)
    r = out[0]
    assert len(r) == 1472
    ref = [keccak_f(s) for s in states]
    for i in range(25):
        assert int.from_bytes(r[32 * i:32 * i + 32], "big") == to_word([ref[k][i] for k in range(4)], layout)
    for i in range(21):
        assert int.from_bytes(r[800 + 32 * i:832 + 32 * i], "big") == to_word([ref[k][i] for k in range(4)], "fields")
    return len(rt), gas


if __name__ == "__main__":
    for v in ("loop", "unrolled", "resident"):
        for layout in ("fields", "bits"):
            for rot in (0, 32):
                print("kernel", v, layout, rot, check(v, rot, 0x80, 0x80 + 800, layout=layout))
    for v in ("loop", "resident"):
        for layout in ("fields", "bits"):
            print("helper", v, layout, check_helper(v, layout))
