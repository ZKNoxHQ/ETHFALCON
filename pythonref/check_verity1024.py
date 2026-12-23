#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
# check_verity1024.py -- runs the three kernels of ZKNOX_falcon1024_verity on a small EVM
# interpreter (their opcode subset, with gas: static costs, memory expansion, copies) and
# compares them with independent references:
#
#   test/h2p1024.hex                  the 1,024 candidates of SHAKE256(salt || message)
#                                     (pycryptodome), for every class of length
#   verity/generated/forward1024.hex  model_verity1024.py word for word, the scalar
#   verity/generated/inverse1024.hex  reference (replay.py) and the norms recorded in
#                                     test/falcon1024_vectors.json
#
# and, chained as the contract chains them, with the decision on the 112 vectors.
#
#   python3 pythonref/check_verity1024.py
#   python3 pythonref/check_verity1024.py --profile    gas of each section of the two
#                                                      arithmetic kernels
import json
import os
import random
import re
import sys

from Crypto.Hash import SHAKE256

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, HERE)
import model_verity1024 as M  # noqa: E402

MASK = (1 << 256) - 1
q, N = M.q, M.N
BOUND = 70265242

BINARY = {
    0x01: (3, lambda a, b: (a + b) & MASK),
    0x02: (5, lambda a, b: (a * b) & MASK),
    0x03: (3, lambda a, b: (a - b) & MASK),
    0x06: (5, lambda a, b: a % b if b else 0),
    0x10: (3, lambda a, b: int(a < b)),
    0x11: (3, lambda a, b: int(a > b)),
    0x16: (3, lambda a, b: a & b),
    0x17: (3, lambda a, b: a | b),
    0x18: (3, lambda a, b: a ^ b),
    0x1B: (3, lambda s, v: (v << s) & MASK if s < 256 else 0),
    0x1C: (3, lambda s, v: v >> s if s < 256 else 0),
}


def run(code, calldata, ends=None):
    """returns (return data, gas of the execution) of a call with fresh memory; with the
    end offsets of the sections of the code, the gas spent in each of them as well"""
    stack, mem, pc, gas = [], bytearray(), 0, 0
    spent, section, before = [0] * len(ends or []), 0, 0

    def expand(end):
        nonlocal gas
        if end > len(mem):
            old, new = len(mem) // 32, (end + 31) // 32
            gas += 3 * (new - old) + new * new // 512 - old * old // 512
            mem.extend(bytes(32 * new - len(mem)))

    def data(off, n):
        chunk = calldata[off:off + n]
        return chunk + bytes(n - len(chunk))

    while True:
        if ends:
            spent[section] += gas - before
            before = gas
            section = next(i for i, end in enumerate(ends) if pc < end)
        op = code[pc]
        pc += 1
        if 0x5F <= op <= 0x7F:
            n = op - 0x5F
            stack.append(int.from_bytes(code[pc:pc + n], "big"))
            pc += n
            gas += 3 if n else 2
        elif 0x80 <= op <= 0x8F:
            stack.append(stack[0x7F - op])
            gas += 3
        elif 0x90 <= op <= 0x9F:
            d = op - 0x8F
            stack[-1], stack[-1 - d] = stack[-1 - d], stack[-1]
            gas += 3
        elif op in BINARY:
            cost, f = BINARY[op]
            a = stack.pop()
            stack.append(f(a, stack.pop()))
            gas += cost
        elif op == 0x09:
            a, b, n = stack.pop(), stack.pop(), stack.pop()
            stack.append(a * b % n if n else 0)
            gas += 8
        elif op == 0x15:
            stack.append(int(stack.pop() == 0))
            gas += 3
        elif op == 0x19:
            stack.append(stack.pop() ^ MASK)
            gas += 3
        elif op == 0x35:
            stack.append(int.from_bytes(data(stack.pop(), 32), "big"))
            gas += 3
        elif op == 0x36:
            stack.append(len(calldata))
            gas += 2
        elif op == 0x37:
            dst, off, n = stack.pop(), stack.pop(), stack.pop()
            if n:
                expand(dst + n)
                mem[dst:dst + n] = data(off, n)
            gas += 3 + 3 * ((n + 31) // 32)
        elif op == 0x50:
            stack.pop()
            gas += 2
        elif op == 0x51:
            a = stack.pop()
            expand(a + 32)
            stack.append(int.from_bytes(mem[a:a + 32], "big"))
            gas += 3
        elif op == 0x52:
            a, v = stack.pop(), stack.pop()
            expand(a + 32)
            mem[a:a + 32] = v.to_bytes(32, "big")
            gas += 3
        elif op == 0x53:
            a, v = stack.pop(), stack.pop()
            expand(a + 1)
            mem[a] = v & 0xFF
            gas += 3
        elif op == 0x56:
            pc = stack.pop()
            assert code[pc] == 0x5B
            gas += 8
        elif op == 0x57:
            target, taken = stack.pop(), stack.pop()
            gas += 10
            if taken:
                pc = target
                assert code[pc] == 0x5B
        elif op == 0x5B:
            gas += 1
        elif op == 0xF3:
            a, n = stack.pop(), stack.pop()
            expand(a + n)
            if ends:
                spent[section] += gas - before
                return bytes(mem[a:a + n]), gas, spent
            return bytes(mem[a:a + n]), gas
        else:
            raise ValueError(f"opcode {op:#x} at {pc - 1}")
        assert len(stack) <= 1024


def load(path):
    return bytes.fromhex(open(os.path.join(ROOT, path)).read().strip())


H2P = load("test/h2p1024.hex")
FORWARD = load("verity/generated/forward1024.hex")
INVERSE = load("verity/generated/inverse1024.hex")


def words(b):
    return [int.from_bytes(b[i:i + 32], "big") for i in range(0, len(b), 32)]


def enc(ws):
    return b"".join(w.to_bytes(32, "big") for w in ws)


def candidates(data):
    """the first 1,024 candidates below 5q of SHAKE256(data), and the number of
    permutations of the definition: absorbed blocks, then one per squeezed block but
    the first"""
    sh, out, used = SHAKE256.new(data), [], 0
    while len(out) < N:
        b = sh.read(2)
        used += 2
        t = (b[0] << 8) | b[1]
        if t < 5 * q:
            out.append(t)
    return out, len(data) // 136 + (used + 135) // 136


def h2p(data):
    out, gas = run(H2P, data)
    assert len(out) == 2 * N
    return out, gas


def forward(s2w):
    out, gas = run(FORWARD, enc(s2w))
    assert len(out) == 4160
    w = words(out)
    return w[:128], w[128], w[129], gas


def inverse(a, keyw, stream):
    out, gas = run(INVERSE, enc(a) + enc(keyw) + stream)
    assert len(out) == 64
    return words(out) + [gas]


def stream_of(raw):
    """compact word c of the candidates at offset 2016 - 32c: the stream is laid backwards"""
    return enc(M.compact(raw)[::-1])


def profile():
    """gas of each section of the two arithmetic kernels (verity/generated/report1024.txt
    gives their sizes) on the first KAT; the cost does not depend on the input"""
    v = json.load(open(os.path.join(ROOT, "test", "falcon1024_vectors.json")))["kat"][0]
    s2w = [int(x, 16) for x in v["s2"]]
    keyw = [int(x, 16) for x in v["ntth"]]
    stream, _ = h2p(bytes.fromhex(v["salt"][2:]) + bytes.fromhex(v["msg"][2:]))
    a = words(run(FORWARD, enc(s2w))[0])[:128]
    report = open(os.path.join(ROOT, "verity", "generated", "report1024.txt")).read().split("\n")
    for name, code, data in (("forward1024", FORWARD, enc(s2w)), ("inverse1024", INVERSE, enc(a) + enc(keyw) + stream)):
        names, ends, at = [], [], 0
        start = next(i for i, line in enumerate(report) if line.startswith(name + ":"))
        for line in report[start + 1:]:
            if not line.startswith("  "):
                break
            m = re.fullmatch(r"  (.+?)(?: \(.*\))?: \d+ gas, (\d+) bytes", line)
            if m:
                at += int(m.group(2))
                names.append(m.group(1))
                ends.append(at)
        ends[-1] = len(code)
        _, gas, spent = run(code, data, ends)
        assert sum(spent) == gas
        print(f"{name}: {gas} gas")
        for n, g in zip(names, spent):
            print(f"  {n:28s} {g:6d}")


def main():
    if sys.argv[1:] == ["--profile"]:
        return profile()
    rng = random.Random(1024)
    print(f"runtime bytes: hash-to-point {len(H2P)}, forward {len(FORWARD)}, inverse {len(INVERSE)}")

    # hash-to-point: every class of the absorption and several numbers of blocks
    lengths = [0, 1, 7, 23, 24, 25, 55, 56, 57, 72, 73, 103, 104, 105, 135, 136, 137, 159, 160, 161,
               191, 192, 239, 240, 241, 271, 272, 273, 300, 407, 408, 409, 544, 1000, 3340]
    per_perm = []
    for n in lengths:
        for _ in range(3):
            data = bytes(rng.randrange(256) for _ in range(n))
            out, gas = h2p(data)
            ref, perms = candidates(data)
            assert out == stream_of(ref), n
            per_perm.append(gas / perms)
    print(f"hash-to-point: {3 * len(lengths)} inputs of {len(lengths)} lengths equal to SHAKE256, "
          f"{min(per_perm):.0f} to {max(per_perm):.0f} gas per permutation of the definition")

    # the arithmetic kernels against the model and the recorded norms, then chained
    vec = json.load(open(os.path.join(ROOT, "test", "falcon1024_vectors.json")))
    gas = {"hash-to-point": [], "forward": [], "inverse": []}
    accepted = 0
    for v in vec["kat"] + vec["random"]:
        s2w = [int(x, 16) for x in v["s2"]]
        keyw = [int(x, 16) for x in v["ntth"]]
        data = bytes.fromhex(v["salt"][2:]) + bytes.fromhex(v["msg"][2:])
        stream, g0 = h2p(data)
        raw, _ = candidates(data)
        assert stream == stream_of(raw)
        a, f1, n2, g1 = forward(s2w)
        assert (a, f1, n2) == M.kernel_forward(s2w)
        f2, n1, g2 = inverse(a, keyw, stream)
        assert (f2, n1) == M.kernel_inverse(a, keyw, M.compact(raw))
        assert f1 == 0 and f2 == 0 and n1 + n2 == v["norm"]
        accepted += n1 + n2 <= BOUND
        for k, g in zip(gas, (g0, g1, g2)):
            gas[k].append(g)
    assert accepted >= len(vec["kat"])
    print(f"{len(vec['kat']) + len(vec['random'])} vectors: the three kernels chained give the "
          f"recorded norm, {accepted} accepted")
    for k, g in gas.items():
        print(f"  {k:14s} gas min {min(g)}  mean {sum(g) / len(g):.0f}  max {max(g)}")

    # saturated and random inputs against the scalar reference
    for trial in range(40):
        if trial < 8:
            s2 = [(q - 1) * (trial & 1)] * N if trial < 2 else [rng.choice([0, q - 1]) for _ in range(N)]
            hk = [q - 1] * N if trial % 2 == 0 else [rng.choice([0, q - 1]) for _ in range(N)]
            raw = [5 * q - 1] * N if trial % 2 else [0] * N
        else:
            s2 = [rng.randrange(q) for _ in range(N)]
            hk = [rng.randrange(q) for _ in range(N)]
            raw = [rng.randrange(5 * q) for _ in range(N)]
        a, f1, n2, _ = forward(M.compact(s2))
        f2, n1, _ = inverse(a, M.pack_key(M.S, M.subring_key(M.S, hk)), stream_of(raw))
        s1 = M.ref_product(M.S, s2, hk)
        assert f1 == 0 and f2 == 0
        assert n2 == sum(M.centred(t) ** 2 for t in s2)
        assert n1 == sum(M.centred(c - s) ** 2 for c, s in zip(raw, s1)), trial
    print("40 saturated and random triples: norms of s2 and of hashed - s2 h equal to the scalar reference")

    # one field out of range, in s2 and in the key
    for trial in range(100):
        s2 = [rng.randrange(q) for _ in range(N)]
        s2[rng.randrange(N)] = rng.choice([q, q + 1, 0x7FFF, 0x8000, 0xFFFF, rng.randrange(q, 1 << 16)])
        assert forward(M.compact(s2))[1] != 0
        keyw = M.pack_key(M.S, M.subring_key(M.S, [rng.randrange(q) for _ in range(N)]))
        u, field = rng.randrange(64), rng.randrange(16)
        bad = rng.choice([q, q + 1, 0x7FFF, 0x8000, 0xFFFF, rng.randrange(q, 1 << 16)])
        keyw[u] = (keyw[u] & ~(0xFFFF << (16 * field))) | (bad << (16 * field))
        assert inverse([0] * 128, keyw, bytes(2048))[0] != 0
    print("100 s2 and 100 keys with one field not below q: flagged")


if __name__ == "__main__":
    main()
