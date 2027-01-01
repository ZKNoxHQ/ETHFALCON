#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# check_falcon512_kernel.py -- the kernels of ZKNOX_falcon512 on a small EVM interpreter.
#
#   python3 pythonref/check_falcon512_kernel.py
#
#   test/h2p512.hex             against SHAKE256 of hashlib and the sampler of Falcon, 320 lengths
#   test/falcon512_kernel.hex   against schoolbook arithmetic: the 512 values (c - s2 h + H) mod q that
#                               the kernel leaves in memory, the two norms, the flags and the decision,
#                               on random and saturated inputs
import hashlib
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_falcon512_kernel as K  # noqa: E402

q, M = 12289, (1 << 256) - 1


def run(code, data):
    """returns (output, gas with memory, memory)"""
    st, mem, pc, gas, top = [], bytearray(1 << 16), 0, 0, 0
    pop, push = st.pop, st.append
    bin2 = {1: lambda a, b: a + b & M, 2: lambda a, b: a * b & M, 3: lambda a, b: a - b & M, 4: lambda a, b: a // b if b else 0,
            6: lambda a, b: a % b if b else 0, 0x10: lambda a, b: int(a < b), 0x11: lambda a, b: int(a > b), 0x14: lambda a, b: int(a == b),
            0x16: lambda a, b: a & b, 0x17: lambda a, b: a | b, 0x18: lambda a, b: a ^ b,
            0x1B: lambda a, b: b << a & M if a < 256 else 0, 0x1C: lambda a, b: b >> a if a < 256 else 0}
    while True:
        o = code[pc]
        pc += 1
        if 0x5F <= o <= 0x7F:
            n = o - 0x5F
            push(int.from_bytes(code[pc:pc + n], "big"))
            pc += n
            gas += 3 if n else 2
        elif 0x80 <= o <= 0x8F:
            push(st[-(o - 0x7F)])
            gas += 3
        elif 0x90 <= o <= 0x9F:
            k = o - 0x8F
            st[-1], st[-1 - k] = st[-1 - k], st[-1]
            gas += 3
        elif o in bin2:
            push(bin2[o](pop(), pop()))
            gas += 5 if o in (2, 4, 6) else 3
        elif o == 9:
            a, b, n = pop(), pop(), pop()
            push(a * b % n if n else 0)
            gas += 8
        elif o == 0x15:
            push(int(pop() == 0))
            gas += 3
        elif o == 0x19:
            push(M ^ pop())
            gas += 3
        elif o == 0x35:
            a = pop()
            push(int.from_bytes(data[a:a + 32].ljust(32, b"\0"), "big"))
            gas += 3
        elif o == 0x36:
            push(len(data))
            gas += 2
        elif o == 0x37:
            d, s, n = pop(), pop(), pop()
            mem[d:d + n] = data[s:s + n].ljust(n, b"\0")
            gas += 3 + 3 * ((n + 31) // 32)
            top = max(top, d + n if n else 0)
        elif o == 0x50:
            pop()
            gas += 2
        elif o == 0x51:
            a = pop()
            push(int.from_bytes(mem[a:a + 32], "big"))
            gas += 3
            top = max(top, a + 32)
        elif o == 0x52:
            a = pop()
            mem[a:a + 32] = pop().to_bytes(32, "big")
            gas += 3
            top = max(top, a + 32)
        elif o == 0x53:
            a = pop()
            mem[a] = pop() & 255
            gas += 3
            top = max(top, a + 1)
        elif o == 0x56:
            pc = pop()
            assert code[pc] == 0x5B
            gas += 8
        elif o == 0x57:
            d = pop()
            if pop():
                pc = d
                assert code[pc] == 0x5B
            gas += 10
        elif o == 0x5B:
            gas += 1
        elif o == 0xF3:
            a, n = pop(), pop()
            w = (max(top, a + n) + 31) // 32
            return bytes(mem[a:a + n]), gas + 3 * w + w * w // 512, mem
        else:
            raise ValueError(hex(o))


def sample(data):
    s, out = hashlib.shake_256(data).digest(4096), []
    for i in range(0, 4096, 2):
        t = s[i] << 8 | s[i + 1]
        if t < 5 * q:
            out.append(t)
    return out[:512]


def point(c):
    return b"".join(sum(c[16 * k + i] << 16 * i for i in range(16)).to_bytes(32, "big") for k in reversed(range(32)))


def key_wire(h):
    """h to h mod X^8 - zeta_w, then the 28 words"""
    words = []
    for u in range(32):
        w = 0
        for s in (0, 1):
            z = K.FW[32 + u] if s == 0 else q - K.FW[32 + u]
            for j in range(8):
                r = 0
                for l in reversed(range(64)):
                    r = (r * z + h[8 * l + j]) % q
                w |= r << 16 * (2 * j + s)
        words.append(w)
    return words


def pack_key(words):
    out = b""
    for g in range(4):
        for i in range(7):
            hi = words[8 * g + 7] >> (2 * i) & 3 * K.F16
            out += (words[8 * g + i] | hi << 14).to_bytes(32, "big")
    return out


def s2_wire(s):
    return b"".join(sum((s[8 * w + j] + 2048) << 12 * j for j in range(8)).to_bytes(12, "big") for w in range(64))


def negmul(a, b):
    r = [0] * 1023
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                r[i + j] += x * y
    return [(r[i] - (r[i + 512] if i < 511 else 0)) % q for i in range(512)]


def main():
    h2p = bytes.fromhex(open(os.path.join(HERE, "..", "test", "h2p512.hex")).read())
    ker = bytes.fromhex(open(os.path.join(HERE, "..", "test", "falcon512_kernel.hex")).read())
    assert ker == bytes(K.build().code)
    rng = random.Random(512)
    if sys.argv[1:] != ["--kernel"]:
        gs = []
        for n in list(range(300)) + [407, 408, 409, 543, 544, 545, 679, 680, 681, 800, 801, 1000, 1500, 2000, 3000, 3340, 5000, 72, 72, 72]:
            d = rng.randbytes(n)
            o, g, _ = run(h2p, d)
            assert o == point(sample(d)), n
            gs.append(g)
        print("h2p512: 320 inputs equal to hashlib; last one", gs[-1], "gas")
    g0 = None
    for t in range(24):
        lim = [2047, 2047, 400, 150][t % 4]
        s2 = [rng.randint(-lim, lim) for _ in range(512)] if t > 3 else [[2047, -2047][(t & 1) ^ (t >> 1 & i & 1)] for i in range(512)]
        h = [rng.randrange(q) for _ in range(512)] if t != 1 else [q - 1] * 512
        words = key_wire(h)
        if t in (0, 2):
            words = [12288 * K.F16] * 32  # saturated key: read h back from nothing, the flags and bounds only
            h = None
        c = [rng.randrange(5 * q) for _ in range(512)] if t > 1 else [5 * q - 1] * 512
        o, g, mem = run(ker, point(c) + pack_key(words) + s2_wire(s2))
        assert g0 in (None, g)
        g0 = g
        rd = lambda a: int.from_bytes(mem[a:a + 32], "big")
        assert rd(K.M_BAD) == 0
        n2 = sum(x * x for x in s2)
        assert rd(K.M_N2) == n2, (t, rd(K.M_N2), n2)
        if h:
            p = negmul([x % q for x in s2], h)
            y = [(a - b + 6144) % q for a, b in zip(c, p)]
            got = [rd(32 * (i // 8)) >> 32 * (i % 8) & 0xFFFFFFFF for i in range(512)]
            assert got[8:] == y[8:], t  # the decision is written over the first word
            n1 = sum((x - 6144) ** 2 for x in y)
            assert int.from_bytes(o, "big") == int(n1 + n2 <= K.BOUND)
            # the same key and s2 with a point that is s2 h plus small numbers
            e = [rng.randint(-165, 165) for _ in range(512)]
            c = [(a + b) % q + q * rng.randrange(5) for a, b in zip(p, e)]
            o, g, mem = run(ker, point(c) + pack_key(words) + s2_wire(s2))
            n1 = sum(x * x for x in e)
            assert int.from_bytes(o, "big") == int(n1 + n2 <= K.BOUND), (t, n1, n2)
    print("falcon512_kernel: 24 triples equal to the schoolbook values,", g0, "gas")
    for t in range(64):
        s2, words = [0] * 512, [0] * 32
        if t % 2:
            s2[rng.randrange(512)] = -2048
        else:
            words[rng.randrange(32)] |= rng.choice([q, q + 1, 16383]) << 16 * rng.randrange(16)
        o, _, mem = run(ker, point([0] * 512) + pack_key(words) + s2_wire(s2))
        assert int.from_bytes(o, "big") == 0
    print("64 fields out of range refused")


if __name__ == "__main__":
    main()
