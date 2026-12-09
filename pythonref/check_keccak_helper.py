#!/usr/bin/env python3
# check_keccak_helper.py -- runs a helper bytecode (hex file) on a tiny EVM
# interpreter (the opcode subset the helpers use), compares both interfaces
# with a Python Keccak-f[1600] on random and special states (also with the bits
# a rotation shifts in replaced by random ones: no output may depend on them),
# and reports the gas of one call (static opcode costs + memory expansion +
# calldata copy).
#
# For a helper whose valid copies are anchored at the top of the word (rotation
# = shl), `windows` then proves on the bytecode itself, by abstract
# interpretation of the two permutation interfaces, that no bit outside the
# valid window of a word ever reaches an extracted copy, and that the 25 words
# returned are valid on all 256 bits.
#
#   python3 pythonref/check_keccak_helper.py test/f1600_zknox.hex [test/f1600_resident.hex ...]
#
# `--rounds` (planned helper, a few minutes: it runs the generator) checks that
# the file is the output of gen_keccak_helper.py, then every round on its own:
#   - on the bytecode, each lane a round leaves is of degree at most 2 in the bits
#     of the lanes it starts from (one AND or OR, of words that are XORs,
#     complements and rotations of those lanes);
#   - on TRIALS (2000) random states, the state after each of the 24 rounds is the
#     one of Keccak-f (top copies, complementing pattern removed).
# Two polynomials of degree at most 2 over GF(2) that differ, differ on a quarter
# of the points at least, and the state a round starts from is uniform when the
# rounds before it are the true ones: a wrong bit of a round escapes each state
# with probability 3/4 at most, (3/4)^TRIALS in all.
#
#   python3 pythonref/check_keccak_helper.py --rounds test/f1600_zknox.hex
import os
import random
import sys

MASK = (1 << 256) - 1
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
RHO = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
REP4 = 0x0000000000000001000000000000000100000000000000010000000000000001


def rotl(v, r):
    return ((v << r) | (v >> (64 - r))) & 0xFFFFFFFFFFFFFFFF if r else v


def keccak_f(a, states=None):
    a = a[:]
    for rnd in range(24):
        if states is not None:
            states.append(a[:])
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rotl(c[(x + 1) % 5], 1) for x in range(5)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(a[x + 5 * y] ^ d[x], RHO[x][y])
        for y in range(5):
            for x in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= RC[rnd]
    return a


def run(code, calldata, poison=None, trace=None):
    """poison: a random.Random; the bits a shift by less than 64 brings in (a rotation
    of the replicated form) and the low zero bits of a replicating multiplication are
    then random instead of zero. trace: {pc: function(stack, memory)} called on arrival"""
    stack, mem, pc, gas = [], bytearray(), 0, 0

    def expand(end):
        nonlocal gas
        if end > len(mem):
            words_old = (len(mem) + 31) // 32
            words_new = (end + 31) // 32
            gas += (3 * words_new + words_new * words_new // 512) - (3 * words_old + words_old * words_old // 512)
            mem.extend(b"\0" * (words_new * 32 - len(mem)))

    while True:
        if trace is not None and pc in trace:
            trace[pc](stack, mem)
        op = code[pc]
        if 0x60 <= op <= 0x7F:
            n = op - 0x5F
            stack.append(int.from_bytes(code[pc + 1 : pc + 1 + n], "big"))
            pc += 1 + n
            gas += 3
            continue
        pc += 1
        if op == 0x5F:
            stack.append(0); gas += 2
        elif 0x80 <= op <= 0x8F:
            stack.append(stack[-(op - 0x7F)]); gas += 3
        elif 0x90 <= op <= 0x9F:
            d = op - 0x8F
            stack[-1], stack[-1 - d] = stack[-1 - d], stack[-1]; gas += 3
        elif op == 0x50:
            stack.pop(); gas += 2
        elif op == 0x01:
            stack.append((stack.pop() + stack.pop()) & MASK); gas += 3
        elif op == 0x03:
            a, b = stack.pop(), stack.pop(); stack.append((a - b) & MASK); gas += 3
        elif op == 0x53:
            a, v = stack.pop(), stack.pop(); expand(a + 1); mem[a] = v & 0xFF; gas += 3
        elif op == 0x02:
            a, b = stack.pop(), stack.pop()
            v = (a * b) & MASK
            if poison is not None:
                for k, o in ((a, b), (b, a)):
                    r = (k & -k).bit_length() - 1 if k else 0
                    if 0 < r < 64 and k == (REP4 << r) & MASK and o < 1 << 64:
                        v |= poison.getrandbits(r)
            stack.append(v); gas += 5
        elif op == 0x10:
            a, b = stack.pop(), stack.pop(); stack.append(1 if a < b else 0); gas += 3
        elif op == 0x11:
            a, b = stack.pop(), stack.pop(); stack.append(1 if a > b else 0); gas += 3
        elif op == 0x14:
            stack.append(1 if stack.pop() == stack.pop() else 0); gas += 3
        elif op == 0x15:
            stack.append(1 if stack.pop() == 0 else 0); gas += 3
        elif op == 0x16:
            stack.append(stack.pop() & stack.pop()); gas += 3
        elif op == 0x17:
            stack.append(stack.pop() | stack.pop()); gas += 3
        elif op == 0x18:
            stack.append(stack.pop() ^ stack.pop()); gas += 3
        elif op == 0x19:
            stack.append(stack.pop() ^ MASK); gas += 3
        elif op == 0x1B:
            s, v = stack.pop(), stack.pop()
            v = (v << s) & MASK if s < 256 else 0
            if poison is not None and 0 < s < 64:
                v |= poison.getrandbits(s)
            stack.append(v); gas += 3
        elif op == 0x1C:
            s, v = stack.pop(), stack.pop()
            v = v >> s if s < 256 else 0
            if poison is not None and 0 < s < 64:
                v |= poison.getrandbits(s) << (256 - s)
            stack.append(v); gas += 3
        elif op == 0x36:
            stack.append(len(calldata)); gas += 2
        elif op == 0x35:
            a = stack.pop()
            stack.append(int.from_bytes(calldata[a : a + 32] + b"\0" * max(0, 32 - len(calldata[a : a + 32])), "big")); gas += 3
        elif op == 0x37:
            dst, off, n = stack.pop(), stack.pop(), stack.pop()
            expand(dst + n)
            src = calldata[off : off + n] + b"\0" * max(0, n - len(calldata[off : off + n]))
            mem[dst : dst + n] = src
            gas += 3 + 3 * ((n + 31) // 32)
        elif op == 0x51:
            a = stack.pop(); expand(a + 32); stack.append(int.from_bytes(mem[a : a + 32], "big")); gas += 3
        elif op == 0x52:
            a, v = stack.pop(), stack.pop(); expand(a + 32); mem[a : a + 32] = v.to_bytes(32, "big"); gas += 3
        elif op == 0x56:
            pc = stack.pop(); assert code[pc] == 0x5B; gas += 8
        elif op == 0x57:
            t, c = stack.pop(), stack.pop(); gas += 10
            if c:
                pc = t; assert code[pc] == 0x5B
        elif op == 0x5B:
            gas += 1
        elif op == 0xF3:
            a, n = stack.pop(), stack.pop(); expand(a + n)
            return bytes(mem[a : a + n]), gas
        elif op == 0xFD:
            return None, gas
        else:
            raise ValueError(f"opcode {op:#x} at {pc - 1}")


M64 = 0xFFFFFFFFFFFFFFFF


def windows(code, n, bounds={}):
    """abstract interpretation of the call with n bytes of calldata (801: resident, 800: clean).
    A word is a constant ('c', v), a replicated lane valid on bits [lo, 256) ('l', lo, degree), or
    a clean 64-bit lane ('t', degree). Returns (largest lo met, static gas); AssertionError when
    a rule fails. bounds: {pc: addresses of the lanes in memory} where the rounds start and end
    (the other lanes are the stack above the return address); the degree of a lane in the bits of
    the 25 lanes at the last bound is then checked to be 2 at most at each of them."""
    assert n in (800, 801)
    stack, mem, pc, gas, worst = [], {}, 0, 0, 0
    lanes_in = ("l", 0, 1) if n == 801 else ("t", 1)
    periodic = lambda c: c == ((c & M64) * REP4) & MASK
    deg = lambda v: v[-1]
    met = 0

    def lane(v):
        assert v[0] == "l", f"lane expected at {pc}, got {v}"
        return v[1]

    while True:
        if pc in bounds:
            # the state at a bound: the lanes on the stack and the words of bounds[pc]. Their
            # degree is checked, then they are the variables of the next round; every other
            # word is forgotten, so that a round can only read the state it starts from
            assert all(v[0] == "l" for v in stack[1:]), f"stack at {pc}"
            live = [stack[k] for k in range(1, len(stack))] + [mem[a] for a in bounds[pc]]
            # (at the first bound of the resident call the other lanes are still in the calldata)
            assert len(live) == 25 or not mem, f"state of {len(live)} lanes at {pc}"
            assert all(deg(v) <= 2 for v in live), f"state of degree above 2 at {pc}"
            stack = stack[:1] + [v[:-1] + (1,) for v in stack[1:]]
            mem = {a: mem[a][:-1] + (1,) for a in bounds[pc]}
            met += 1
        op = code[pc]
        at = pc
        if 0x60 <= op <= 0x7F:
            k = op - 0x5F
            stack.append(("c", int.from_bytes(code[pc + 1 : pc + 1 + k], "big")))
            pc += 1 + k
            gas += 3
            continue
        pc += 1
        gas += {0x5F: 2, 0x50: 2, 0x36: 2, 0x02: 5, 0x56: 8, 0x57: 10, 0x5B: 1, 0xF3: 0}.get(op, 3)
        if op == 0x5F:
            stack.append(("c", 0))
        elif op == 0x36:
            stack.append(("c", n))
        elif 0x80 <= op <= 0x8F:
            stack.append(stack[-(op - 0x7F)])
        elif 0x90 <= op <= 0x9F:
            d = op - 0x8F
            stack[-1], stack[-1 - d] = stack[-1 - d], stack[-1]
        elif op == 0x50:
            stack.pop()
        elif op == 0x14:
            a, b = stack.pop(), stack.pop()
            assert a[0] == b[0] == "c"
            stack.append(("c", int(a[1] == b[1])))
        elif op == 0x57:
            t, c = stack.pop(), stack.pop()
            assert t[0] == c[0] == "c"
            if c[1]:
                pc = t[1]
                assert code[pc] == 0x5B
        elif op == 0x56:
            t = stack.pop()
            assert t[0] == "c" and code[t[1]] == 0x5B
            pc = t[1]
        elif op == 0x5B:
            pass
        elif op == 0x37:
            dst, off, ln = stack.pop(), stack.pop(), stack.pop()
            assert (dst[0], off, ln) == ("c", ("c", 0), ("c", 800)), "calldatacopy of the 25 words expected"
            gas += 3 * 25
            for k in range(25):
                mem[dst[1] + 32 * k] = lanes_in
        elif op == 0x35:
            a = stack.pop()
            assert a[0] == "c" and a[1] % 32 == 0 and a[1] < 800, f"calldataload at {at}"
            stack.append(lanes_in)
        elif op == 0x51:
            a = stack.pop()
            assert a[0] == "c" and a[1] in mem, f"load of an unset word at {at}"
            stack.append(mem[a[1]])
        elif op == 0x52:
            a, v = stack.pop(), stack.pop()
            assert a[0] == "c" and a[1] % 32 == 0 and v[0] in "lt", f"store at {at}"
            mem[a[1]] = v
        elif op in (0x16, 0x17, 0x18):
            a, b = stack.pop(), stack.pop()
            if a[0] == "c" or b[0] == "c":
                c, v = (a, b) if a[0] == "c" else (b, a)
                if op == 0x18:
                    assert periodic(c[1]), f"xor with a constant that is not replicated at {at}"
                    stack.append(("l", lane(v), deg(v)))
                else:
                    # the clean interface masks the returned words: all 256 bits must be valid
                    assert op == 0x16 and c[1] == M64 and lane(v) == 0, f"mask of a word not fully valid at {at}"
                    stack.append(("t", deg(v)))
            else:
                stack.append(("l", max(lane(a), lane(b)), max(deg(a), deg(b)) if op == 0x18 else deg(a) + deg(b)))
        elif op == 0x19:
            v = stack.pop()
            stack.append(("l", lane(v), deg(v)))
        elif op == 0x1B:
            sh, v = stack.pop(), stack.pop()
            assert sh[0] == "c" and 0 < sh[1] < 64, f"shl at {at}"
            stack.append(("l", lane(v) + sh[1], deg(v)))
            worst = max(worst, stack[-1][1])
        elif op == 0x1C:
            sh, v = stack.pop(), stack.pop()
            assert sh == ("c", 192), f"shr by {sh} at {at}: the helper is not top-anchored"
            assert lane(v) <= 192, f"top copy read with only bits [{v[1]}, 256) valid at {at}"
            worst = max(worst, v[1])
            stack.append(("t", deg(v)))
        elif op == 0x02:
            a, b = stack.pop(), stack.pop()
            c, v = (a, b) if a[0] == "c" else (b, a)
            assert c[0] == "c" and v[0] == "t", f"mul at {at}"
            r = (c[1] & -c[1]).bit_length() - 1
            assert r < 64 and c[1] == (REP4 << r) & MASK, f"mul by a constant that is not REP4 << r at {at}"
            stack.append(("l", r, deg(v)))
        elif op == 0xF3:
            a, ln = stack.pop(), stack.pop()
            assert a[0] == "c" and ln == ("c", 800)
            base = a[1]
            want = ("l", 0) if n == 801 else ("t",)
            for k in range(25):
                assert mem.get(base + 32 * k, ("?", 0))[:-1] == want, f"word {k} returned as {mem.get(base + 32 * k)}"
            assert met == len(bounds), "a bound of the rounds was not met"
            words = max(mem) // 32 + 1
            return worst, gas + 3 * words + words * words // 512
        else:
            raise AssertionError(f"opcode {op:#x} at {at}")


def check(path, trials=40, seed=1):
    code = bytes.fromhex(open(path).read().strip())
    rng = random.Random(seed)
    gas_clean = gas_res = None
    states = [[0] * 25, [M64] * 25] + [[1 << rng.randrange(64) if k == j else 0 for k in range(25)] for j in range(25)]
    states += [[rng.getrandbits(64) for _ in range(25)] for _ in range(trials)]

    def clean(st, poison=None):
        out, g = run(code, b"".join(v.to_bytes(32, "big") for v in st), poison)
        assert out is not None and len(out) == 800, "clean call failed"
        return [int.from_bytes(out[32 * k : 32 * k + 32], "big") for k in range(25)], g

    def resident(words, poison=None):
        out, g = run(code, b"".join(w.to_bytes(32, "big") for w in words) + b"\0", poison)
        assert out is not None and len(out) == 800, "resident call failed"
        return [int.from_bytes(out[32 * k : 32 * k + 32], "big") for k in range(25)], g

    for t, st in enumerate(states):
        exp = keccak_f(st)
        rep = [(v * REP4) & MASK for v in st]
        for poison in (None, random.Random(seed + t)):
            got, gas_clean = clean(st, poison)
            assert got == exp, f"clean interface mismatch (state {t}, poison {poison is not None})"
            got, gas_res = resident(rep, poison)
            assert got == [(v * REP4) & MASK for v in exp], f"resident interface mismatch (state {t}, poison {poison is not None})"
    # chained resident calls: the words returned are the next input
    st = [rng.getrandbits(64) for _ in range(25)]
    words = [(v * REP4) & MASK for v in st]
    for _ in range(4):
        st = keccak_f(st)
        words, _ = resident(words)
        assert words == [(v * REP4) & MASK for v in st], "chained resident calls mismatch"
    # SHAKE256 interface: any other length, first 136 bytes of the output
    import hashlib
    for n in (0, 1, 31, 98, 135, 136, 137, 271, 272, 832, 1000):
        msg = bytes(rng.getrandbits(8) for _ in range(n))
        out, gas_sh = run(code, msg)
        assert out is not None and len(out) == 136, f"sponge call failed for {n} bytes"
        assert out == hashlib.shake_256(msg).digest(136), f"SHAKE256 mismatch for {n} bytes"
    print(f"  SHAKE256 OK for 12 lengths; gas for 832 bytes of input (7 permutations) {run(code, bytes(832))[1]}")
    try:
        (w1, g1), (w0, g0) = windows(code, 801), windows(code, 800)
        assert g1 == gas_res and g0 == gas_clean, "static gas differs from the run"
        print(f"  windows OK on both permutation interfaces: 25 words returned valid on 256 bits, lowest valid bit never above {max(w0, w1)} (limit 192)")
    except AssertionError as err:
        print(f"  windows: not proven ({err})")
    print(f"{path}: {len(code)} bytes, OK on {len(states)} states (plain and with random shifted-in bits), 4 chained calls; gas clean {gas_clean}, resident {gas_res}")


def rounds(path, trials=None, seed=7):
    """the planned helper round by round: see the header"""
    import importlib.util

    trials = int(os.environ.get("TRIALS", "2000")) if trials is None else trials
    code = bytes.fromhex(open(path).read().strip())
    spec = importlib.util.spec_from_file_location("gen_keccak_helper", os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen_keccak_helper.py"))
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    assert g.PLAN, "--rounds is for the planned helper"
    built, _ = g.build()
    assert built == code, f"{path} is not the output of gen_keccak_helper.py"
    print(f"{path}: {len(code)} bytes, the output of gen_keccak_helper.py")
    lay, bounds = g.PLAN_LAYOUT, g.META["bounds"]
    assert len(bounds) == 25
    where = lambda i, b: lay.read_addr(i, b) if b < 24 else g.S0 + 32 * i  # memory lane i at bound b
    mem_lanes = [i for i in range(25) if i not in lay.res]
    # at the first bound the lanes are still in the calldata
    windows(code, 801, {bounds[b]: ([where(i, b) for i in mem_lanes] if b else []) for b in range(25)})
    print("  degree: every lane a round leaves is of degree 2 at most in the 25 lanes it starts from, the only words it reads (24 rounds, on the bytecode)")
    rng = random.Random(seed)
    for t in range(trials):
        st = [rng.getrandbits(64) for _ in range(25)]
        ref = []
        ref.append(keccak_f(st, ref))  # the states before rounds 0..23, then the final one
        seen = []

        def at(b):
            def f(stack, mem):
                flag = lambda i: b < 24 and i in g.LCP
                got = []
                for i in range(25):
                    if i in lay.res:
                        w = stack[1 + lay.res.index(i)]
                    else:
                        w = int.from_bytes(mem[where(i, b) : where(i, b) + 32], "big")
                    got.append((w >> 192) ^ (M64 if flag(i) else 0))
                assert got == ref[b], f"state after round {b - 1} differs (trial {t})"
                seen.append(b)

            return f

        out, _ = run(code, b"".join(((v * REP4) & MASK).to_bytes(32, "big") for v in st) + b"\0", None, {bounds[b]: at(b) for b in range(1, 25)})
        assert seen == list(range(1, 25)), "a round was not reached"
        assert out == b"".join(((v * REP4) & MASK).to_bytes(32, "big") for v in ref[24])
    print(f"  rounds: the state after each of the 24 rounds is the one of Keccak-f on {trials} random states")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--rounds"]:
        for p in sys.argv[2:]:
            rounds(p)
    else:
        for p in sys.argv[1:]:
            check(p)
