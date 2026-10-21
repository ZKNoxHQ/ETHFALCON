#!/usr/bin/env python3
# model_sampler.py -- 256-bit replay of the grouped path of hashToPointNormS1c
# (src/ZKNOX_falcon_core8.sol, shared by the Falcon-512 and Falcon-1024 verifiers): sixteen
# candidates (four state lanes) at a time, on 16-bit fields from end to end, against the
# scalar definition
#     sum over accepted candidates t of centred((t - s1_i) mod q)^2
# with s1 given as c_i = 2q - x_i, x_i < 2q congruent to s1_i (falconProduct8,
# falconProduct1024), for random groups with any number of rejections, s1 over its whole
# domain, arbitrary 16-bit garbage in the fields a group reads but does not count (past the
# end of s1), and the block schedule with its carried lanes, for n = 512 and n = 1024.
#
#   python3 pythonref/model_sampler.py
import hashlib
import random

q = 12289
W = (1 << 256) - 1


def rep(v):
    return sum(v << (16 * k) for k in range(16))


def shl(s, x):
    return (x << s) & W if s < 256 else 0


def shr(s, x):
    return x >> s if s < 256 else 0


def sub(a, b):
    return (a - b) & W


def add(a, b):
    return (a + b) & W


def mul(a, b):
    return (a * b) & W


# constants of the Solidity sampler
T7FFF = rep(0x7FFF)
T0FFB = rep(0x0FFB)
T8000 = rep(0x8000)
MF = rep(0xF)
M1 = rep(1)
M14 = rep(14)
Q16 = rep(q)
CQ15 = rep(0x8000 - q)  # bit 15 of x + CQ15 set iff x >= q (x < 2^15)
CEN16 = rep(0x8000 - 6145)  # bit 15 of x + CEN16 set iff x >= 6145
M16LO = sum(0xFFFF << (32 * k) for k in range(8))
M32LO = sum(0xFFFFFFFF << (64 * k) for k in range(4))
M64LO = sum(0xFFFFFFFFFFFFFFFF << (128 * k) for k in range(2))
M16HI = shl(16, M16LO)
M32HI = shl(32, M32LO)
M64HI = shl(64, M64LO)


def reject_bits(L):
    """bit 15 of a field set iff the candidate is >= 5q = 61445"""
    return add(L & T7FFF, T0FFB) & L & T8000


def drop_field(L, f):
    """f: a single bit (bit 15 of a field); the fields above it move down"""
    return (L & sub(shr(15, f), 1)) | shr(16, L & (W ^ sub(shl(1, f), 1)))


def mod_q16(L):
    """t mod q on sixteen fields, t < 5q: quotient estimate from t >> 12 (q = 3 * 2^12 + 1)
    off by at most one, then one conditional -q"""
    u = shr(12, L) & MF
    a = shr(5, mul(add(u, M1), 11)) & MF  # floor((u + 1) / 3)
    b = shr(4, add(u, M14)) & M1  # [u >= 2]
    j = sub(a, b)  # in {floor(t / q), floor(t / q) - 1}, never above the true quotient
    r = sub(L, mul(j, q))  # < 2q
    return cond_q(r)


def cond_q(x):
    """x - q on the fields with x >= q, x < 2q"""
    return sub(x, mul(shr(15, add(x, CQ15) & T8000), q))


def fold(x):
    """|centred x| for x < q: q - x when x >= 6145"""
    f = add(x, CEN16) & T8000
    m = f | sub(f, shr(15, f))
    return x ^ (m & (x ^ sub(Q16, x)))


def rev16(v):
    f = shl(128, v) | shr(128, v)
    f = shl(64, f & M64LO) | shr(64, f & M64HI)
    f = shl(32, f & M32LO) | shr(32, f & M32HI)
    return shl(16, f & M16LO) | shr(16, f & M16HI)


def sum_squares(v):
    """v: sixteen fields below 2^13"""
    f = rev16(v)
    ne = shr(224, mul(v & M16LO, shr(16, f) & M16LO))
    no = shr(224, mul(shr(16, v) & M16LO, f & M16LO))
    return ne + no


K3Q = rep(0x8000 - (3 * q - 0x8000))  # with bit 15 of t: t >= 3q


def sub_3q(L):
    """t - 3q on the fields with t >= 3q (t < 5q): bit 15 set and low 15 bits >= 3q - 2^15"""
    f = add(L & T7FFF, K3Q) & L & T8000
    return sub(L, mul(shr(15, f), 3 * q))


def group(L, cword, i, nmax=1024):
    """the grouped path on one word of sixteen candidates (already byte-swapped), cword the
    sixteen fields 2q - x from index i; returns (norm contribution, candidates counted);
    every rejected field is dropped, the outputs past nmax are not counted"""
    b = reject_bits(L)
    cnt = 16
    while b:
        f = b & sub(0, b)
        L = drop_field(L, f)
        b = shr(16, b & (W ^ sub(shl(1, f), 1)))
        cnt -= 1
    if i + cnt > nmax:
        cnt = nmax - i
    x = mod_q16(add(sub_3q(L), cword))  # < 5q
    v = fold(x) & sub(shl(shl(4, cnt), 1), 1)
    return sum_squares(v), cnt


def scalar(t, c):
    x = (t % q + c) % q
    return x * x if x <= 6144 else (q - x) * (q - x)


def check_groups(rng, trials):
    for _ in range(trials):
        nrej = rng.choice([0, 0, 0, 1, 1, 2, 3, 4, 7, 16])
        rej = rng.sample(range(16), nrej)
        cands = [rng.randrange(61445, 1 << 16) if k in rej else rng.randrange(61445) for k in range(16)]
        if rng.random() < 0.2:
            cands = [c if k in rej else rng.choice([0, 61444, q, 2 * q, 3 * q, 4 * q, q - 1, 2 * q - 1, 3 * q - 1, 4 * q - 1, 12288 * 5 - 1, 8191, 8192, 16383, 16384, 20479, 20480, 32767, 32768, 36866, 36867]) for k, c in enumerate(cands)]
        s1 = [rng.randrange(2 * q) for _ in range(16)]  # x_i < 2q, any residue
        if rng.random() < 0.1:
            s1 = [rng.choice([0, 1, q - 1, q, q + 1, 2 * q - 1, 6144, 6145, q + 6144, q + 6145]) for _ in range(16)]
        cw = sum((2 * q - s) << (16 * k) for k, s in enumerate(s1))
        L = sum(c << (16 * k) for k, c in enumerate(cands))
        nmax = rng.choice([512, 1024])
        i = rng.choice([0, 300, nmax - 16, nmax - 15, nmax - 14, nmax - 4, nmax - 1])
        got = group(L, cw, i, nmax)
        accepted = [c for c in cands if c < 61445][: max(0, nmax - i)]
        assert got[1] == len(accepted)
        exp = sum(scalar(t, 2 * q - s) for t, s in zip(accepted, s1))
        assert got[0] == exp, (cands, s1, i, got, exp)
        # garbage above the counted fields must not matter: alter the unused s1 fields
        if len(accepted) < 16:
            cw2 = cw | (rng.getrandbits(16 * (16 - len(accepted))) << (16 * len(accepted)))
            assert group(L, cw2, i, nmax)[0] == exp


def hash_candidates(salt, msg):
    out = hashlib.shake_256(salt + msg).digest(136 * 40)
    return [int.from_bytes(out[2 * k : 2 * k + 2], "big") for k in range(68 * 40)]


def sampler(salt, msg, s1, n):
    """the scalar definition: hashToPointNIST consumed on the fly"""
    cands = hash_candidates(salt, msg)
    i = norm = 0
    for t in cands:
        if t < 61445:
            norm += scalar(t, q - s1[i])
            i += 1
            if i == n:
                return norm
    raise AssertionError


def sampler_grouped(salt, msg, s1, n):
    """the block schedule of the contract: four lanes per group, the lanes left at the end
    of a block carried in front of the next one"""
    cands = hash_candidates(salt, msg)
    cw = [sum((2 * q - s1[16 * c + k]) << (16 * k) for k in range(16)) for c in range(n // 16)] + [rng_garbage()] * 2

    def cread(i):
        # sixteen fields from index i, unaligned, garbage past the end
        ptr, sh = i >> 4, 16 * (i & 15)
        return shr(sh, cw[ptr]) | shl(256 - sh, cw[ptr + 1])

    i = norm = 0
    carry = []
    for blk in range(40):
        lanes = carry + [cands[68 * blk + 4 * l : 68 * blk + 4 * l + 4] for l in range(17)]
        ng = len(lanes) // 4
        for g in range(ng):
            fields = sum(lanes[4 * g : 4 * g + 4], [])
            L = sum(c << (16 * k) for k, c in enumerate(fields))
            r = group(L, cread(i), i, n)
            norm += r[0]
            i += r[1]
            if i == n:
                return norm
        carry = lanes[4 * ng :]
    raise AssertionError


_grng = random.Random(99)


def rng_garbage():
    return _grng.getrandbits(256)


def main():
    rng = random.Random(1024)
    check_groups(rng, 20000)
    print("20000 groups: SWAR path == scalar definition (0 to 16 rejections, groups past the nth output, n = 512 and 1024)")
    for n in (512, 1024):
        for _ in range(40):
            salt = bytes(rng.getrandbits(8) for _ in range(40))
            msg = bytes(rng.getrandbits(8) for _ in range(rng.choice([0, 1, 32, 95, 96, 97, 200, 500])))
            s1 = [rng.randrange(2 * q) for _ in range(n)]
            assert sampler_grouped(salt, msg, s1, n) == sampler(salt, msg, s1, n)
        print(f"n = {n}: 40 hash-to-point runs: block schedule with carried lanes == scalar definition")


if __name__ == "__main__":
    main()
