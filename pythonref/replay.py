#!/usr/bin/env python3
# replay.py -- scalar references and the lane-by-lane replay of the eight-lane schedules
# (pythonref/sched.py), for n = 512 and n = 1024: used by model_ntt8.py, model_ntt1024.py
# and gen_falcon_vectors.py. Every function takes the sched instance S (sched512.S or
# sched1024.S) that carries the tables of its n.
#
# The replay runs a schedule on concrete coefficients, checks every lane against the
# per-coefficient bound of the analysis after every step, every REDC for lane locality and
# every Barrett for its input range.
q = 12289
R = 1 << 16
QINV = (-pow(q, -1, R)) % R


def redc(x):
    assert 0 <= x < 1 << 32
    m = ((x & 0xFFFF) * QINV) & 0xFFFF
    s = x + m * q
    assert s < 1 << 32, "REDC not lane-local"
    return s >> 16


def barrett(x):
    assert 0 <= x < 1 << 19
    return x - ((x * 21) >> 18) * q


# ---------- scalar references (the loops of ZKNOX_NTT.sol, psirev tables) ----------
def ref_fw(S, a):
    """the full NTT: layers t = n/2 .. 1"""
    N = S.N
    a, t, m = a[:], N, 1
    while m < N:
        t >>= 1
        for i in range(m):
            z = S.FW[m + i]
            for j in range(2 * i * t, 2 * i * t + t):
                U, V = a[j], a[j + t] * z % q
                a[j], a[j + t] = (U + V) % q, (U - V) % q
        m <<= 1
    return a


def ref_inv(S, a):
    """the full inverse NTT, scaled by n^-1"""
    N = S.N
    a, t, m = a[:], 1, N
    while m > 1:
        h = m >> 1
        for i in range(h):
            z = S.INV[h + i]
            for j in range(2 * i * t, 2 * i * t + t):
                U, V = a[j], a[j + t]
                a[j], a[j + t] = (U + V) % q, (U - V) * z % q
        t <<= 1
        m >>= 1
    return [x * S.NINV % q for x in a]


def ref_fw_aligned(S, a):
    """the aligned layers only (t = n/2 .. 8): residue w (coefficients 8w .. 8w + 7 of the
    result) holds a mod (X^8 - zeta_w), the subring form the verifiers take their key in"""
    N = S.N
    a, t, m = a[:], N, 1
    while m < N // 8:
        t >>= 1
        for i in range(m):
            z = S.FW[m + i]
            for j in range(2 * i * t, 2 * i * t + t):
                U, V = a[j], a[j + t] * z % q
                a[j], a[j + t] = (U + V) % q, (U - V) % q
        m <<= 1
    return a


def ref_inv_aligned(S, a):
    """inverse of ref_fw_aligned (layers t = 8 .. n/2, scaled by (n/8)^-1)"""
    N = S.N
    a, t, m = a[:], 8, N // 8
    while m > 1:
        h = m >> 1
        for i in range(h):
            z = S.INV[h + i]
            for j in range(2 * i * t, 2 * i * t + t):
                U, V = a[j], a[j + t]
                a[j], a[j + t] = (U + V) % q, (U - V) * z % q
        t <<= 1
        m >>= 1
    return [x * S.NAINV % q for x in a]


def ref_submul(a, b, zeta):
    """a * b in Z_q[X] / (X^8 - zeta)"""
    c = [0] * 8
    for i in range(8):
        for j in range(8):
            if i + j < 8:
                c[i + j] = (c[i + j] + a[i] * b[j]) % q
            else:
                c[i + j - 8] = (c[i + j - 8] + a[i] * b[j] * zeta) % q
    return c


def ref_product(S, s2, h):
    """s1 = INTT(NTT(s2) o NTT(h)) through the subring form: the key is ref_fw_aligned(h)"""
    A, B = ref_fw_aligned(S, s2), ref_fw_aligned(S, h)
    c = sum((ref_submul(A[8 * w : 8 * w + 8], B[8 * w : 8 * w + 8], S.ZETA[w]) for w in range(S.N // 8)), [])
    return ref_inv_aligned(S, c)


def subring_key(S, h):
    """the key the eight-lane verifiers take (before packing): the aligned layers of NTT
    applied to h"""
    return ref_fw_aligned(S, h)


def pack_key(S, key):
    """the compact key the verifiers take: word u holds the residues 2u and 2u + 1 of the
    subring form interleaved, field 2j + s = coefficient j of residue 2u + s"""
    return [sum(key[8 * (2 * u + s) + j] << (16 * (2 * j + s)) for j in range(8) for s in (0, 1)) for u in range(S.N // 16)]


def unpack_key(S, words):
    return [(words[w >> 1] >> (16 * (2 * j + (w & 1)))) & 0xFFFF for w in range(S.N // 8) for j in range(8)]


def compact(S, a):
    """the compact form: coefficient 16c + i in field i of word c"""
    return [sum(a[16 * c + i] << (16 * i) for i in range(16)) for c in range(S.N // 16)]


# ---------- the kernel word and the replay ----------
W256 = (1 << 256) - 1


def kernel_word(A, B, zm):
    """one word of the product kernel as emitted: A the eight lanes (after the Barrett),
    B the eight key fields (< q), zm = zeta_w R mod q; lo = mul(W, K), mm = mulmod(W, K,
    2^256 - 1), hi = mm - lo - [mm < lo] (the high word of the 512-bit product), lanes
    kept apart (each a sum of at most eight products below 2^32), REDC(hi) * zm + lo, REDC"""
    assert all(0 <= y < q for y in B), "key field not below q"
    W = sum(x << (32 * k) for k, x in enumerate(A))
    K = sum(y << (32 * j) for j, y in enumerate(B))
    lo, mm = (W * K) & W256, (W * K) % W256
    hi = (mm - lo - (mm < lo)) % (1 << 256)
    assert hi == (W * K) >> 256
    out = []
    for k in range(8):
        acc = sum(A[k - j] * B[j] for j in range(k + 1))
        wrap = sum(A[k - j + 8] * B[j] for j in range(k + 1, 8))
        assert acc < 1 << 32 and wrap < 1 << 32
        assert (lo >> (32 * k)) & 0xFFFFFFFF == acc and (hi >> (32 * k)) & 0xFFFFFFFF == wrap
        out.append(redc(acc + redc(wrap) * zm))
    return out


def run(S, steps, biases, a, key=None):
    """concrete replay of a schedule; `biases` in step order as returned by S.analyze"""
    N = S.N
    a = a[:]
    bi = iter(biases)
    bounds = [q - 1] * N
    for st in steps:
        kind = st[0]
        if kind == "ct":
            t, k = st[1], next(bi)
            m = N // (2 * t)
            for i in range(m):
                z = S.FWM[m + i]
                for j in range(2 * i * t, 2 * i * t + t):
                    r = redc(a[j + t] * z)
                    assert r <= k * q
                    a[j], a[j + t] = a[j] + r, a[j] + k * q - r
        elif kind == "gs":
            t, red, k = st[1], st[2], next(bi)
            h = N // (2 * t)
            for i in range(h):
                z = S.INVM[h + i]
                for j in range(2 * i * t, 2 * i * t + t):
                    U, V = a[j], a[j + t]
                    assert V < k * q
                    s = U + V
                    a[j], a[j + t] = barrett(s) if red else s, redc((U + k * q - V) * z)
        elif kind == "bar":
            a = [barrett(x) for x in a]
        elif kind == "condq":
            assert max(a) < 2 * q
            a = [x - q if x >= q else x for x in a]
        elif kind == "pw16":
            a = [redc(x * y) for x, y in zip(a, key)]
        elif kind == "sub":
            # the SWAR kernel on each word: the 512-bit product of the word by the key lanes
            # split into lo (lane k = sum_{j <= k} a_{k-j} b_j) and hi (lane k = the wrap,
            # sum_{j > k} a_{k-j+8} b_j), REDC(hi) * zetaM + lo, REDC
            out = []
            for w in range(N // 8):
                out += kernel_word(a[8 * w : 8 * w + 8], key[8 * w : 8 * w + 8], S.ZETAM[w])
            a = out
        elif kind == "fold":
            cs, cd, k = st[1], st[2], next(bi)
            H = N // 2
            out = a[:]
            for j in range(H):
                assert a[j + H] < k * q
                out[j] = redc((a[j] + a[j + H]) * cs)
                out[j + H] = redc((a[j] + k * q - a[j + H]) * cd)
            a = out
        S.apply(st, bounds)
        assert all(x <= b for x, b in zip(a, bounds)), f"{kind}: lane above its bound"
    return a
