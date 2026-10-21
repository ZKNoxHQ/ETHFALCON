#!/usr/bin/env python3
# sched.py -- exact lane-bound analysis for the eight-lane Falcon transforms (q = 12289,
# n = 512 or 1024), shared by the generators (gen_ntt8.py, gen_ntt1024.py), the replays
# (model_ntt8.py, model_ntt1024.py) and the vector generators. sched1024.py and sched512.py
# are the two instances.
#
# Bounds are tracked PER COEFFICIENT (n inclusive maxima) with the actual twiddle of every
# butterfly, instead of one bound per layer with twiddle q - 1:
#   CT  t <= floor((M_hi z + (R - 1) q) / R),  lo' <= M_lo + t,  hi' <= M_lo + kq
#   GS  d <= M_lo + kq,  hi' <= floor((d z + (R - 1) q) / R),  lo' <= M_lo + M_hi
# k is the smallest multiple of q above every t (CT) or every M_hi (GS) of the layer, REDC
# lane locality (x + (R - 1) q < 2^32) is asserted, Barrett M = 21 is bounded by its exact
# prefix maximum (inputs < 2^19: quotient < 32, x * 21 < 2^32).
#
# Steps: ("ct", t) ("gs", t, sums reduced by Barrett) ("bar",) ("condq",) ("sub",) (the
# subring kernel: lane k of the low word of the 512-bit product sums a_{k-j} b_j over
# j <= k, lane k of the high word (the wrap) sums a_{k-j+8} b_j over j > k, both below 2^32,
# then REDC(wrap) * zeta R + acc, REDC) and ("fold", cs, cd, out_max) (the last inverse layer
# with the scaling folded).
import itertools

q = 12289
R = 1 << 16
LANE = 1 << 32
QINV = (-pow(q, -1, R)) % R
assert QINV == 12287
BLIM = 1 << 19
PREFIX_MAX = []
_b = 0
for _y in range(BLIM):
    _b = max(_b, _y - ((_y * 21) >> 18) * q)
    PREFIX_MAX.append(_b)


class Infeasible(Exception):
    pass


def redc_max(x):
    if x + (R - 1) * q >= LANE:
        raise Infeasible("REDC not lane-local")
    return (x + (R - 1) * q) >> 16


def barrett_max(x):
    if x >= BLIM:
        raise Infeasible("Barrett range")
    return PREFIX_MAX[x]


def ceil_q(x):
    return -(-x // q)


# reduction placements found by search() (python3 pythonref/sched<n>.py --search)
FOUND = {
    1024: {"NTT_BARS": (1,), "INTT_PRE": (), "INTT_RED": (8, 64), "PROD_PRE": (), "PROD_RED": (32, 256)},
    512: {"NTT_BARS": (), "INTT_PRE": (), "INTT_RED": (8, 64), "PROD_PRE": (), "PROD_RED": (32, 128)},
}


class Sched:
    """the tables and the analysis for one n: psi_rev[i] = psi^brv(i) with psi = 7 (n = 1024,
    brv over 10 bits) or 49 (n = 512, 9 bits), the convention of ZKNOX_NTT.sol"""

    def __init__(self, N):
        assert N in (512, 1024)
        self.q, self.R, self.N, self.LANE, self.QINV, self.BLIM = q, R, N, LANE, QINV, BLIM
        bits = N.bit_length() - 1
        psi = pow(7, 2048 // (2 * N), q)
        assert pow(psi, N, q) == q - 1
        self.FW = [pow(psi, int(format(i, f"0{bits}b")[::-1], 2), q) for i in range(N)]
        self.INV = [pow(x, -1, q) for x in self.FW]
        self.FWM = [(x * R) % q for x in self.FW]
        self.INVM = [(x * R) % q for x in self.INV]
        self.NINV = pow(N, -1, q)
        self.CN = (self.NINV * R) % q  # REDC(s CN) = s / n
        self.DN = (self.INV[1] * self.NINV * R) % q
        # the product runs the aligned layers only (t = n/2 .. 8): the words are then the
        # residues mod X^8 - zeta_w (zeta_2u = FW[n/16 + u], zeta_2u+1 = -FW[n/16 + u]),
        # multiplied in that ring by the key in the same form; the inverse scales by
        # (n/8)^-1, and the kernel's REDC leaves R^-1 on the values, compensated in the fold
        self.ZETA = [self.FW[N // 16 + w // 2] if w % 2 == 0 else (q - self.FW[N // 16 + w // 2]) % q for w in range(N // 8)]
        self.ZETAM = [(z * R) % q for z in self.ZETA]
        self.NAINV = pow(N // 8, -1, q)
        self.CNR = (self.NAINV * R * R) % q
        self.DNR = (self.INV[1] * self.NAINV * R * R) % q
        # the fold of the product must leave lanes below 2q: they are stored as 2q - s1_i
        # (in (0, 2q]) on 16-bit fields, the sampler reduces the sum once
        self.CPL = 2 * q - 1
        self.FW_ALIGNED = [("ct", t) for t in [N // 2 >> i for i in range(bits - 3)]]
        self.INV_LAYERS = tuple(1 << i for i in range(bits - 1))
        self.PROD_INV_LAYERS = tuple(1 << i for i in range(3, bits - 1))
        for k, v in FOUND[N].items():
            setattr(self, k, v)

    # ---- one step on the bound vector ----
    def apply(self, st, M):
        """one step on the bound vector M (in place); returns (biases, label)"""
        N = self.N
        kind = st[0]
        if kind == "ct":
            t = st[1]
            m = N // (2 * t)
            tm = 0
            for i in range(m):
                z = self.FWM[m + i]
                for j in range(2 * i * t, 2 * i * t + t):
                    tm = max(tm, redc_max(M[j + t] * z))
            k = ceil_q(tm)
            for i in range(m):
                z = self.FWM[m + i]
                for j in range(2 * i * t, 2 * i * t + t):
                    lo = M[j]
                    M[j] = lo + redc_max(M[j + t] * z)
                    M[j + t] = lo + k * q
            return [k], f"ct t={t} bias {k}q"
        if kind == "gs":
            t, red = st[1], st[2]
            h = N // (2 * t)
            k = ceil_q(max(M[j + t] for j in range(N) if (j // t) % 2 == 0) + 1)
            for i in range(h):
                z = self.INVM[h + i]
                for j in range(2 * i * t, 2 * i * t + t):
                    lo, hi = M[j], M[j + t]
                    M[j] = barrett_max(lo + hi) if red else lo + hi
                    M[j + t] = redc_max((lo + k * q) * z)
            return [k], f"gs t={t} bias {k}q" + (" sums Barrett" if red else "")
        if kind == "bar":
            M[:] = [barrett_max(x) for x in M]
            return [], "Barrett"
        if kind == "condq":
            if max(M) >= 2 * q:
                raise Infeasible("cond -q needs lanes < 2q")
            M[:] = [min(x, q - 1) for x in M]
            return [], "cond -q"
        if kind == "pw16":
            M[:] = [redc_max(x * 0xFFFF) for x in M]
            return [], "pointwise (16-bit key)"
        if kind == "sub":
            # product in Z_q[X] / (X^8 - zeta_w) on each word, key fields < q: lane k of the
            # low word of the 512-bit product sums a_{k-j} b_j over j <= k, lane k of the high
            # word (the wrap) sums a_{k-j+8} b_j over j > k; both below 2^32 (asserted by
            # redc_max), so the lanes of mul / mulmod stay apart; REDC(wrap) * zetaM + acc, REDC
            out = []
            for w in range(N // 8):
                A = M[8 * w : 8 * w + 8]
                for kk in range(8):
                    acc = (q - 1) * sum(A[: kk + 1])
                    wrap = (q - 1) * sum(A[kk + 1 :])
                    t = acc + redc_max(wrap) * self.ZETAM[w] if wrap else acc
                    out.append(redc_max(t))
            M[:] = out
            return [], "subring product (key < q)"
        if kind == "fold":
            cs, cd, out_max = st[1], st[2], st[3]
            H = N // 2
            k = ceil_q(max(M[H:]) + 1)
            for j in range(H):
                lo, hi = M[j], M[j + H]
                M[j] = redc_max((lo + hi) * cs)
                M[j + H] = redc_max((lo + k * q) * cd)
            if max(M) > out_max:
                raise Infeasible("fold output")
            return [k], f"gs t={H} folded, bias {k}q"
        raise ValueError(kind)

    def analyze(self, steps, M=None):
        """returns (biases in step order, [(label, max bound)], final bound vector)"""
        M = [q - 1] * self.N if M is None else M[:]
        biases, log = [], []
        for st in steps:
            b, label = self.apply(st, M)
            biases += b
            log.append((label, max(M)))
        return biases, log, M

    # ---- schedules ----
    def fw_inword(self, bars):
        s = []
        for t in (4, 2, 1):
            if t in bars:
                s.append(("bar",))
            s.append(("ct", t))
        return s

    def inv_part(self, pre, red, layers=None):
        s = []
        for t in self.INV_LAYERS if layers is None else layers:
            if t in pre:
                s.append(("bar",))
            s.append(("gs", t, t in red))
        return s

    def spec_ntt(self, bars):
        return self.FW_ALIGNED + self.fw_inword(bars) + [("bar",), ("condq",)]

    def spec_intt(self, pre, red):
        return self.inv_part(pre, red) + [("fold", self.CN, self.DN, LANE - 1), ("bar",), ("condq",)]

    def spec_product(self, pre, red):
        # the Barrett belongs to the kernel (lanes < 2q before the products)
        return self.FW_ALIGNED + [("bar",), ("sub",)] + self.inv_part(pre, red, self.PROD_INV_LAYERS) + [("fold", self.CNR, self.DNR, self.CPL)]

    def reduction_cost(self, fwbars, pre, red):
        """word operations spent in reductions: a Barrett of all words costs n/8, the sums
        of an in-word layer n/8 (one per word), the sums of an aligned layer n/16"""
        W = self.N // 8
        return W * len(fwbars) + W * len(pre) + sum(W if t < 8 else W // 2 for t in red)

    def schedules(self):
        return {
            "ntt": self.analyze(self.spec_ntt(self.NTT_BARS)),
            "intt": self.analyze(self.spec_intt(self.INTT_PRE, self.INTT_RED)),
            "product": self.analyze(self.spec_product(self.PROD_PRE, self.PROD_RED)),
        }

    # ---- placement search ----
    def _search_inverse(self, M0, tail, layers=None):
        layers = self.INV_LAYERS if layers is None else layers
        W = self.N // 8
        best = [10**9, None]

        def feasible(M, li):
            steps = []
            for t in layers[li:]:
                steps += ([("bar",)] if t < 8 else []) + [("gs", t, True)]
            try:
                self.analyze(steps + tail, M)
                return True
            except Infeasible:
                return False

        def dfs(M, li, c, pre, red):
            if c >= best[0]:
                return
            if li == len(layers):
                try:
                    self.analyze(tail, M)
                except Infeasible:
                    return
                best[0], best[1] = c, (tuple(pre), tuple(red))
                return
            t = layers[li]
            for p in (False, True) if t < 8 else (False,):
                for r in (False, True):
                    st = ([("bar",)] if p else []) + [("gs", t, r)]
                    try:
                        _, _, nM = self.analyze(st, M)
                    except Infeasible:
                        continue
                    if li + 1 < len(layers) and not feasible(nM, li + 1):
                        continue
                    dc = (W if p else 0) + ((W if t < 8 else W // 2) if r else 0)
                    dfs(nM, li + 1, c + dc, pre + ([t] if p else []), red + ([t] if r else []))

        dfs(M0, 0, 0, [], [])
        return best

    def search(self):
        res = []
        for r in range(4):
            for bars in itertools.combinations((4, 2, 1), r):
                try:
                    self.analyze(self.spec_ntt(bars))
                    res.append((self.N // 8 * len(bars), bars))
                except Infeasible:
                    pass
        print("NTT      Barretts before in-word layers:", min(res))
        c, (pre, red) = self._search_inverse([q - 1] * self.N, [("fold", self.CN, self.DN, LANE - 1), ("bar",), ("condq",)])
        print("INTT     cost", c, "pre", pre, "red", red)
        _, _, M = self.analyze(self.FW_ALIGNED + [("bar",), ("sub",)])
        c, sol = self._search_inverse(M, [("fold", self.CNR, self.DNR, self.CPL)], self.PROD_INV_LAYERS)
        print("PRODUCT  cost", c, "pre", sol[0], "red", sol[1])

    def main(self, argv):
        if "--search" in argv:
            self.search()
            return
        W = self.N // 8
        for name, (b, log, _) in self.schedules().items():
            cost = {
                "ntt": self.reduction_cost(self.NTT_BARS, (), ()),
                "intt": self.reduction_cost((), self.INTT_PRE, self.INTT_RED),
                "product": self.reduction_cost((), self.PROD_PRE, self.PROD_RED),
            }[name] + W
            print(name, "biases", b, "reduction cost", cost)
            for label, m in log:
                print(f"   {label:<32} {m:>7}  {m / q:.3f} q")
