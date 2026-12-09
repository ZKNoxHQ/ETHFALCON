#!/usr/bin/env python3
# gen_keccak_helper.py -- a Keccak-f[1600] helper contract of our own, in the
# same "Q-form" as the Fireblocks helper (each 64-bit lane replicated four
# times in a 256-bit word, so that a rotation needs no mask), with three
# calldata interfaces:
#
#   800 bytes  25 clean lanes in, 25 clean lanes out
#   801 bytes  25 replicated lanes (+ one ignored byte) in, replicated out
#   other      SHAKE256 of the calldata, first 136 bytes of output
#
#   python3 pythonref/gen_keccak_helper.py > test/f1600_zknox.hex      (about three minutes)
#   python3 pythonref/check_keccak_helper.py test/f1600_zknox.hex      (mini-EVM check, windows, gas)
#
# The generated helper (TOP=1 PLAN=1, the defaults)
# -------------------------------------------------
# Valid copies are anchored at the TOP of the word. A word is valid on bits
# [lo, 256): there it holds the periodic image of its lane. rotl by r is
# shl(r, X) (two opcodes), which moves lo up by r and leaves the top of the
# word valid; the theta rotation shl(1, C) costs one bit, where shr(63, C)
# cost a copy and had every theta word re-replicated. A round moves lo up by
# 63 at most (1 for theta, 62 for the largest rho), so three rounds fit in
# the 192 bits below the top copy. Every third round (FUSE, rounds 3..21) rho
# rebuilds the lanes from their top copy and rotates them in the same
# multiplication, mul(shr(192, X), REP4 << r): 8 gas more than the shift
# alone. The last round replicates its outputs, mul(shr(192, X), REP4), so
# the 25 words returned are valid on all 256 bits. check_keccak_helper.py
# proves these windows on the bytecode.
#
# The 24 rounds are straight-line and laid out by a planner (see PLAN below):
# eleven lanes live on the stack for the whole permutation, the fourteen
# others in memory (25 words in all: a lane written before it is read
# alternates between its own word and the word a resident lane leaves free).
# The resident call reads its lanes straight from the calldata in round 0.
#
# Options (environment):
#   PLAN=0   the template rounds of the former generator (below), with TOP=1
#            their rotations by shl and the re-replication merged into rho
#   TOP=0    (with PLAN=0) the helper of 2026-10-21, byte for byte (code hash
#            0xcb38a39a...): rho as shr(64 - r, X), valid copies at the bottom,
#            theta words re-replicated every round, lanes every REREP rounds
#   PRES, SIGMA   resident lanes (deepest first) and order of the rows of chi
#   LCPI / LCP    lane-complementing pattern: index in LCP_FIXED, or lanes
#   FUSE     rounds whose rho re-replicates
#   BEAM, BSLACK  partial plans kept after each row, slack on their cost
#
# The former generator (PLAN=0), kept so that the earlier helpers stay
# reproducible: fifteen lanes live in memory (ten of them alternate between
# two buffers, the five others are updated in place); ten lanes live on the
# stack for the whole permutation (RES below), under the replication
# constant. The column parities, the theta words and the five lanes of the
# row being written are the other values on the stack, placed by a symbolic
# stack tracker that emits the DUP/SWAP it needs and refuses any depth beyond
# 16. The orders in which the theta words, the lanes of a row and the outputs
# of a row are produced are searched (all permutations) for the cheapest
# emission, once per kind of round.
#
# Options of the former generator:
#   RHO2=1   rho as a single shr(64 - r, X) (two opcodes): copies 0..2 come out
#            valid, copy 3 keeps only the low r bits of the rotation; one valid
#            copy is lost per rotation. RHO2=0 RHO4=1 is the former
#            shr(64, shl(r, X)) (four opcodes, copy 3 zero), RHO2=0 RHO4=0 the
#            full seven-opcode rotation
#   REREP=3  the lanes are re-replicated from copy 0 every REREP rounds (the
#            theta words every round, so that a lane loses exactly one copy per round)
#   RES=1    ten lanes stay on the stack (RESL=i,j,... picks them, deepest
#            first): a lane (x, y) is read by rho/pi in output row 2x + 3y mod 5
#            and written back in row y; when the read comes first (x + y = 0
#            mod 5, or y = 4) one slot holds the old value and then the new one,
#            which takes its slot. Saves the two loads and the store of each
#   LC=1     lanes {0, 5, 8, 14, 16, 20} stored complemented (7 NOTs per round)
#   DORD, RP, CHI  fix the theta-2 / row / chi orders instead of searching
import os
import sys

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
M64 = 0xFFFFFFFFFFFFFFFF

# memory: the state (25 words, the home of every lane) first, then the second
# buffer of the ten lanes that rho/pi reads after chi has written them (the
# others are updated in place), the sponge scratch and output after them
S0 = 0x000  # 25 words
S1 = 0x320  # 10 words
SCR = 0x460  # 136-byte block scratch (5 words)
OUT = 0x560  # squeeze output (5 words)
# lane (x, y) is read by rho/pi in output row 2x + 3y mod 5 and written by chi in
# row y: when the write comes first the lane alternates between S0 and S1
ALT = tuple(i for i in range(25) if (2 * (i % 5) + 3 * (i // 5)) % 5 > i // 5)
assert len(ALT) == 10

# TOP=1: valid copies anchored at the top of the word (see the header)
TOP = os.environ.get("TOP", "1") == "1"
RHO2 = os.environ.get("RHO2", "1") == "1"
RHO4 = (RHO2 or os.environ.get("RHO4", "1") == "1") and not TOP
MASK256 = (1 << 256) - 1
# rounds whose rho re-replicates the lanes (TOP): at most three rounds apart,
# the first one at round 3 at the latest, the last one at round 21 at the earliest
FUSE_ROUNDS = tuple(int(v) for v in os.environ.get("FUSE", "3,6,9,12,15,18,21").split(",")) if TOP else ()
RES = os.environ.get("RES", "1") == "1"
import itertools
LC = os.environ.get("LC", "1") == "1"
# lanes stored complemented (x + 5y): a fixed point of the round on complement
# flags found by exhaustive search (pythonref notes): chi then needs 7 NOTs per
# round instead of 25
LC_LANES = (0, 5, 8, 14, 16, 20) if LC else ()
# stack-resident lanes (x + 5y), deepest first: the diagonal x + y = 0 mod 5 (read
# and written back in the same row), four lanes of row 4 (read in rows 0..3,
# written back in row 4) and one of row 3. The depth budget allows ten: the
# shallow slots go to the lanes read late in a row (row 4 lanes are read as b4),
# the deepest to lane 21, read in the last row once the theta words are consumed.
RES_LANES = tuple(int(v) for v in os.environ["RESL"].split(",")) if os.environ.get("RESL") else (21, 0, 9, 13, 18, 19, 20, 22, 23, 24) if RES else ()


def _flags_before_chi(F):
    C = [F[x] ^ F[x + 5] ^ F[x + 10] ^ F[x + 15] ^ F[x + 20] for x in range(5)]
    D = [C[(x - 1) % 5] ^ C[(x + 1) % 5] for x in range(5)]
    F1 = [F[i] ^ D[i % 5] for i in range(25)]
    B = [0] * 25
    for x in range(5):
        for y in range(5):
            B[y + 5 * ((2 * x + 3 * y) % 5)] = F1[x + 5 * y]
    return B


def chi_plan():
    """per output lane (x + 5y): (operand fetched first, NOT it?, op byte) so that the
    stored lane carries the pattern's flag again; second operand is the other one"""
    F = [1 if i in LC_LANES else 0 for i in range(25)]
    B = _flags_before_chi(F)
    plan = {}
    nots = 0
    for y in range(5):
        for x in range(5):
            i = x + 5 * y
            f0, f1, f2 = B[i], B[(x + 1) % 5 + 5 * y], B[(x + 2) % 5 + 5 * y]
            want = F[i]
            if f1 == 1 and f2 == 0:
                assert want == f0
                plan[i] = ("b1", False, 0x16)  # b1' & b2
            elif f1 == 0 and f2 == 1:
                assert want == f0 ^ 1
                plan[i] = ("b1", False, 0x17)  # b1 | b2' (output complemented)
            elif f1 == 1:  # (1,1)
                nots += 1
                plan[i] = ("b2", True, 0x16) if want == f0 else ("b1", True, 0x17)
            else:  # (0,0)
                nots += 1
                plan[i] = ("b1", True, 0x16) if want == f0 else ("b2", True, 0x17)
    return plan, nots


CHI_PLAN, CHI_NOTS = chi_plan()
CHI_ORDER = tuple(int(c) for c in os.environ.get("CHI", "12430"))
D_ORDER = tuple(int(c) for c in os.environ.get("DORD", "01234"))
REREP = int(os.environ.get("REREP", "3"))  # lanes lose one valid copy per round (rho)


class Emit:
    def __init__(self):
        self.code = bytearray()
        self.stack = []  # bottom .. top, labels
        self.max_depth = 0
        self.gas = 0  # static cost of the opcodes emitted so far

    def _op(self, b):
        self.code.append(b)
        self.gas += 5 if b == 0x02 else 2 if b in (0x50, 0x5F) else 8 if b == 0x56 else 10 if b == 0x57 else 1 if b == 0x5B else 3

    def snapshot(self):
        return (bytes(self.code), list(self.stack), self.max_depth, self.gas, list(self.fixups))

    def restore(self, s):
        self.code, self.stack, self.max_depth, self.gas, self.fixups = bytearray(s[0]), list(s[1]), s[2], s[3], list(s[4])

    # code labels: PUSH2 placeholders patched once every label is placed
    labels = {}
    fixups = []

    def label(self, name):
        self.labels[name] = len(self.code)
        self._op(0x5B)

    def push_label(self, name):
        self._op(0x61)
        self.fixups.append((len(self.code), name))
        self.code += b"\0\0"
        self.stack.append("#")

    def patch(self):
        for pos, name in self.fixups:
            off = self.labels[name]
            assert self.code[off] == 0x5B
            self.code[pos] = off >> 8
            self.code[pos + 1] = off & 0xFF

    def jump(self, name):
        self.push_label(name)
        self._op(0x56)
        self.stack.pop()

    def jumpi(self, name):
        """consumes the condition on top"""
        self.push_label(name)
        self._op(0x57)
        self.stack.pop()
        self.stack.pop()

    def call_body(self, ret):
        self.push_label(ret)
        self.jump("BODY")
        self.stack.pop()  # the body consumes the return address when it jumps back
        self.label(ret)

    def grev(self):
        """top := its bytes reversed within each 64-bit group"""
        for mask, s in ((0xFF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00, 8), (0xFFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000, 16), (0xFFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000, 32)):
            w = self.stack[-1]
            self.dup(w)
            self.push(mask)
            self.binop(0x16, "a")
            self.dup("a")
            self.push(s)
            self.binop(0x1C, "hi")
            self.swap_to_top(w)
            self.binop(0x18, "x")
            self.push(s)
            self.binop(0x1B, "lo")
            self.binop(0x17, w)

    def push(self, v):
        if v == 0:
            self._op(0x5F)
        else:
            n = (v.bit_length() + 7) // 8
            self._op(0x5F + n)
            self.code += v.to_bytes(n, "big")
        self.stack.append("#")

    def depth(self, label):
        for d in range(1, len(self.stack) + 1):
            if self.stack[-d] == label:
                return d
        raise KeyError(label)

    def dup(self, label):
        d = self.depth(label)
        assert d <= 16, f"dup depth {d} for {label}"
        self.max_depth = max(self.max_depth, d)
        self._op(0x7F + d)
        self.stack.append(label)

    def swap_to_top(self, label):
        d = self.depth(label)
        if d == 1:
            return
        assert d <= 17, f"swap depth {d} for {label}"
        self.max_depth = max(self.max_depth, d)
        self._op(0x8F + (d - 1))
        self.stack[-1], self.stack[-d] = self.stack[-d], self.stack[-1]

    def pop(self):
        self._op(0x50)
        self.stack.pop()

    def pop_label(self, label):
        self.swap_to_top(label)
        self.pop()

    def binop(self, b, label):
        self._op(b)
        self.stack.pop()
        self.stack.pop()
        self.stack.append(label)

    def unop(self, b, label):
        self._op(b)
        self.stack.pop()
        self.stack.append(label)

    def mload(self, addr, label):
        self.push(addr)
        self.unop(0x51, label)

    def mstore(self, addr):
        """stores the top of the stack"""
        self.push(addr)
        self._op(0x52)
        self.stack.pop()
        self.stack.pop()

    def rot(self, r, label):
        """top := rotl_r(top), all four copies valid in, all four valid out"""
        if r == 0:
            self.stack[-1] = label
            return
        src = self.stack[-1]
        self.dup(src)
        self.push(r)
        self.binop(0x1B, "L")  # shl(r, x)
        self.swap_to_top(src)
        self.push(64 - r)
        self.binop(0x1C, "R")  # shr(64 - r, x)
        self.binop(0x17, label)

    def rot4(self, r, label):
        """top := rotl_r(top) in copies 0..2: shr(64 - r, x) (copy 3 partial) or, with
        RHO2=0, shr(64, shl(r, x)) (copy 3 zero)"""
        if r == 0:
            self.stack[-1] = label
            return
        if RHO2:
            self.push(64 - r)
            self.binop(0x1C, label)
            return
        self.push(r)
        self.binop(0x1B, "L")
        self.push(64)
        self.binop(0x1C, label)

    def rerep(self):
        """top := its copy 0 replicated four times. KREP lives under the lanes of the
        row for the whole body; the 64-bit mask is a PUSH8 each time (same gas as a
        DUP, and the slot goes to a lane)"""
        self.push(M64)
        self.binop(0x16, "m")
        self.dup("KREP")
        self.binop(0x02, "rep")


def lane(buf, x, y):
    i = x + 5 * y
    if i in ALT:
        return buf + 32 * (i if buf == S0 else ALT.index(i))
    return S0 + 32 * i


_BEST = {}


def _search(e, what, key, emit, candidates):
    """emits the cheapest feasible candidate (lowest static gas); the choice is
    cached by key, the layout being the same for every round of the same kind"""
    snap = e.snapshot()
    if (what, key) in _BEST:
        emit(_BEST[(what, key)])
        return
    best = None
    for cand in candidates:
        e.restore(snap)
        try:
            emit(cand)
        except (AssertionError, KeyError):
            continue
        if best is None or e.gas < best[0]:
            best = (e.gas, cand)
    assert best is not None, f"no feasible {what} order for {key}"
    _BEST[(what, key)] = best[1]
    e.restore(snap)
    emit(best[1])


def keccak_round(e, rnd, src, dst, rerep_now, fuse_now=False, final_now=False):
    kind = (rerep_now, fuse_now, final_now)
    # theta 1: column parities C[x] on the stack; resident lanes are dup'd
    def load(x, y, label):
        i = x + 5 * y
        if i in RES_LANES:
            e.dup(f"R{i}")
            e.stack[-1] = label
        else:
            e.mload(lane(src, x, y), label)

    for x in range(5):
        load(x, 0, f"c{x}")
        for y in range(1, 5):
            load(x, y, "a")
            e.binop(0x18, f"c{x}")
    # theta 2: D[x] = C[x-1] ^ rotl1(C[x+1]); each C is used twice, a last use is
    # consumed in place when it sits where the operation takes it. With RHO4 the
    # theta word is re-replicated from its copy 0 right after (K64, KREP pushed
    # for the round); with the full rotation it keeps as many valid copies as the
    # lanes have and needs no constant.
    cuses = {f"c{k}": 2 for k in range(5)}

    def cfetch(lbl, at):
        cuses[lbl] -= 1
        if cuses[lbl] == 0 and e.depth(lbl) == at:
            return
        e.dup(lbl)

    def theta2(order):
        cuses.update({f"c{k}": 2 for k in range(5)})
        for x in order:
            cfetch(f"c{(x + 1) % 5}", 1)
            if TOP:
                # shl(1, C): the rotation costs the word its lowest bit only
                e.push(1)
                e.binop(0x1B, "r")
            elif RHO4:
                # the rotation loses one copy; the theta word is re-replicated from
                # its copy 0 right after, so it never carries garbage into the lanes
                e.rot4(1, "r")
            else:
                e.rot(1, "r")
            cfetch(f"c{(x - 1) % 5}", 2)
            e.binop(0x18, f"d{x}")
            if RHO4:
                e.rerep()
                e.stack[-1] = f"d{x}"
        # drop whatever C's were not consumed
        for k in range(5):
            if f"c{k}" in e.stack:
                e.pop_label(f"c{k}")

    _search(e, "theta2", (kind,), theta2, [D_ORDER] if os.environ.get("DORD") else list(itertools.permutations(range(5))))
    # rho, pi, chi, iota: output row y', lanes x' = 0..4 from A[x, y] with y = x', x = 3 (y' - 3 x') mod 5
    for yp in range(5):
        last_row = yp == 4

        def rhopi(order):
            for xp in order:
                y = xp
                x = (3 * (yp - 3 * xp)) % 5
                i = x + 5 * y
                if last_row:
                    e.swap_to_top(f"d{x}")  # last use of the theta word: consumed
                else:
                    e.dup(f"d{x}")
                if i in RES_LANES:
                    # read by DUP (a SWAP would scatter the lanes of the row); the old
                    # value is dropped when chi produces the new one
                    e.dup(f"R{i}")
                else:
                    e.mload(lane(src, x, y), "a")
                e.binop(0x18, "t")
                if TOP:
                    r = RHO[x][y]
                    if fuse_now:
                        # top copy, replicated and rotated by one multiplication
                        e.push(192)
                        e.binop(0x1C, "t")
                        e.push((REP4 << r) & MASK256)
                        e.binop(0x02, f"b{xp}")
                    elif r:
                        e.push(r)
                        e.binop(0x1B, f"b{xp}")
                    else:
                        e.stack[-1] = f"b{xp}"
                elif RHO4:
                    e.rot4(RHO[x][y], f"b{xp}")
                else:
                    e.rot(RHO[x][y], f"b{xp}")
        # chi: out[x'] = b[x'] ^ (~b[x'+1] & b[x'+2]). Each b is used three times;
        # a last use is consumed in place when the operand sits where the operation
        # takes it (on top for NOT, right below the top for AND / XOR), else dup'd.
        def chi_row(order):
            uses = {f"b{k}": 3 for k in range(5)}

            def fetch(lbl, at):
                uses[lbl] -= 1
                if uses[lbl] == 0 and e.depth(lbl) == at:
                    return
                e.dup(lbl)

            for xp in order:
                first, do_not, opb = CHI_PLAN[xp + 5 * yp]
                b1, b2 = f"b{(xp + 1) % 5}", f"b{(xp + 2) % 5}"
                fetch(b1 if first == "b1" else b2, 1)
                if do_not:
                    e.unop(0x19, "n")
                fetch(b2 if first == "b1" else b1, 2)
                e.binop(opb, "n")
                fetch(f"b{xp}", 2)
                e.binop(0x18, "o")
                if xp == 0 and yp == 0:
                    e.push(RC[rnd] * REP4)
                    e.binop(0x18, "o")
                if rerep_now:
                    e.rerep()
                if final_now:
                    e.push(192)
                    e.binop(0x1C, "o")
                    e.push(REP4)
                    e.binop(0x02, "o")
                i = xp + 5 * yp
                if i in RES_LANES:
                    # the new lane takes the slot of the old one, which is popped
                    e.stack[-1] = "o"
                    e.swap_to_top(f"R{i}")
                    e.pop()
                    e.stack[e.stack.index("o")] = f"R{i}"
                else:
                    e.mstore(lane(dst, xp, yp))
            # whatever b's were not consumed are popped
            for k in range(5):
                if f"b{k}" in e.stack:
                    e.pop_label(f"b{k}")
            assert all(v == 0 for v in uses.values())

        # the order in which the five lanes of the row are built and the order of
        # the five outputs are chosen per row for the cheapest emission (the dups,
        # swaps and pops depend on the layout); RP=xxxxx / CHI=xxxxx fix them
        rp_cands = [tuple(int(c) for c in os.environ["RP"])] if os.environ.get("RP") else list(itertools.permutations(range(5)))
        chi_cands = [CHI_ORDER] if os.environ.get("CHI") else list(itertools.permutations(range(5)))

        def row(orders):
            rhopi(orders[0])
            chi_row(orders[1])

        _search(e, "row", (kind, yp), row, [(a, b) for a in rp_cands for b in chi_cands])
    for x in range(5):
        assert f"d{x}" not in e.stack, "theta word not consumed"
    base = ["ret"] + [f"R{i}" for i in RES_LANES] + (["KREP"] if RHO4 else [])
    assert e.stack == base, e.stack


def emit_body(e):
    """the 24 rounds on the (complemented) state at S0; return address on the stack"""
    e.label("BODY")
    e.stack.append("ret")
    # the resident lanes, then the replication constant, for the whole body:
    # [ret][R lanes][KREP] stays as is from round to round, each new resident
    # lane taking the slot of the old one
    for i in RES_LANES:
        e.mload(S0 + 32 * i, f"R{i}")
    if RHO4:
        e.push(REP4)
        e.stack[-1] = "KREP"
    for rnd in range(24):
        src, dst = (S0, S1) if rnd % 2 == 0 else (S1, S0)
        rerep_now = RHO4 and (rnd % REREP == REREP - 1 or rnd == 23)
        keccak_round(e, rnd, src, dst, rerep_now, TOP and rnd in FUSE_ROUNDS, TOP and rnd == 23)
    if RHO4:
        e.pop()
    for i in RES_LANES:
        e.swap_to_top(f"R{i}")
        e.mstore(S0 + 32 * i)
    assert e.stack == ["ret"], e.stack
    e._op(0x56)
    e.stack.pop()


# ---------------------------------------------------------------------------
# PLAN=1: the round is laid out by a planner instead of fixed templates.
#
# Stack: [ret][resident lanes, deepest first][theta words][b's built ahead][work].
# A round is a sequence of macro actions (a column parity, a theta word, the
# b of a lane, an output of chi with its write); each one is tried in every
# evaluation order of its commutative operands, and an operand at its last use
# is consumed where it stands (on top, or right below the partial result), or
# brought up by one SWAP, instead of being copied and popped later. A* over the
# stack contents picks the cheapest sequence, once per kind of round.
#
# A resident lane written before it is read (kind "B": row y of chi comes
# before row 2x + 3y, or the same row when the output does not use the lane's
# own b) is exchanged with its new value by ONE swap: the old value comes up
# and is turned into the b of its row at once (theta word, rotation), parked
# on the stack until that row. Such a lane costs a DUP (parity) and a SWAP per
# round; the others ("A") a DUP for the parity, a DUP for rho and SWAP + POP.
#
# chi uses the lane-complementing pattern LCP (stored lane = lane ^ flag), a
# fixed point of the round for which one NOT per row is enough, the complemented
# copy of a b being shared between its uses. The first round goes from plain
# lanes to the pattern and the last one back to plain lanes (a few more NOTs,
# among which NOTs on theta words), so the state is never complemented outside
# the 24 rounds.
# ---------------------------------------------------------------------------
import heapq

PLAN = TOP and os.environ.get("PLAN", "1") == "1"
# resident lanes, deepest first, and the order of the rows of chi: found by
# pythonref/search_keccak_layout.py (local search on the planner's cost)
PLAN_RES = tuple(int(v) for v in os.environ.get("PRES", "14,24,7,3,13,18,19,1,22,21,15").split(","))
PLAN_SIGMA = tuple(int(c) for c in os.environ.get("SIGMA", "01234"))
# the six fixed points with five NOTs per round (exhaustive search over the 2^25
# patterns, pythonref/search_keccak_layout.py --patterns); the first is XKCP's
LCP_FIXED = (
    (1, 2, 8, 12, 17, 20), (0, 4, 8, 9, 13, 14, 18, 20), (0, 1, 5, 9, 14, 16, 20, 21),
    (1, 2, 6, 11, 17, 22), (1, 7, 8, 14, 17, 22), (3, 7, 8, 12, 17, 23),
)
LCP = tuple(int(v) for v in os.environ["LCP"].split(",")) if os.environ.get("LCP") else LCP_FIXED[int(os.environ.get("LCPI", "4"))]
P_NOT = ("O", 0x19)


def p_cost(op):
    k = op[0]
    if k in "DS":
        return 3
    if k == "P":
        return 2
    if k == "U":
        return 2 if op[1] == 0 else 3
    return 5 if op[1] == 0x02 else 3


def p_costs(ops):
    return sum(p_cost(o) for o in ops)


def p_depth(stack, label):
    for d in range(1, len(stack) + 1):
        if stack[-d] == label:
            return d
    return None


def p_fetch(stack, leaf, first, second, last):
    """ways [(ops, stack)] to bring a leaf on top (label 'T'); a last use is consumed
    in place (on top when it comes first, right below the partial result when it is
    the second operand of the pending operation) or swapped up, else copied.
    leaf = ('item', label, unary ops) | ('mem', address, unary ops) | ('top', None, [])"""
    kind, ref, unary = leaf
    alts = []
    if kind == "mem":
        alts.append(([("U", ref), ("O", 0x51)], stack + ("T",)))
    elif kind == "top":
        alts.append(([], stack))
    else:
        d = p_depth(stack, ref)
        if d is None:
            return []
        if last and first:
            if d == 1:
                alts.append(([], stack[:-1] + ("T",)))
            else:
                if d - 1 <= 16:
                    s = list(stack); s[-d] = s[-1]; s[-1] = "T"
                    alts.append(([("S", d - 1)], tuple(s)))
                if d <= 16:
                    s = list(stack); s[-d] = "J"; s.append("T")
                    alts.append(([("D", d)], tuple(s)))
        elif last and second and d == 2:
            if not unary:
                return [([], stack[:-2] + ("T", stack[-1]))]
            s = list(stack); s[-2], s[-1] = s[-1], "T"
            alts.append(([("S", 1)], tuple(s)))
        elif d <= 16:
            s = list(stack)
            if last:
                s[-d] = "J"  # copied at its last use: the original is dead
            s.append("T")
            alts.append(([("D", d)], tuple(s)))
    return [(ops + list(unary), st) for ops, st in alts]


def p_eval(stack, expr, lasts):
    """ways [(ops, stack)] to compute expr on top; expr = leaf | ('bin', opcode, a, b)"""

    def ev(st, node, first, second):
        if node[0] != "bin":
            return p_fetch(st, node, first, second, lasts.get(node[1], False) if node[0] == "item" else False)
        _, opb, a, b = node
        res = []
        for u, v in (((a, b), (b, a)) if a[0] != "top" else ((a, b),)):
            for ops1, st1 in ev(st, u, first, False):
                for ops2, st2 in ev(st1, v, False, True):
                    res.append((ops1 + ops2 + [("O", opb)], st2[:-2] + ("T",)))
        return res

    return ev(stack, expr, True, False)


def p_astar(start, succ_fn, goal_fn, h_fn, ngoals=1, slack=0, max_states=1500000):
    """A* on states; returns up to ngoals goals [(cost, ops, state)], cheapest first, all within
    `slack` of the cheapest and with distinct states"""
    best = {start: 0}
    parent = {}
    cnt = 0
    heap = [(h_fn(start), 0, 0, start)]
    goals = []
    while heap:
        f, _, g, state = heapq.heappop(heap)
        if goals and f > goals[0][0] + slack:
            break
        if best.get(state, 1 << 60) < g:
            continue
        if goal_fn(state):
            ops = []
            s = state
            while s in parent:
                s, o = parent[s]
                ops = o + ops
            goals.append((g, ops, state))
            if len(goals) >= ngoals:
                break
            continue
        if len(best) > max_states:
            break
        for ops, ns in succ_fn(state):
            g2 = g + p_costs(ops)
            if g2 < best.get(ns, 1 << 60):
                best[ns] = g2
                parent[ns] = (state, ops)
                cnt += 1
                heapq.heappush(heap, (g2 + h_fn(ns), cnt, g2, ns))
    return goals


def p_clean(st):
    """drop a dead word: [(ops, stack)]"""
    d = p_depth(st, "J")
    if d is None:
        return []
    if d == 1:
        return [([("P",)], st[:-1])]
    if d - 1 <= 16:
        s = list(st); s[-d] = s[-1]; s.pop()
        return [([("S", d - 1), ("P",)], tuple(s))]
    return []


class Layout:
    """resident lanes (deepest first), order of the rows, memory slots"""

    def __init__(self, res, sigma=(0, 1, 2, 3, 4)):
        self.res = tuple(res)
        self.sigma = tuple(sigma)
        self.pos = {y: t for t, y in enumerate(self.sigma)}
        self.kind = {}
        for i in range(25):
            x, y = i % 5, i // 5
            yr = (2 * x + 3 * y) % 5
            if self.pos[yr] > self.pos[y]:
                self.kind[i] = "B"  # written before it is read
            elif yr == y and y not in (x, (x + 1) % 5, (x + 2) % 5):
                self.kind[i] = "Bd"  # same row, and the output does not use the lane's own b
            else:
                self.kind[i] = "A"
        # the home of lane i is word i; a memory lane written before it is read
        # alternates with a second word, a home left free by a resident lane first
        free = sorted(self.res)
        self.second = {}
        self.words = 25
        for i in range(25):
            if i not in self.res and self.kind[i] != "A":
                if free:
                    self.second[i] = free.pop(0)
                else:
                    self.second[i] = self.words
                    self.words += 1

    def read_addr(self, i, rnd):
        return S0 + 32 * (self.second[i] if (i in self.second and rnd % 2) else i)

    def write_addr(self, i, rnd):
        return S0 + 32 * (self.second[i] if (i in self.second and rnd % 2 == 0) else i)


def p_theta(lay, rnd, base, delta, joint=True, ngoals=1, slack=0):
    """column parities and theta words d[x] = c[x-1] ^ shl(1, c[x+1]) (NOT on those of delta),
    interleaved when joint; returns [(cost, ops, stack)]"""

    def column(st, x):
        lanes = [x + 5 * y for y in range(5)]
        st = list(st)
        ops = []
        resl = sorted((i for i in lanes if i in lay.res), key=lambda i: -p_depth(tuple(st), f"R{i}"))
        first = True
        for i in resl + [i for i in lanes if i not in lay.res]:
            if i in lay.res:
                d = p_depth(tuple(st), f"R{i}")
                if d > 16:
                    return None
                ops.append(("D", d))
            else:
                ops += [("U", lay.read_addr(i, rnd)), ("O", 0x51)]
            st.append("T")
            if not first:
                ops.append(("O", 0x18))
                st.pop()
            first = False
        st[-1] = f"c{x}"
        return ops, tuple(st)

    def succ(state):
        st, cols, done = state
        res = []
        for x in range(5):
            if not cols >> x & 1 and (joint or True):
                r = column(st, x)
                if r:
                    res.append((r[0], (r[1], cols | 1 << x, done)))
        if joint or cols == 31:
            for x in range(5):
                if done >> x & 1:
                    continue
                a, b = (x - 1) % 5, (x + 1) % 5
                if not (cols >> a & 1 and cols >> b & 1):
                    continue
                nd = done | 1 << x
                la = not any((not nd >> z & 1) and a in ((z - 1) % 5, (z + 1) % 5) for z in range(5))
                lb = not any((not nd >> z & 1) and b in ((z - 1) % 5, (z + 1) % 5) for z in range(5))
                expr = ("bin", 0x18, ("item", f"c{a}", []), ("item", f"c{b}", [("U", 1), ("O", 0x1B)]))
                for ops, s2 in p_eval(st, expr, {f"c{a}": la, f"c{b}": lb}):
                    if delta >> x & 1:
                        ops = ops + [P_NOT]
                    res.append((ops, (s2[:-1] + (f"d{x}",), cols, nd)))
        for ops, s2 in p_clean(st):
            res.append((ops, (s2, cols, done)))
        return res

    def goal(state):
        return state[1] == 31 and state[2] == 31 and not any(v[0] in "cJ" for v in state[0])

    colcost = [12 + sum(3 if x + 5 * y in lay.res else (5 if lay.read_addr(x + 5 * y, rnd) == 0 else 6) for y in range(5)) for x in range(5)]

    def h(state):
        st, cols, done = state
        v = 0
        for x in range(5):
            if not cols >> x & 1:
                v += colcost[x]
            if not done >> x & 1:
                v += 9 + (3 if delta >> x & 1 else 0)
            # a parity with both uses to come is copied once at least
            if not done >> ((x + 1) % 5) & 1 and not done >> ((x - 1) % 5) & 1:
                v += 3
        return v

    return [(g, ops, st[0]) for g, ops, st in p_astar((base, 0, 0), succ, goal, h, ngoals, slack)]


def p_row_choices(bflags, gflags):
    """(count, choices): for each output x, (opcode, n1, n2, n0) = AND / OR of b[x+1], b[x+2]
    and which of the three operands are read complemented, so that the stored outputs carry
    gflags; count = lanes of the row with a complemented use (one NOT each when shared)"""
    best, outl = 99, []
    for m in range(32):
        nots = set()
        ch = []
        for x in range(5):
            f0, f1, f2 = bflags[x], bflags[(x + 1) % 5], bflags[(x + 2) % 5]
            if m >> x & 1:  # OR of (b1, ~b2): the term comes out complemented
                n1, n2, c, opb = f1, f2 ^ 1, 1, 0x17
            else:  # AND of (~b1, b2)
                n1, n2, c, opb = f1 ^ 1, f2, 0, 0x16
            n0 = gflags[x] ^ f0 ^ c
            if n1:
                nots.add((x + 1) % 5)
            if n2:
                nots.add((x + 2) % 5)
            if n0:
                nots.add(x)
            ch.append((opb, n1, n2, n0))
        if len(nots) < best:
            best, outl = len(nots), []
        if len(nots) == best:
            outl.append(tuple(ch))
    return best, outl


def p_bflags(F, delta):
    C = [F[x] ^ F[x + 5] ^ F[x + 10] ^ F[x + 15] ^ F[x + 20] for x in range(5)]
    D = [C[(x - 1) % 5] ^ C[(x + 1) % 5] ^ (delta >> x & 1) for x in range(5)]
    return [[F[(k + 3 * yp) % 5 + 5 * k] ^ D[(k + 3 * yp) % 5] for k in range(5)] for yp in range(5)]


def p_not_count(fin, fout, delta):
    b = p_bflags(fin, delta)
    return bin(delta).count("1") + sum(p_row_choices(b[y], fout[5 * y : 5 * y + 5])[0] for y in range(5))


def p_rot(r, fuse):
    if fuse:  # top copy, replicated and rotated by one multiplication
        return [("U", 192), ("O", 0x1C), ("U", (REP4 << r) & MASK256), ("O", 0x02)]
    return [("U", r), ("O", 0x1B)] if r else []


def p_row(lay, fuse, final, rnd, yp, stack, built, choice, ngoals=1, slack=0):
    """row yp of chi from `stack`; built = b's (row, k) built ahead so far.
    returns [(cost, ops, stack, built)]"""
    t = lay.pos[yp]
    last_row = t == 4
    later = lay.sigma[t + 1 :]
    src = [((k + 3 * yp) % 5 + 5 * k, (k + 3 * yp) % 5) for k in range(5)]  # (lane, theta word) of b_k
    by_write = set()  # b's of this row built by the write of one of its outputs
    pre = {}  # output x -> (row, k, theta word) of the b its write builds
    for x in range(5):
        i = x + 5 * yp
        if i in lay.res and lay.kind[i] != "A":
            yr = (2 * x + 3 * yp) % 5
            pre[x] = (yr, yp, x)
            if yr == yp:
                by_write.add(yp)
    dstat = [sum(1 for y2 in later for k in range(5) if (k + 3 * y2) % 5 == x and (y2, k) not in built) for x in range(5)]

    def left(done, k):
        p = q = 0
        for x, (opb, n1, n2, n0) in enumerate(choice):
            if done >> x & 1:
                continue
            for kk, n in ((x, n0), ((x + 1) % 5, n1), ((x + 2) % 5, n2)):
                if kk == k:
                    if n:
                        q += 1
                    else:
                        p += 1
        return p, q

    def duse(x, bset, done):
        """uses of theta word x still to come"""
        n = dstat[x]
        for k in range(5):
            if src[k][1] == x and k not in bset:
                n += 1
        for xo, (yr, kk, dx) in pre.items():
            if dx == x and yr != yp and done >> xo & 1:
                n -= 1
        return n

    def succ(state):
        st, done, bset = state
        present = set(st)
        res = []
        for k in range(5):  # the b of a lane
            if k in bset or k in by_write:
                continue
            i, x = src[k]
            lane = ("item", f"R{i}", []) if i in lay.res else ("mem", lay.read_addr(i, rnd), [])
            nb = bset | {k}
            expr = ("bin", 0x18, lane, ("item", f"d{x}", []))
            for ops, s2 in p_eval(st, expr, {f"d{x}": duse(x, nb, done) == 0}):
                res.append((ops + p_rot(RHO[i % 5][i // 5], fuse), (s2[:-1] + (f"b{k}",), done, nb)))
        for k in range(5):  # a complemented copy shared between uses
            if f"b{k}" in present and f"n{k}" not in present:
                p, q = left(done, k)
                if q >= 2 or (q == 1 and p == 0):
                    for ops, s2 in p_fetch(st, ("item", f"b{k}", [P_NOT]), True, False, p == 0):
                        res.append((ops, (s2[:-1] + (f"n{k}",), done, bset)))
        for x in range(5):  # an output
            if done >> x & 1:
                continue
            opb, n1, n2, n0 = choice[x]
            ks = (x, (x + 1) % 5, (x + 2) % 5)
            if not all(k in bset for k in ks):
                continue
            i = x + 5 * yp
            if (2 * x + 3 * yp) % 5 == yp and (i not in lay.res or lay.kind[i] == "A") and yp not in bset:
                continue  # the lane is read by this row: its b first
            leaves, lasts, ok = [], {}, True
            nd = done | 1 << x
            for k, n in zip(ks, (n0, n1, n2)):
                p, q = left(nd, k)
                if not n:
                    if f"b{k}" not in present:
                        ok = False
                        break
                    leaves.append(("item", f"b{k}", []))
                    lasts[f"b{k}"] = p == 0 and (q == 0 or f"n{k}" in present)
                elif f"n{k}" in present:
                    leaves.append(("item", f"n{k}", []))
                    lasts[f"n{k}"] = q == 0
                else:
                    if f"b{k}" not in present:
                        ok = False
                        break
                    leaves.append(("item", f"b{k}", [P_NOT]))
                    lasts[f"b{k}"] = p == 0 and q == 0
            if not ok:
                continue
            post = []
            if i == 0:
                post += [("U", "RC"), ("O", 0x18)]
            if final:
                post += [("U", 192), ("O", 0x1C), ("U", REP4), ("O", 0x02)]
            expr = ("bin", 0x18, leaves[0], ("bin", opb, leaves[1], leaves[2]))
            for ops, s2 in p_eval(st, expr, lasts):
                ops = ops + post
                if i not in lay.res:
                    res.append((ops + [("U", lay.write_addr(i, rnd)), ("O", 0x52)], (s2[:-1], nd, bset)))
                    continue
                d = p_depth(s2, f"R{i}")
                if d - 1 > 16:
                    continue
                if lay.kind[i] == "A":  # the old value is dead
                    res.append((ops + [("S", d - 1), ("P",)], (s2[:-1], nd, bset)))
                    continue
                # the new lane takes the slot, the old one comes up and becomes the b of its row
                yr, kk, xl = pre[x]
                nb = bset | {kk} if yr == yp else bset
                lab = f"b{kk}" if yr == yp else f"q{yr}{kk}"
                expr2 = ("bin", 0x18, ("top", None, []), ("item", f"d{xl}", []))
                for ops2, s4 in p_eval(s2, expr2, {f"d{xl}": duse(xl, nb, nd) == 0}):
                    res.append((ops + [("S", d - 1)] + ops2 + p_rot(RHO[xl][yp], fuse), (s4[:-1] + (lab,), nd, nb)))
        for ops, s2 in p_clean(st):
            res.append((ops, (s2, done, bset)))
        return res

    def goal(state):
        st, done, bset = state
        if done != 31:
            return False
        for v in st:
            if v[0] in "bn" or (last_row and v[0] in "dJq"):
                return False
        return True

    def h(state):
        st, done, bset = state
        present = set(st)
        v = 0
        for k in range(5):
            p, q = left(done, k)
            if p + q:
                v += 3 * (p + q - 1)
                if q and f"n{k}" not in present:
                    v += 3
            if k not in bset and k not in by_write:
                v += (3 if src[k][0] in lay.res else 5) + 3
        for x in range(5):
            if not done >> x & 1:
                v += 6 + (3 if (x + 5 * yp) in lay.res else 5)
        return v

    nbuilt = frozenset(set(built) | {(yr, kk) for (yr, kk, dx) in pre.values()})
    goals = p_astar((stack, 0, frozenset(k for k in range(5) if (yp, k) in built)), succ, goal, h, ngoals, slack)
    return [(g, ops, st[0], nbuilt) for g, ops, st in goals]


_PLANS = {}
# beam of the round planner: partial rounds kept after each row, and how far above the
# cheapest end of a row the other ends (other stack arrangements) may be
BEAM = int(os.environ.get("BEAM", "4"))
BEAM_SLACK = int(os.environ.get("BSLACK", "6"))


def p_round(lay, fin, fout, delta, fuse, final, rnd, joint=True, beam=None):
    """(cost, ops) of one round from the base stack [ret][resident lanes]; the round
    constant is the placeholder ('U', 'RC'). Cached: a plan depends on the round through
    the parity of its number only (memory slots). The rows are planned one after the
    other; `beam` partial rounds survive each row, their costs and stacks differing."""
    beam = BEAM if beam is None else beam
    key = (lay.res, lay.sigma, tuple(fin), tuple(fout), delta, fuse, final, rnd % 2, joint, beam)
    if key in _PLANS:
        return _PLANS[key]
    base = ("ret",) + tuple(f"R{i}" for i in lay.res)
    bfl = p_bflags(fin, delta)
    cands = [(c, ops, st, frozenset()) for c, ops, st in p_theta(lay, rnd, base, delta, joint, beam, BEAM_SLACK if beam > 1 else 0)]
    for yp in lay.sigma:
        choices = p_row_choices(bfl[yp], [fout[x + 5 * yp] for x in range(5)])[1]
        nxt = {}
        for total, ops, st, built in cands:
            # the b's built ahead for this row are its b's now
            st = tuple((f"b{v[2]}" if v[0] == "q" and int(v[1]) == yp else v) for v in st)
            for ch in choices:
                for c2, ops2, st2, built2 in p_row(lay, fuse, final, rnd, yp, st, built, ch, beam, BEAM_SLACK if beam > 1 else 0):
                    if (st2, built2) not in nxt or total + c2 < nxt[(st2, built2)][0]:
                        nxt[(st2, built2)] = (total + c2, ops + ops2, st2, built2)
        cands = sorted(nxt.values(), key=lambda t: t[0])[:beam]
        if not cands:
            break
    out = None
    if cands:
        assert cands[0][2] == base, cands[0][2]
        out = (cands[0][0], cands[0][1])
    _PLANS[key] = out
    return out


def p_schedule(lay):
    """[(fin, fout, delta, fuse, final)] for the 24 rounds: plain lanes in, the pattern
    LCP in between, plain lanes out; delta = cheapest NOTs on theta words (model count)"""
    F = [1 if i in LCP else 0 for i in range(25)]
    Z = [0] * 25
    sched = []
    for rnd in range(24):
        fin = Z if rnd == 0 else F
        fout = Z if rnd == 23 else F
        delta = min(range(32), key=lambda d: (p_not_count(fin, fout, d), d))
        sched.append((fin, fout, delta, rnd in FUSE_ROUNDS, rnd == 23))
    return sched


def p_emit(e, ops, rc):
    for op in ops:
        k = op[0]
        if k == "D":
            e.max_depth = max(e.max_depth, op[1])
            e._op(0x7F + op[1])
        elif k == "S":
            e.max_depth = max(e.max_depth, op[1] + 1)
            e._op(0x8F + op[1])
        elif k == "P":
            e._op(0x50)
        elif k == "U":
            e.push((rc * REP4) & MASK256 if op[1] == "RC" else op[1])
            e.stack.pop()
        else:
            e._op(op[1])


META = {}


def emit_planned(e):
    """the three ends of the planned helper, after the dispatch and the glue of the other
    two interfaces:

      RES    resident call: return address, resident lanes and round 0 read straight from the
             calldata (no copy), then falls into
      ROUND1 rounds 1..23, resident lanes stored, jump back
      R4     return of the resident call
      BODY   entry of the other interfaces (state in memory): resident lanes and round 0
             read from memory, jump to ROUND1

    Stack at ROUND1: [return address][resident lanes]. S0 = 0: a lane has the same offset
    in the calldata and in memory."""
    assert S0 == 0
    lay = PLAN_LAYOUT
    sched = p_schedule(lay)
    plans = []
    for rnd, (fin, fout, delta, fuse, final) in enumerate(sched):
        r = p_round(lay, fin, fout, delta, fuse, final, rnd)
        assert r is not None, f"no plan for round {rnd}"
        plans.append(r[1])
    base = ["ret"] + [f"R{i}" for i in lay.res]
    e.label("RES")
    e.push_label("R4")
    e.stack[-1] = "ret"
    for i in lay.res:
        e.push(S0 + 32 * i)
        e.unop(0x35, f"R{i}")
    # every load of round 0 reads a lane as it came in
    bounds = [len(e.code)]
    p_emit(e, [("O", 0x35) if op == ("O", 0x51) else op for op in plans[0]], RC[0])
    e.label("ROUND1")
    for rnd in range(1, 24):
        bounds.append(len(e.code) - (rnd == 1))  # round 1 starts at its JUMPDEST
        p_emit(e, plans[rnd], RC[rnd])
    bounds.append(len(e.code))
    # for check_keccak_helper.py --rounds: where each round of the resident call starts (and
    # where the last one ends); there the stack is [return address][resident lanes]
    META["bounds"] = bounds
    for i in reversed(lay.res):  # the shallowest first: no swap
        e.mstore(S0 + 32 * i)
    assert e.stack == ["ret"], e.stack
    e._op(0x56)
    e.stack.pop()
    e.label("R4")
    e.push(800); e.push(S0); e._op(0xF3)
    e.label("BODY")
    e.stack.append("ret")
    for i in lay.res:
        e.mload(S0 + 32 * i, f"R{i}")
    p_emit(e, plans[0], RC[0])
    e.jump("ROUND1")
    e.stack.clear()


PLAN_LAYOUT = Layout(PLAN_RES, PLAN_SIGMA) if PLAN else None
if PLAN:
    # no second buffer: the sponge scratch and output follow the state
    SCR = S0 + 32 * PLAN_LAYOUT.words
    OUT = SCR + 0xA0


def complement(e, lanes=LC_LANES):
    for i in lanes:
        e.mload(S0 + 32 * i, "v")
        e.unop(0x19, "v")
        e.mstore(S0 + 32 * i)


def absorb_block(e):
    """XOR the 136 bytes at SCR (little-endian lanes) into the replicated state"""
    for k in range(5):
        e.mload(SCR + 32 * k, "w")
        e.grev()
        for m in range(4 if k < 4 else 1):
            j = 4 * k + m
            e.dup("w")
            if m < 3:
                e.push(192 - 64 * m)
                e.binop(0x1C, "l")
            e.push(M64)
            e.binop(0x16, "l")
            e.push(REP4)
            e.binop(0x02, "l")
            e.mload(S0 + 32 * j, "s")
            e.binop(0x18, "s")
            e.mstore(S0 + 32 * j)
        e.pop()


def build():
    e = Emit()
    e.labels, e.fixups = {}, []
    # dispatch: 801 -> resident permutation (25 replicated lanes + one ignored
    # byte, so that no 32-byte-aligned message length collides), 800 -> clean
    # permutation, else SHAKE256 of the calldata
    e._op(0x36); e.stack.append("n")
    e.push(801); e.binop(0x14, "c"); e.jumpi("RES")
    e._op(0x36); e.stack.append("n")
    e.push(800); e.binop(0x14, "c"); e.jumpi("CLEAN")
    # ---- SHAKE256(calldata), first 136 bytes of output ----------------------
    # state = zero (PLAN: plain, fresh memory), else pattern lanes complemented (all ones)
    for i in () if PLAN else LC_LANES:
        e.push(0); e.unop(0x19, "v"); e.mstore(S0 + 32 * i)
    e.push(0); e.stack[-1] = "off"
    e._op(0x36); e.stack.append("rem")
    e.label("LOOP")
    e.dup("rem"); e.push(136); e.binop(0x11, "c")  # 136 > rem
    e.jumpi("LAST")
    e.push(136); e.dup("off"); e.push(SCR); e._op(0x37); e.stack.pop(); e.stack.pop(); e.stack.pop()
    absorb_block(e)
    e.call_body("R1")
    # off += 136 ; rem -= 136
    e.swap_to_top("off"); e.push(136); e.binop(0x01, "off"); e.swap_to_top("rem")
    e.push(136); e.swap_to_top("rem"); e.binop(0x03, "rem")
    e.jump("LOOP")
    e.label("LAST")
    # last block: rem bytes (zero-padded by CALLDATACOPY), 0x1f at rem, 0x80 on byte 135
    e.push(136); e.dup("off"); e.push(SCR); e._op(0x37); e.stack.pop(); e.stack.pop(); e.stack.pop()
    e.push(0x1F); e.dup("rem"); e.push(SCR); e.binop(0x01, "p"); e._op(0x53); e.stack.pop(); e.stack.pop()
    e.mload(SCR + 104, "t"); e.push(0x80); e.binop(0x17, "t"); e.mstore(SCR + 104)
    e.pop(); e.pop()
    absorb_block(e)
    e.call_body("R2")
    if not PLAN:
        complement(e, [i for i in LC_LANES if i < 17])
    # squeeze: lanes 4k..4k+3 into output word k, bytes reversed within each lane
    for k in range(5):
        for m in range(4 if k < 4 else 1):
            e.mload(S0 + 32 * (4 * k + m), "l")
            e.push(M64); e.binop(0x16, "l")
            if m < 3:
                e.push(192 - 64 * m); e.binop(0x1B, "l")
            if m > 0:
                e.binop(0x17, "l")
        e.grev()
        e.mstore(OUT + 32 * k)
    e.push(136); e.push(OUT); e._op(0xF3); e.stack.clear()
    # ---- clean permutation ----------------------------------------------------
    e.label("CLEAN")
    e.push(800); e.push(0); e.push(S0); e._op(0x37); e.stack.pop(); e.stack.pop(); e.stack.pop()
    e.push(REP4); e.stack[-1] = "K"
    for k in range(25):
        e.mload(S0 + 32 * k, "v"); e.dup("K"); e.binop(0x02, "v"); e.mstore(S0 + 32 * k)
    e.pop()
    if not PLAN:
        complement(e)
    e.call_body("R3")
    if not PLAN:
        complement(e)
    e.push(M64); e.stack[-1] = "K"
    for k in range(25):
        e.mload(S0 + 32 * k, "v"); e.dup("K"); e.binop(0x16, "v"); e.mstore(S0 + 32 * k)
    e.pop()
    e.push(800); e.push(S0); e._op(0xF3); e.stack.clear()
    # ---- resident permutation -------------------------------------------------
    if PLAN:
        emit_planned(e)
        e.patch()
        return bytes(e.code), e.max_depth
    e.label("RES")
    e.push(800); e.push(0); e.push(S0); e._op(0x37); e.stack.pop(); e.stack.pop(); e.stack.pop()
    complement(e)
    e.call_body("R4")
    complement(e)
    e.push(800); e.push(S0); e._op(0xF3); e.stack.clear()
    # ---- the permutation body -------------------------------------------------
    emit_body(e)
    e.patch()
    return bytes(e.code), e.max_depth


if __name__ == "__main__":
    code, md = build()
    if PLAN:
        gas = [p[0] for p in _PLANS.values() if p]
        sys.stderr.write(f"{len(code)} bytes, max stack depth used {md}, planned rounds from {min(gas)} to {max(gas)} gas\n")
    else:
        sys.stderr.write(f"{len(code)} bytes, max stack depth used {md}, NOTs per round {CHI_NOTS}\n")
    sys.stdout.write(code.hex())
