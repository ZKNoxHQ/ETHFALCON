#!/usr/bin/env python3
# search_keccak_layout.py -- how the two tables of gen_keccak_helper.py (PLAN=1)
# were found.
#
#   python3 pythonref/search_keccak_layout.py [--sigma 01234] [--seed 14,24,7,...]
#                                             [--minutes 20] [--jobs 2]
#       local search on the list of resident lanes (deepest first) for one order
#       of the rows of chi: the cost of a list is the gas of a steady round as
#       planned by the generator (rows only, one partial plan kept per row; the
#       theta phase costs 3 gas per resident lane and 6 per memory lane whatever
#       the list). Moves: replace a lane, exchange two positions, move, insert,
#       remove. Prints every improvement; PLAN_RES is the best list met.
#
#   python3 pythonref/search_keccak_layout.py --patterns        (needs numpy)
#       lane-complementing patterns: for each of the 2^25 patterns, the least
#       number of NOTs of a round that maps the pattern to itself, a complemented
#       copy of a lane being shared between its uses in a row (and a NOT on a
#       theta word allowed). Prints the fixed points at the minimum (five NOTs,
#       one per row: LCP_FIXED) with the cost of the first round (plain lanes in)
#       and of the last one (plain lanes out).
import argparse
import importlib.util
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def load_generator():
    spec = importlib.util.spec_from_file_location("gen_keccak_helper", os.path.join(HERE, "gen_keccak_helper.py"))
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    return g


G = load_generator()
FLAGS = [1 if i in G.LCP else 0 for i in range(25)]


def round_cost(args):
    """gas of the rows of a steady round for (resident list, row order), None when no plan"""
    res, sigma = args
    lay = G.Layout(res, sigma)
    st = ("ret",) + tuple(f"R{i}" for i in res) + tuple(f"d{x}" for x in range(5))
    bfl = G.p_bflags(FLAGS, 0)
    built = frozenset()
    total = sum(3 if i in res else 6 for i in range(25))  # parities
    for yp in sigma:
        st = tuple((f"b{v[2]}" if v[0] == "q" and int(v[1]) == yp else v) for v in st)
        best = None
        for ch in G.p_row_choices(bfl[yp], FLAGS[5 * yp : 5 * yp + 5])[1]:
            for r in G.p_row(lay, False, False, 1, yp, st, built, ch):
                if best is None or r[0] < best[0]:
                    best = r
        if best is None:
            return res, None
        total += best[0]
        st, built = best[2], best[3]
    return res, total


def neighbours(res):
    out = set()
    n = len(res)
    for a in range(n):
        rem = res[:a] + res[a + 1 :]
        out.add(rem)
        for lane in range(25):
            if lane not in res:
                out.add(res[:a] + (lane,) + res[a + 1 :])
        for j in range(n):
            if j != a:
                out.add(rem[:j] + (res[a],) + rem[j:])
        for b in range(a + 1, n):
            s = list(res)
            s[a], s[b] = s[b], s[a]
            out.add(tuple(s))
    for lane in range(25):
        if lane not in res:
            for j in range(n + 1):
                out.add(res[:j] + (lane,) + res[j:])
    out.discard(res)
    return sorted(out)


def search(sigma, seed, minutes, jobs):
    from multiprocessing import Pool

    kinds = lambda res: "".join({"A": "a", "B": "B", "Bd": "D"}[G.Layout(res, sigma).kind[i]] for i in res)
    cache = {}
    t0 = time.time()
    rng = random.Random(1)
    with Pool(jobs) as pool:
        cur = seed
        cost = round_cost((cur, sigma))[1]
        print(f"start {cur} {kinds(cur)} rows + parities {cost}", flush=True)
        while time.time() - t0 < 60 * minutes:
            todo = [c for c in neighbours(cur) if c not in cache]
            rng.shuffle(todo)
            todo.sort(key=lambda c: -len(c))  # the longer lists first
            best = (cost, cur)
            for k in range(0, len(todo), 4 * jobs):
                if time.time() - t0 > 60 * minutes:
                    break
                for res, c in pool.map(round_cost, [(c, sigma) for c in todo[k : k + 4 * jobs]]):
                    cache[res] = c
                    if c is not None and (best[0] is None or c < best[0]):
                        best = (c, res)
                if best[1] != cur:
                    break
            if best[1] == cur:
                if all(c in cache for c in neighbours(cur)):
                    print("local optimum", flush=True)
                    break
                continue
            cost, cur = best
            print(f"{time.time() - t0:6.0f}s N={len(cur)} rows + parities {cost}  {','.join(map(str, cur))}  {kinds(cur)}", flush=True)
    print(f"best for sigma {''.join(map(str, sigma))}: PRES={','.join(map(str, cur))} ({cost})")


def patterns():
    import numpy as np

    table = np.zeros((32, 32), dtype=np.uint8)
    for b in range(32):
        for gg in range(32):
            table[b, gg] = G.p_row_choices([(b >> k) & 1 for k in range(5)], [(gg >> k) & 1 for k in range(5)])[0]
    n = 1 << 25
    F = np.arange(n, dtype=np.uint32)
    lane = [((F >> i) & 1).astype(np.uint8) for i in range(25)]
    C = [lane[x] ^ lane[x + 5] ^ lane[x + 10] ^ lane[x + 15] ^ lane[x + 20] for x in range(5)]
    rows = [((F >> (5 * y)) & 31).astype(np.uint8) for y in range(5)]
    best = np.full(n, 255, dtype=np.uint8)
    for delta in range(32):
        D = [C[(x - 1) % 5] ^ C[(x + 1) % 5] ^ ((delta >> x) & 1) for x in range(5)]
        c = np.full(n, bin(delta).count("1"), dtype=np.uint8)
        for yp in range(5):
            r = 0
            for k in range(5):
                x = (k + 3 * yp) % 5
                r = r | ((lane[x + 5 * k] ^ D[x]).astype(np.uint8) << k)
            c += table[r, rows[yp]]
        best = np.minimum(best, c)
    m = int(best.min())
    print(f"least NOTs of a round that keeps its pattern: {m}; patterns at each count:", {int(k): int(v) for k, v in zip(*np.unique(best, return_counts=True))})
    zero = [0] * 25
    for v in np.nonzero(best == m)[0]:
        fl = [(int(v) >> i) & 1 for i in range(25)]
        first = min(G.p_not_count(zero, fl, d) for d in range(32))
        last = min(G.p_not_count(fl, zero, d) for d in range(32))
        print(f"  {tuple(i for i in range(25) if fl[i])}: first round {first} NOTs, last round {last}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--patterns", action="store_true")
    ap.add_argument("--sigma", default="".join(map(str, G.PLAN_SIGMA)))
    ap.add_argument("--seed", default=",".join(map(str, G.PLAN_RES)))
    ap.add_argument("--minutes", type=float, default=20)
    ap.add_argument("--jobs", type=int, default=2)
    a = ap.parse_args()
    if a.patterns:
        patterns()
    else:
        search(tuple(int(c) for c in a.sigma), tuple(int(v) for v in a.seed.split(",")) if a.seed else (), a.minutes, a.jobs)
