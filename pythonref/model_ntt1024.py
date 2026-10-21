#!/usr/bin/env python3
# model_ntt1024.py -- replays, lane by lane on concrete values, the three schedules of
# pythonref/sched1024.py that gen_ntt1024.py emits (falconNTT1024, falconINTT1024,
# falconProduct1024), with the replay of pythonref/replay.py, and checks
#   - every lane against the per-coefficient bound of the analysis after every step,
#   - every REDC for lane locality, every Barrett for its input range,
#   - the results against a scalar reference and against the @noble/post-quantum vectors of
#     test/ntt1024_vectors.json (jsref/gen_ntt1024_vectors.mjs).
#
#   python3 pythonref/model_ntt1024.py
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sched1024  # noqa: E402
from replay import kernel_word, pack_key, ref_fw, ref_fw_aligned, ref_inv, ref_product, ref_submul, run, subring_key, unpack_key  # noqa: E402

S = sched1024.S
q, N, R = S.q, S.N, S.R


def unpack(words):
    return [(int(words[i >> 4], 16) >> (16 * (i & 15))) & 0xFFFF for i in range(N)]


def main():
    ntt_steps = S.spec_ntt(S.NTT_BARS)
    intt_steps = S.spec_intt(S.INTT_PRE, S.INTT_RED)
    prod_steps = S.spec_product(S.PROD_PRE, S.PROD_RED)
    b_ntt, _, _ = S.analyze(ntt_steps)
    b_intt, _, _ = S.analyze(intt_steps)
    b_prod, _, _ = S.analyze(prod_steps)
    assert S.ZETA == [S.FW[64 + w // 2] if w % 2 == 0 else (q - S.FW[64 + w // 2]) % q for w in range(128)]
    assert unpack_key(S, pack_key(S, list(range(N)))) == list(range(N))

    here = os.path.dirname(os.path.abspath(__file__))
    vec = json.load(open(os.path.join(here, "..", "test", "ntt1024_vectors.json")))
    for v in vec["vectors"]:
        a = unpack(v["a"])
        assert run(S, ntt_steps, b_ntt, a) == ref_fw(S, a) == unpack(v["ntt"]), v["name"]
        assert run(S, intt_steps, b_intt, a) == ref_inv(S, a) == unpack(v["intt"]), v["name"]
    print(f"{len(vec['vectors'])} vectors of {vec['source']}: NTT and INTT replays == scalar reference == noble")

    rng = random.Random(1024)
    for _ in range(8):
        a = [rng.randrange(q) for _ in range(N)]
        assert run(S, ntt_steps, b_ntt, a) == ref_fw(S, a)
        assert run(S, intt_steps, b_intt, a) == ref_inv(S, a)
    print("8 random polynomials: NTT and INTT replays == scalar reference")

    # the subring form of the product against the full transform, then the SWAR replay
    for _ in range(4):
        s2 = [rng.randrange(q) for _ in range(N)]
        h = [rng.randrange(q) for _ in range(N)]
        assert ref_product(S, s2, h) == ref_inv(S, [x * y % q for x, y in zip(ref_fw(S, s2), ref_fw(S, h))])
    print("4 random pairs: subring products (seven layers, zeta_w, 128^-1) == INTT(NTT(s2) o NTT(h))")
    cases = [([rng.randrange(q) for _ in range(N)], [rng.randrange(q) for _ in range(N)]) for _ in range(8)]
    cases += [([q - 1] * N, [q - 1] * N), ([q - 1] * N, [0] * N), ([0] * N, [q - 1] * N)]
    for s2, h in cases:
        lanes = run(S, prod_steps, b_prod, s2, subring_key(S, h))
        ref = ref_inv(S, [x * y % q for x, y in zip(ref_fw(S, s2), ref_fw(S, h))])
        assert all(x < 2 * q and x % q == r for x, r in zip(lanes, ref))
    print(f"{len(cases)} products (random, saturated, zero): replay == INTT(NTT(s2) o NTT(h)) mod q, lanes < 2q (stored as 2q - x)")
    for _ in range(200):
        A = [rng.randrange(2 * q) for _ in range(8)]
        B = [rng.randrange(q) for _ in range(8)]
        w = rng.randrange(128)
        assert [(x * R) % q for x in kernel_word(A, B, S.ZETAM[w])] == ref_submul(A, B, S.ZETA[w])
    print("200 kernel words: mul / mulmod split == schoolbook product in Z_q[X] / (X^8 - zeta_w), times R^-1")


if __name__ == "__main__":
    main()
