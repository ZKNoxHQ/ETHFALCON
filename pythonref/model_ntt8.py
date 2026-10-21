#!/usr/bin/env python3
# model_ntt8.py -- replays, lane by lane on concrete values, the Falcon-512 product
# schedule of pythonref/sched512.py that gen_ntt8.py emits (falconProduct8), with the
# replay of pythonref/replay.py, and checks
#   - every lane against the per-coefficient bound of the analysis after every step,
#   - every REDC for lane locality, every Barrett for its input range,
#   - the kernel word as emitted (512-bit product split by mul / mulmod, lanes apart),
#   - the result against the scalar transforms of ZKNOX_NTT_falcon_packed.sol (same
#     psirev tables, asserted) and the subring algebra (six aligned layers, zeta_w, 64^-1).
#
#   python3 pythonref/model_ntt8.py
#
# Layout of the emitted chain: 64 words of eight 32-bit lanes, coefficient 8w + j in lane
# j of word w; the key word u holds the residues 2u and 2u + 1 of the key's subring form
# interleaved (replay.pack_key); the result is compact (16-bit fields 2q - x, x < 2q).
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sched512  # noqa: E402
from replay import kernel_word, pack_key, ref_fw, ref_fw_aligned, ref_inv, ref_inv_aligned, ref_submul, run, subring_key, unpack_key  # noqa: E402

S = sched512.S
q, N, R = S.q, S.N, S.R

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "..", "src", "ZKNOX_NTT_falcon_packed.sol")).read()
ARRAYS = re.findall(r"uint256\[32\] memory psirev = \[(.*?)\];", SRC, re.S)
assert len(ARRAYS) == 2


def _parse(a):
    w = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", a)]
    assert len(w) == 32
    return [(w[i >> 4] >> (16 * (i & 15))) & 0xFFFF for i in range(512)]


assert _parse(ARRAYS[0]) == S.FW and _parse(ARRAYS[1]) == S.INV, "psirev tables of the packed transforms differ from sched512"


def main():
    rng = random.Random(7)
    assert S.ZETA == [S.FW[32 + w // 2] if w % 2 == 0 else (q - S.FW[32 + w // 2]) % q for w in range(64)]
    assert unpack_key(S, pack_key(S, list(range(512)))) == list(range(512))
    # the subring form against the full transform
    for _ in range(4):
        a = [rng.randrange(q) for _ in range(N)]
        h = [rng.randrange(q) for _ in range(N)]
        A, B = ref_fw_aligned(S, a), ref_fw_aligned(S, h)
        c = sum((ref_submul(A[8 * w : 8 * w + 8], B[8 * w : 8 * w + 8], S.ZETA[w]) for w in range(64)), [])
        assert ref_inv_aligned(S, c) == ref_inv(S, [(x * y) % q for x, y in zip(ref_fw(S, a), ref_fw(S, h))])
    print("4 random pairs: subring products (six layers, zeta_w, 64^-1) == INTT(NTT(a) o NTT(h))")

    # the emitted schedule, lane by lane with the bounds of the analysis
    steps = S.spec_product(S.PROD_PRE, S.PROD_RED)
    biases, log, _ = S.analyze(steps)
    print("schedule:", " | ".join(f"{label} <= {m / q:.2f}q" for label, m in log))
    maxima = []
    for trial in range(40):
        a = [q - 1] * N if trial == 0 else [rng.randrange(q) for _ in range(N)]
        # keys are range-checked by the verifier (fields < q): random polynomials, and the
        # extreme subring forms
        h = [q - 1] * N if trial in (0, 1) else ([0] * N if trial == 2 else [rng.randrange(q) for _ in range(N)])
        key = [q - 1] * N if trial == 3 else subring_key(S, h)
        if trial == 3:
            ref_key_full = ref_fw(S, ref_inv_aligned(S, key))  # the polynomial whose subring form is all q - 1
            ref = ref_inv(S, [(x * y) % q for x, y in zip(ref_fw(S, a), ref_key_full)])
        else:
            ref = ref_inv(S, [(x * y) % q for x, y in zip(ref_fw(S, a), ref_fw(S, h))])
        lanes = run(S, steps, biases, a, key)
        assert all(x < 2 * q and x % q == r for x, r in zip(lanes, ref)), f"mismatch, trial {trial}"
        maxima.append(max(lanes))
    print(f"40 products (random, saturated, zero): replay == INTT(NTT(a) o NTT(h)) mod q, lanes < 2q (stored as 2q - x), max output = {max(maxima) / q:.3f} q")
    # the kernel word as emitted, with the lanes of mul / mulmod kept apart
    for _ in range(200):
        A = [rng.randrange(2 * q) for _ in range(8)]
        B = [rng.randrange(q) for _ in range(8)]
        w = rng.randrange(64)
        out = kernel_word(A, B, S.ZETAM[w])
        assert [(x * R) % q for x in out] == ref_submul(A, B, S.ZETA[w])
    print("200 kernel words: mul / mulmod split == schoolbook product in Z_q[X] / (X^8 - zeta_w), times R^-1")


if __name__ == "__main__":
    main()
