#!/usr/bin/env python3
# gen_falcon_vectors.py -- verifier vectors for test/falcon8.t.sol (n = 512) and
# test/falcon1024.t.sol (n = 1024):
#
#   python3 pythonref/gen_falcon_vectors.py 512     writes test/falcon512_vectors.json
#   python3 pythonref/gen_falcon_vectors.py 1024    writes test/falcon1024_vectors.json
#
# 1. the 100 NIST round-3 KAT vectors of test/falcon<n>-KAT.rsp (Falcon-Round3.zip, sha256
#    pinned) decoded to the verifier's inputs: salt, message, s2 mod q compacted, ntth = the
#    key in the subring form of the aligned NTT layers (residue w = h mod X^8 - zeta_w,
#    replay.subring_key) packed as the verifier takes it (replay.pack_key: word u = residues
#    2u, 2u + 1 interleaved), with the exact squared norm;
# 2. random (salt, message, s2, ntth) with the exact squared norm the verifier must
#    compute, from an independent scalar model (hashlib SHAKE256, scalar NTT loops).
# jsref/check_falcon_kat.mjs <n> re-verifies the KAT triples with noble's falcon<n>.verify.
import hashlib
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from encoding import decompress  # noqa: E402
from replay import pack_key, ref_fw_aligned, ref_inv_aligned, ref_submul  # noqa: E402
from sched import Sched  # noqa: E402

q = 12289
HERE = os.path.dirname(os.path.abspath(__file__))
PARAMS = {
    512: {"bound": 34034726, "pk": 0x09, "sig": 0x29, "sha256": "dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd"},
    1024: {"bound": 70265242, "pk": 0x0A, "sig": 0x2A, "sha256": "036a0bf5260573cec44977284dfef756cd1143db9961b981bd1fb55828acb20d"},
}


def parse_rsp(path):
    vecs, cur = [], {}
    for line in open(path):
        line = line.strip()
        if " = " in line:
            k, v = line.split(" = ", 1)
            if k == "count" and cur:
                vecs.append(cur)
                cur = {}
            cur[k] = v
    if cur:
        vecs.append(cur)
    return vecs


def decode_pk(pk, N, header):
    assert pk[0] == header, "public key header"
    assert len(pk) == 1 + (N * 14 + 7) // 8
    bits = int.from_bytes(pk[1:], "big")
    total = (len(pk) - 1) * 8
    h = [(bits >> (total - 14 * (i + 1))) & 0x3FFF for i in range(N)]
    assert all(x < q for x in h)
    return h


def decode_sm(sm, mlen, N, header):
    slen = (sm[0] << 8) | sm[1]
    salt = sm[2:42]
    msg = sm[42 : 42 + mlen]
    esig = sm[42 + mlen :]
    assert slen == len(esig), (slen, len(esig))
    assert esig[0] == header, "compressed signature header"
    s2 = decompress(esig[1:], len(esig) - 1, N)
    assert s2 is not False
    return salt, msg, s2


def hash_to_point(salt, msg, N):
    out, need = [], 1
    while True:
        stream = hashlib.shake_256(salt + msg).digest(2 * 4 * N * need)
        out = []
        for j in range(0, len(stream), 2):
            t = (stream[j] << 8) | stream[j + 1]
            if t < 5 * q:
                out.append(t % q)
                if len(out) == N:
                    return out
        need += 1


def centred_sq(x):
    x %= q
    return x * x if x <= q // 2 else (q - x) * (q - x)


def norm(S, salt, msg, s2, ntth):
    """s2 canonical, ntth the key in subring form (canonical fields, coefficient order)"""
    A = ref_fw_aligned(S, s2)
    c = sum((ref_submul(A[8 * w : 8 * w + 8], ntth[8 * w : 8 * w + 8], S.ZETA[w]) for w in range(S.N // 8)), [])
    s1 = ref_inv_aligned(S, c)
    h = hash_to_point(salt, msg, S.N)
    return sum(centred_sq(x) for x in s2) + sum(centred_sq(a - b) for a, b in zip(h, s1))


def words(ws):
    return ["0x" + format(w, "064x") for w in ws]


def compact(p, N):
    return words(sum(p[16 * c + i] << (16 * i) for i in range(16)) for c in range(N // 16))


def main():
    N = int(sys.argv[1])
    P = PARAMS[N]
    S = Sched(N)
    rsp = os.path.join(HERE, "..", "test", f"falcon{N}-KAT.rsp")
    out = os.path.join(HERE, "..", "test", f"falcon{N}_vectors.json")
    assert hashlib.sha256(open(rsp, "rb").read()).hexdigest() == P["sha256"]
    kat = []
    for v in parse_rsp(rsp):
        pk = bytes.fromhex(v["pk"])
        sm = bytes.fromhex(v["sm"])
        mlen = int(v["mlen"])
        salt, msg, s2 = decode_sm(sm, mlen, N, P["sig"])
        assert msg == bytes.fromhex(v["msg"])
        h = decode_pk(pk, N, P["pk"])
        s2q = [x % q for x in s2]
        ntth = ref_fw_aligned(S, h)
        nrm = norm(S, salt, msg, s2q, ntth)
        assert nrm <= P["bound"], (v["count"], nrm)
        kat.append(
            {
                "count": int(v["count"]),
                "msg": "0x" + msg.hex(),
                "salt": "0x" + salt.hex(),
                "s2": compact(s2q, N),
                "ntth": words(pack_key(S, ntth)),
                "norm": nrm,
                "pk": "0x" + pk.hex(),
                "sig": "0x" + bytes([P["sig"] | 0x10]).hex() + salt.hex() + sm[43 + mlen :].hex(),
            }
        )
    print(f"n = {N}: {len(kat)} KAT vectors decoded, all norms <= {P['bound']}, max {max(k['norm'] for k in kat)}")

    rng = random.Random(int(f"0x{N}", 16))
    rnd = []
    for i in range(12):
        salt = bytes(rng.randrange(256) for _ in range(40))
        msg = bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 32, 95, 96, 200])))
        amp = [0, 3, 200, 6144, 6144, 6144, 100, 1, 50, 6144, 2000, 6144][i]
        s2 = [rng.randrange(-amp, amp + 1) % q for _ in range(N)]
        if i == 4:
            s2 = [6144 if j & 1 else 6145 for j in range(N)]  # both centring edges
        ntth = [rng.randrange(q) for _ in range(N)]
        if i == 5:
            ntth = [q - 1] * N
        if i == 8:
            ntth = [0] * N
        rnd.append({"msg": "0x" + msg.hex(), "salt": "0x" + salt.hex(), "s2": compact(s2, N), "ntth": words(pack_key(S, ntth)), "norm": norm(S, salt, msg, s2, ntth)})
    json.dump({"kat_source": f"falcon{N}-KAT.rsp (NIST round 3)", "bound": P["bound"], "kat": kat, "random": rnd}, open(out, "w"), indent=1)
    print(f"{len(rnd)} random cases, wrote {os.path.relpath(out)}")


if __name__ == "__main__":
    main()
