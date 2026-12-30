#!/usr/bin/env python3
# falcon4x_encode.py -- signature format of the hinted verifiers (ZKNOX_falcon*_shake4x.sol):
#   salt (40) || s2 in 12-bit fields || hint (600)
#
#   python3 pythonref/falcon4x_encode.py vectors   writes test/falcon4x_vectors.json from the
#                                                  NIST KAT vectors of test/falcon*_vectors.json
#   encode(n, salt, message, s2)                   s2: signed coefficients
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "keccak4x")]
from falcon_hint import hint  # noqa: E402

q = 12289


def pack_s2(s2):
    assert all(-2048 < x < 2048 for x in s2)
    return b"".join(sum((x + 2048) << (12 * j) for j, x in enumerate(s2[w : w + 8])).to_bytes(12, "big") for w in range(0, len(s2), 8))


def encode(n, salt, message, s2):
    assert len(salt) == 40 and len(s2) == n
    return salt + pack_s2(s2) + hint(n, salt + message)


def vectors():
    out = {}
    for n in (512, 1024):
        kat = json.load(open(os.path.join(HERE, "..", "test", f"falcon{n}_vectors.json")))["kat"]
        rows = []
        for v in kat:
            b = lambda k: bytes.fromhex(v[k][2:])
            s2 = [(int(w, 16) >> (16 * i)) & 0xFFFF for w in v["s2"] for i in range(16)]
            s2 = [x - q if x > q // 2 else x for x in s2]
            rows.append({"pk": v["pk"], "msg": v["msg"], "sig": "0x" + encode(n, b("salt"), b("msg"), s2).hex()})
        out[f"kat{n}"] = rows
    path = os.path.join(HERE, "..", "test", "falcon4x_vectors.json")
    json.dump(out, open(path, "w"), indent=1)
    print("wrote", os.path.relpath(path))


if __name__ == "__main__":
    assert sys.argv[1:] == ["vectors"], "usage: falcon4x_encode.py vectors"
    vectors()
