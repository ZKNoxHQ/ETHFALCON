"""test/falcon1024_vectors.json against falcon1024-KAT.rsp of NIST: the same public key, message, salt and compressed signature.
That the words of the vectors denote them is checked by Falcon1024/Kat.lean. usage: python3 -I tools/f1024_kat.py ../test"""
import json, sys
D = sys.argv[1]
V = json.load(open(D + "/falcon1024_vectors.json"))["kat"]
cur = {}; R = []
for l in open(f"{D}/falcon1024-KAT.rsp"):
    if " = " in l:
        k, v = l.strip().split(" = "); cur[k] = v
        if k == "sm": R.append(dict(cur))
assert len(R) == len(V) == 100
for r, v in zip(R, V):
    sm = bytes.fromhex(r["sm"]); ml = int(r["mlen"]); L = int.from_bytes(sm[:2], "big")
    salt, msg, es = sm[2:42], sm[42:42+ml], sm[42+ml:]
    b = {k: bytes.fromhex(v[k][2:]) for k in ("sig", "pk", "msg", "salt")}
    assert len(es) == L and es[0] == 0x2a and msg == b["msg"] == bytes.fromhex(r["msg"]) and b["pk"] == bytes.fromhex(r["pk"])
    assert b["salt"] == salt and b["sig"] == bytes([0x3a]) + salt + es[1:] + bytes(len(b["sig"]) - 40 - len(es))
print("falcon1024_vectors.json: 100 vectors are those of NIST")
