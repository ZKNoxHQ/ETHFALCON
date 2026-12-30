"""test/falcon4x_vectors.json against the .rsp files of NIST: same key, message and salt, and the fields of the signature are the
s2 of the compressed signature of NIST. usage: python3 -I tools/kat_check.py ../test"""
import json, sys
D = sys.argv[1]
J = json.load(open(D + "/falcon4x_vectors.json"))
def decomp(b, n):
    bits = "".join(f"{x:08b}" for x in b); p = 0; r = []
    for _ in range(n):
        s = bits[p]; lo = int(bits[p+1:p+8], 2); p += 8; k = 0
        while bits[p] == "0": k += 1; p += 1
        p += 1; v = 128 * k + lo
        assert not (v == 0 and s == "1")
        r.append(-v if s == "1" else v)
    assert set(bits[p:]) <= {"0"}
    return r
for n in (512, 1024):
    cur = {}; R = []
    for l in open(f"{D}/falcon{n}-KAT.rsp"):
        if " = " in l:
            k, v = l.strip().split(" = "); cur[k] = v
            if k == "sm": R.append(dict(cur))
    V = J[f"kat{n}"]; assert len(R) == len(V) == 100
    for r, v in zip(R, V):
        sm = bytes.fromhex(r["sm"]); ml = int(r["mlen"]); L = int.from_bytes(sm[:2], "big")
        salt, msg, es = sm[2:42], sm[42:42+ml], sm[42+ml:]
        sig, pk, m = (bytes.fromhex(v[k][2:]) for k in ("sig", "pk", "msg"))
        assert len(es) == L and es[0] == 0x20 + {512: 9, 1024: 10}[n] and msg == m == bytes.fromhex(r["msg"]) and pk == bytes.fromhex(r["pk"])
        assert sig[:40] == salt
        s2 = decomp(es[1:], n)
        for g in range(n // 8):
            w = int.from_bytes(sig[40+12*g:52+12*g], "big")
            for j in range(8): assert (w >> (12*j)) % 4096 - 2048 == s2[8*g+j]
    print(n, "100 vectors are those of NIST")
