#!/usr/bin/env python3
# falcon512_bench.py -- ZKNOX_falcon512 in whole transactions through a cold ERC-1967 proxy, on revm, beside
# ZKNOX_falcon8 and ZKNOX_falcon512_shake4x: the bench of falcon4x_bench.py, same 100 keys and digests.
#
#   forge build && python3 pythonref/falcon512_bench.py KSBENCH
#
# KSBENCH: see falcon4x_bench.py. Every answer is checked; then wrong inputs: another key, one bit
# flipped in the salt, the digest and the key, s2 altered (answer compared with the exact norm).
import json
import os
import random
import subprocess
import sys
import tempfile

import falcon4x_bench as B

HERE = os.path.dirname(os.path.abspath(__file__))
rd = lambda f: bytes.fromhex(open(os.path.join(HERE, "..", "test", f)).read().strip().removeprefix("0x"))


def scenario(fork, data):
    arg = lambda i: bytes(12) + bytes.fromhex(B.create_address(i)[2:])
    inits = [B.creation(rd("f1600_zknox.hex")), B.creation(rd("f1600x4_falcon.hex")), B.creation(rd("h2p512.hex")), B.creation(rd("falcon512_kernel.hex")),
             B.artifact("ZKNOX_falcon8") + arg(0), B.artifact("ZKNOX_falcon512_shake4x") + arg(1), B.artifact("ZKNOX_falcon512") + arg(2) + arg(3)]
    accounts, calls = [], []
    for i, impl in enumerate((4, 5, 6)):
        accounts.append(dict(addr="0x" + format(0x196700 + i, "040x"), code=B.PROXY_CODE.hex(),
                             storage=[["0x" + format(B.SLOT, "064x"), "0x" + B.create_address(impl)[2:].zfill(64)]]))
    O, H, V = (a["addr"] for a in accounts)
    add = lambda to, d, e, l: calls.append(dict(to=to, data=d.hex(), expect=e.hex(), label=l))
    enc = lambda r, s2=None: B.encode(512, r["salt"], r["digest"], s2 or r["s2"])
    for r in data:
        c = [int(x, 16) for x in B.compact([x % B.q for x in r["s2"]], 512)]
        add(O, B.old_call(r["digest"], r["salt"], c, r["words"]), (1).to_bytes(32, "big"), "ZKNOX_falcon8")
        add(H, B.call(r["wire"], r["digest"], enc(r)), B.ACCEPT, "ZKNOX_falcon512_shake4x (hint)")
        add(V, B.call(r["wire"], r["digest"], enc(r)[:808]), B.ACCEPT, "ZKNOX_falcon512")
    rng = random.Random(512)
    r = data[0]
    sig = enc(r)[:808]
    for i in range(1, 100):
        add(V, B.call(data[i]["wire"], r["digest"], sig), B.REJECT, "x key")
    for b in range(40):
        s = bytearray(sig)
        s[b] ^= 1 << rng.randrange(8)
        add(V, B.call(r["wire"], r["digest"], bytes(s)), B.REJECT, "x salt")
    for b in range(32):
        d = bytearray(r["digest"])
        d[b] ^= 1 << rng.randrange(8)
        add(V, B.call(r["wire"], bytes(d), sig), B.REJECT, "x digest")
    for b in range(0, 896, 7):
        k = bytearray(r["wire"])
        k[b] ^= 1 << rng.randrange(8)
        add(V, B.call(bytes(k), r["digest"], sig), B.REJECT, "x key bit")
    for _ in range(60):
        s2 = list(r["s2"])
        j = rng.randrange(512)
        s2[j] = max(-2047, min(2047, s2[j] + rng.choice((-1, 1)) * rng.choice((1, 1, 2, 5, 40, 2000))))
        e = B.norm(B.SCHED[512], r["salt"], r["digest"], [x % B.q for x in s2], r["res"]) <= B.PARAMS[512]["bound"]
        add(V, B.call(r["wire"], r["digest"], enc(r, s2)[:808]), B.ACCEPT if e else B.REJECT, f"x s2 {'accepted' if e else 'refused'}")
    return dict(sender=B.SENDER, spec=fork, deploy=[dict(init=x.hex(), expect=B.create_address(i)) for i, x in enumerate(inits)], accounts=accounts, calls=calls)


def main():
    data = B.rows(512)
    for fork in ("OSAKA", "AMSTERDAM"):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(scenario(fork, data), f)
        r = subprocess.run([sys.argv[1], "bench", f.name], capture_output=True, text=True)
        print(f"== {'Bogota' if fork == 'AMSTERDAM' else 'Osaka'}   {r.stderr.strip().splitlines()[0]}")
        print(r.stdout[:3000].rstrip())
        os.unlink(f.name)
        assert r.returncode == 0, r.stderr


if __name__ == "__main__":
    main()
