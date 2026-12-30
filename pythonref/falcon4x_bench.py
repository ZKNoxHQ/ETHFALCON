#!/usr/bin/env python3
# falcon4x_bench.py -- whole transactions through a cold ERC-1967 proxy, on revm.
#
#   (cd jsref && npm ci && node gen_falcon4x_wallet.mjs)
#   python3 pythonref/keccak4x/falcon_helper.py && forge build
#   python3 pythonref/falcon4x_bench.py KSBENCH [--checks | --detail]
#
# KSBENCH: the revm harness bench/key-specific/glam/ksbench of ZKNoxHQ/ETHDILITHIUM. Inputs: one
# 32-byte digest signed per NIST KAT key (test/falcon4x_wallet.json). The keys are prepared here, in
# Python: an acceptance also checks setKey, compared in test/falcon4x.t.sol.
# --checks adds, for both forks: wrong messages, one bit flipped in each byte of a signature
# (outcome compared with the exact norm) and in the key, signatures of another key.
# --detail splits the means by the number of SHAKE256 blocks and adds setKey, output checked.
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "keccak4x")]
from eth_utils import keccak  # noqa: E402
from encoding import decompress  # noqa: E402
from falcon4x_encode import encode  # noqa: E402
from falcon_hint import hint  # noqa: E402
from gen_falcon_vectors import PARAMS, compact, decode_pk, norm  # noqa: E402
from replay import pack_key, ref_fw_aligned  # noqa: E402
from sched import Sched  # noqa: E402

q = 12289
SENDER = "0x" + "5e" * 20
SLOT = int.from_bytes(keccak(text="eip1967.proxy.implementation"), "big") - 1
PROXY_CODE = bytes.fromhex("365f5f375f5f365f7f") + SLOT.to_bytes(32, "big") + bytes.fromhex("545af43d5f5f3e6036573d5ffd5b3d5ff3")
SEL = keccak(text="verify(bytes,bytes32,bytes)")[:4]
OLD = keccak(text="verify(bytes,bytes,uint256[],uint256[])")[:4]
ACCEPT, REJECT = SEL + bytes(28), b"\xff" * 4 + bytes(28)
SCHED = {n: Sched(n) for n in (512, 1024)}


def create_address(nonce):
    return "0x" + keccak(b"\xd6\x94" + bytes.fromhex(SENDER[2:]) + (b"\x80" if nonce == 0 else bytes([nonce])))[-20:].hex()


def creation(runtime):
    return b"\x62" + len(runtime).to_bytes(3, "big") + bytes.fromhex("80600b5f395ff3") + runtime


def artifact(name):
    return bytes.fromhex(json.load(open(os.path.join(HERE, "..", "out", f"{name}.sol", f"{name}.json")))["bytecode"]["object"][2:])


def pad(b):
    return len(b).to_bytes(32, "big") + b + bytes(-len(b) % 32)


def call(key, digest, sig):
    k = pad(key)
    return SEL + (96).to_bytes(32, "big") + digest + (96 + len(k)).to_bytes(32, "big") + k + pad(sig)


def old_call(digest, salt, s2w, key):
    parts = [pad(digest), pad(salt)] + [len(a).to_bytes(32, "big") + b"".join(w.to_bytes(32, "big") for w in a) for a in (s2w, key)]
    head, off = b"", 128
    for p in parts:
        head += off.to_bytes(32, "big")
        off += len(p)
    return OLD + head + b"".join(parts)


def wire_key(words):
    """14-bit fields; every eighth word in the free bits of the seven before it"""
    out = b""
    for g in range(0, len(words), 8):
        for i in range(7):
            two = (words[g + 7] >> (2 * i)) & int("0003" * 16, 16)
            out += (words[g + i] | two << 14).to_bytes(32, "big")
    return out


def stored_key(S, words, res):
    z = pack_key(S, [x * S.ZETA[i // 8] % q for i, x in enumerate(res)])
    return b"".join(a.to_bytes(32, "big") + b.to_bytes(32, "big") for a, b in zip(words, z))


def rows(n):
    S = SCHED[n]
    out = []
    for v in json.load(open(os.path.join(HERE, "..", "test", "falcon4x_wallet.json")))[str(n)]:
        pk, digest, sig = (bytes.fromhex(v[k]) for k in ("pk", "digest", "sig"))
        salt, s2 = sig[1:41], decompress(sig[41:], len(sig) - 41, n)
        res = ref_fw_aligned(S, decode_pk(pk, n, PARAMS[n]["pk"]))
        words = pack_key(S, res)
        out.append(dict(digest=digest, salt=salt, s2=list(s2), res=res, words=words, wire=wire_key(words), stored=stored_key(S, words, res)))
    return out


def scenario(n, fork, data, checks):
    helper = bytes.fromhex(open(os.path.join(HERE, "..", "test", {"OSAKA": "f1600x4_falcon.hex", "AMSTERDAM": "f1600x4_falcon_8024.hex"}[fork])).read())
    old = bytes.fromhex(open(os.path.join(HERE, "..", "test", "f1600_zknox.hex")).read())
    arg = lambda i: bytes(12) + bytes.fromhex(create_address(i)[2:])
    inits = [creation(helper), creation(old), artifact(f"ZKNOX_falcon{n}_shake4x") + arg(0), artifact(f"ZKNOX_falcon{n}p_shake4x") + arg(0),
             artifact({512: "ZKNOX_falcon8", 1024: "ZKNOX_falcon1024"}[n]) + arg(1)]
    accounts, calls = [], []
    for i, impl in enumerate((2, 3, 4)):
        accounts.append(dict(addr="0x" + format(0x196700 + i, "040x"), code=PROXY_CODE.hex(), storage=[["0x" + format(SLOT, "064x"), "0x" + create_address(impl)[2:].zfill(64)]]))
    W, P, O = (a["addr"] for a in accounts)
    ptr = lambda i: (0xC0DE000000 + i).to_bytes(20, "big")
    add = lambda to, d, e, l: calls.append(dict(to=to, data=d.hex(), expect=e.hex(), label=l))
    for i, r in enumerate(data):
        accounts.append(dict(addr="0x" + ptr(i).hex(), code=(b"\0" + r["stored"]).hex()))
        sig = encode(n, r["salt"], r["digest"], r["s2"])
        add(W, call(r["wire"], r["digest"], sig), ACCEPT, f"{n} key in calldata")
        add(P, call(ptr(i), r["digest"], sig), ACCEPT, f"{n} key stored")
        c = lambda p: [int(x, 16) for x in compact(p, n)]
        add(O, old_call(r["digest"], r["salt"], c([x % q for x in r["s2"]]), r["words"]), (1).to_bytes(32, "big"), f"{n} before")
    if checks:
        rng = random.Random(n)
        S, bound = SCHED[n], PARAMS[n]["bound"]
        r, sig = data[0], encode(n, data[0]["salt"], data[0]["digest"], data[0]["s2"])

        def both(digest, sig, e, l, i=0):
            add(W, call(data[i]["wire"], digest, sig), e, l)
            add(P, call(ptr(i), digest, sig), e, l)
        for i in range(1, 100):
            both(r["digest"], sig, REJECT, "x key", i)
        hint_at = 40 + 12 * n // 8
        for b in list(range(40)) + list(range(hint_at, hint_at + 600)):
            s = bytearray(sig)
            s[b] ^= 1 << rng.randrange(8)
            both(r["digest"], bytes(s), REJECT, "x salt, hint")
        for b in range(32):
            d = bytearray(r["digest"])
            d[b] ^= 1 << rng.randrange(8)
            both(bytes(d), sig, REJECT, "x digest")
            both(bytes(d), encode(n, r["salt"], bytes(d), r["s2"]), REJECT, "x digest, its hint")
        good = 0
        for _ in range(60):
            s2 = list(r["s2"])
            j = rng.randrange(n)
            s2[j] = max(-2047, min(2047, s2[j] + rng.choice((-1, 1)) * rng.choice((1, 1, 2, 5, 40, 2000))))
            e = norm(S, r["salt"], r["digest"], [x % q for x in s2], r["res"]) <= bound
            good += e
            both(r["digest"], encode(n, r["salt"], r["digest"], s2), ACCEPT if e else REJECT, f"x s2 {'accepted' if e else 'refused'}")
        for b in range(0, n * 14 // 8, 7):
            k = bytearray(r["wire"])
            k[b] ^= 1 << rng.randrange(8)
            add(W, call(bytes(k), r["digest"], sig), REJECT, "x wire key")
        both(r["digest"], sig[:-1], REJECT, "x length")
    return dict(sender=SENDER, spec=fork, deploy=[dict(init=x.hex(), expect=create_address(i)) for i, x in enumerate(inits)], accounts=accounts, calls=calls)


def blocks(n, r):
    """SHAKE256 blocks read before n candidates are accepted"""
    x = hashlib.shake_256(r["salt"] + r["digest"]).digest(136 * 40)
    got = i = 0
    while got < n:
        got += int.from_bytes(x[2 * i:2 * i + 2], "big") < 5 * q
        i += 1
    return -(-2 * i // 136)


def detail(n, sc, data):
    for i, c in enumerate(sc["calls"]):
        c["label"] += f", {blocks(n, data[i // 3])} blocks"
    pk = bytes.fromhex(json.load(open(os.path.join(HERE, "..", "test", "falcon4x_wallet.json")))[str(n)][0]["pk"])
    first = keccak(b"\xd6\x94" + bytes.fromhex(create_address(3)[2:]) + b"\x01")[-20:]  # created by the p verifier
    for to, out, l in ((2, data[0]["wire"], "calldata"), (3, first, "stored")):
        sc["calls"].append(dict(to=create_address(to), data=(keccak(text="setKey(bytes)")[:4] + (32).to_bytes(32, "big") + pad(pk)).hex(),
                                expect=((32).to_bytes(32, "big") + pad(out)).hex(), label=f"{n} setKey {l}"))


def main():
    bench, checks = sys.argv[1], "--checks" in sys.argv
    for n in (512, 1024):
        data = rows(n)
        for fork in ("OSAKA", "AMSTERDAM"):
            sc = scenario(n, fork, data, checks)
            if "--detail" in sys.argv:
                detail(n, sc, data)
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                json.dump(sc, f)
            r = subprocess.run([bench, "bench", f.name], capture_output=True, text=True)
            print(f"== Falcon-{n} {'Bogota' if fork == 'AMSTERDAM' else 'Osaka'}   {r.stderr.strip().splitlines()[0]}")
            print(r.stdout[:3000].rstrip())
            if "--keep" in sys.argv:
                print(f.name)
            else:
                os.unlink(f.name)
            assert r.returncode == 0, r.stderr


if __name__ == "__main__":
    main()
