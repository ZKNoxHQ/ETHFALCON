#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
# bench_verity1024.py -- the 100 NIST KAT of Falcon-1024 as separate transactions on a
# local node, for ZKNOX_falcon1024 and ZKNOX_falcon1024_verity: every account is cold in
# every transaction, messages of 33 to 3,300 bytes. Prints the mean receipt and the mean
# execution (receipt - 21,000 - calldata), the deployment costs and the creation sizes.
#
#   forge build
#   anvil --hardfork cancun &
#   python3 pythonref/bench_verity1024.py [http://127.0.0.1:8545]
import json
import os
import sys
import time
import urllib.request

from kat_calldata import encode_verify

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8545"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
    req = urllib.request.Request(URL, body, {"Content-Type": "application/json"})
    out = json.load(OPENER.open(req, timeout=120))
    if "error" in out:
        raise RuntimeError(out["error"])
    return out["result"]


SENDER = rpc("eth_accounts")[0]


def send(data, to=None):
    tx = {"from": SENDER, "data": "0x" + data.hex(), "gas": hex(25_000_000)}
    if to:
        tx["to"] = to
    sent = rpc("eth_sendTransaction", tx)
    for _ in range(600):
        receipt = rpc("eth_getTransactionReceipt", sent)
        if receipt:
            assert int(receipt["status"], 16) == 1, receipt
            return receipt
        time.sleep(0.05)
    raise RuntimeError("no receipt")


def runtime(path):
    return bytes.fromhex(open(os.path.join(ROOT, path)).read().strip())


def deploy_runtime(code):
    """an eleven-byte initializer returns the runtime that follows"""
    init = b"\x61" + len(code).to_bytes(2, "big") + bytes.fromhex("8061000b5f395ff3") + code
    receipt = send(init)
    return receipt["contractAddress"], int(receipt["gasUsed"], 16), len(init)


def creation(name):
    art = json.load(open(os.path.join(ROOT, "out", f"{name}.sol", f"{name}.json")))
    return bytes.fromhex(art["bytecode"]["object"][2:])


def word(n):
    return n.to_bytes(32, "big")


def padded(b):
    return word(len(b)) + b + bytes(-len(b) % 32)


def calldata_gas(data):
    return sum(16 if b else 4 for b in data)


def main():
    vec = json.load(open(os.path.join(ROOT, "test", "falcon1024_vectors.json")))["kat"]
    calls = [encode_verify(bytes.fromhex(v["msg"][2:]), bytes.fromhex(v["salt"][2:]),
                           [int(x, 16) for x in v["s2"]], [int(x, 16) for x in v["ntth"]]) for v in vec]

    helper, g, n = deploy_runtime(runtime("test/f1600_zknox.hex"))
    print(f"Keccak helper of ZKNOX_falcon1024: creation {g} gas, {n} bytes")
    init = creation("ZKNOX_falcon1024") + word(int(helper, 16))
    receipt = send(init)
    reference = receipt["contractAddress"]
    print(f"ZKNOX_falcon1024: creation {int(receipt['gasUsed'], 16)} gas, {len(init)} bytes")

    h2p, g, n = deploy_runtime(runtime("test/h2p1024.hex"))
    print(f"hash-to-point kernel: creation {g} gas, {n} bytes")
    fwd, inv = runtime("verity/generated/forward1024.hex"), runtime("verity/generated/inverse1024.hex")
    args = word(int(h2p, 16)) + word(96) + word(96 + len(padded(fwd))) + padded(fwd) + padded(inv)
    init = creation("ZKNOX_falcon1024_verity") + args
    receipt = send(init)
    verity = receipt["contractAddress"]
    print(f"ZKNOX_falcon1024_verity with its two kernels: creation {int(receipt['gasUsed'], 16)} gas, "
          f"{len(init)} bytes (limit 49152)")

    for name, target in (("ZKNOX_falcon1024", reference), ("ZKNOX_falcon1024_verity", verity)):
        receipts, execs = [], []
        for data in calls:
            ok = rpc("eth_call", {"from": SENDER, "to": target, "data": "0x" + data.hex()}, "latest")
            assert int(ok, 16) == 1
            used = int(send(data, target)["gasUsed"], 16)
            receipts.append(used)
            execs.append(used - 21000 - calldata_gas(data))
        print(f"{name}: {len(calls)} KAT, execution mean {sum(execs) / len(execs):.0f} "
              f"(min {min(execs)}, max {max(execs)}), receipt mean {sum(receipts) / len(receipts):.0f}")


if __name__ == "__main__":
    main()
