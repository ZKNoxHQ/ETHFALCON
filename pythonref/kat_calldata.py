#!/usr/bin/env python3
# kat_calldata.py -- the ABI-encoded verify(bytes,bytes,uint256[],uint256[]) calldata of the
# NIST KAT of each verifier, for pythonref/profile_evm.py:
#
#   python3 pythonref/kat_calldata.py 512 > cd512.hex     (test/falcon8.t.sol: message, salt, s2, pkcSub)
#   python3 pythonref/kat_calldata.py 1024 > cd1024.hex   (test/falcon1024_vectors.json, KAT 0)
import json
import os
import re
import sys

from eth_utils import keccak

HERE = os.path.dirname(os.path.abspath(__file__))


def abi_bytes(b):
    return len(b).to_bytes(32, "big") + b + b"\0" * ((32 - len(b) % 32) % 32)


def abi_arr(ws):
    return len(ws).to_bytes(32, "big") + b"".join(w.to_bytes(32, "big") for w in ws)


def encode_verify(msg, salt, s2, ntth):
    sel = keccak(text="verify(bytes,bytes,uint256[],uint256[])")[:4]
    parts = [abi_bytes(msg), abi_bytes(salt), abi_arr(s2), abi_arr(ntth)]
    head, off = b"", 4 * 32
    for p in parts:
        head += off.to_bytes(32, "big")
        off += len(p)
    return sel + head + b"".join(parts)


def unescape(s):
    return bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", s))


def main():
    n = int(sys.argv[1])
    if n == 512:
        src = open(os.path.join(HERE, "..", "test", "falcon8.t.sol")).read()
        key = [int(x) for x in re.findall(r"\d+", re.search(r"uint256\[\] pkcSub = \[(.*?)\];", src, re.S).group(1))]
        s2 = [int(x) for x in re.findall(r"\d+", re.search(r"uint256\[32\] memory tmp_s2 = \[(.*?)\];", src, re.S).group(1))]
        msg = unescape(re.search(r'bytes message =\s*"(.*?)";', src, re.S).group(1))
        salt = unescape(re.search(r'salt =\s*"(.*?)";', src, re.S).group(1))
    else:
        v = json.load(open(os.path.join(HERE, "..", "test", "falcon1024_vectors.json")))["kat"][0]
        msg, salt = bytes.fromhex(v["msg"][2:]), bytes.fromhex(v["salt"][2:])
        s2, key = [int(x, 16) for x in v["s2"]], [int(x, 16) for x in v["ntth"]]
    sys.stdout.write(encode_verify(msg, salt, s2, key).hex() + "\n")


if __name__ == "__main__":
    main()
