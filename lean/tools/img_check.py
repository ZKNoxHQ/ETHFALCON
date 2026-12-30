"""The bytes that the proofs speak of are those of the contracts: Img*.lean against the artifacts of `forge build` (runtime
code and places of the immutables), HImg*.lean against test/f1600x4_falcon*.hex. Run from lean/: python3 tools/img_check.py"""
import json, re
def rd(p):
    t = open(p).read()
    N = int(re.search(r"^def N : Nat := (0x[0-9a-f]+)", t, re.M).group(1), 16); n = int(re.search(r"^def size : Nat := (\d+)", t, re.M).group(1))
    return N.to_bytes(n, "big"), t
for v in ("512", "1024", "512p", "1024p"):
    c = f"ZKNOX_falcon{v}_shake4x"
    b, t = rd(f"Falcon4x/Img{v}.lean")
    a = json.load(open(f"../out/{c}.sol/{c}.json"))["deployedBytecode"]
    assert bytes.fromhex(a["object"][2:]) == b, c
    im = sorted(x["start"] - 1 for l in a["immutableReferences"].values() for x in l)
    assert im == [int(x) for x in re.findall(r"\((\d+), 0\)", re.search(r"im := \[(.*?)\]", t).group(1))], c
    win = eval(re.search(r"win := (\[.*?\])", t).group(1))
    assert all(b[i] == 0x7f for i in im)
    print(c, len(b), "bytes, immutables at", im, "windows", win)
for f, h in (("x", "f1600x4_falcon"), ("g", "f1600x4_falcon_8024")):
    b, _ = rd(f"Falcon4x/HImg{f}.lean")
    assert bytes.fromhex(open(f"../test/{h}.hex").read().strip().removeprefix("0x")) == b, h
    print(h, len(b), "bytes")
