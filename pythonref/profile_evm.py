#!/usr/bin/env python3
# profile_evm.py -- opcode-level gas profile of a verify call, run in py-evm (Cancun) on the
# forge build output, attributed to source functions through the solc source map. Only the
# verifier's own frame is profiled: the helper call's cost lands on its STATICCALL, under
# _f1600Resident. The source map of via-IR code points the pushes of a literal at the first
# function that used it, so the attribution is smoothed by a majority vote over a window of
# executed steps; the per-function totals match forge's probes (test/profile1024.t.sol).
#
#   pip install py-evm
#   forge build
#   python3 pythonref/profile_evm.py . ZKNOX_falcon8 test/f1600_zknox.hex calldata.hex [--by-op]
#   python3 pythonref/profile_evm.py . ZKNOX_falcon1024 test/f1600_zknox.hex calldata.hex --dump=hashToPointNormS1c,400
#
# calldata.hex: the ABI-encoded verify(bytes,bytes,uint256[],uint256[]) call (hex, 0x optional),
# e.g. from the KAT of test/falcon8.t.sol or test/falcon1024_vectors.json. --by-op adds the
# opcode mix of each function; --dump=<function>[,<count>[,<skip>]] prints the executed
# opcodes from the first step attributed to that function.
import glob
import json
import os
import re
import sys
from collections import defaultdict

from eth.constants import BLANK_ROOT_HASH
from eth.db.atomic import AtomicDB
from eth.vm.execution_context import ExecutionContext
from eth.vm.forks.cancun.computation import CancunComputation
from eth.vm.forks.cancun.state import CancunState
from eth.vm.message import Message
from eth.vm.transaction_context import BaseTransactionContext
from eth_utils import to_canonical_address

REPO = sys.argv[1]
CONTRACT = sys.argv[2]
HELPER_HEX = sys.argv[3]
CALLDATA = bytes.fromhex(open(sys.argv[4]).read().strip().replace("0x", ""))
BY_OP = "--by-op" in sys.argv

HELPER = to_canonical_address("0x" + "11" * 20)
TARGET = to_canonical_address("0x" + "22" * 20)
SENDER = to_canonical_address("0x" + "33" * 20)

art = json.load(open(os.path.join(REPO, "out", CONTRACT + ".sol", CONTRACT + ".json")))
code = bytearray(bytes.fromhex(art["deployedBytecode"]["object"][2:]))
for refs in art["deployedBytecode"]["immutableReferences"].values():
    for r in refs:
        code[r["start"] : r["start"] + r["length"]] = HELPER.rjust(32, b"\0")
code = bytes(code)
srcmap = art["deployedBytecode"]["sourceMap"]

# source ids: the build-info that knows this contract's source id
sid = art["id"]
id_to_path = None
for f in glob.glob(os.path.join(REPO, "out", "build-info", "*.json")):
    bi = json.load(open(f))
    m = bi["source_id_to_path"]
    if str(sid) in m and m[str(sid)].endswith(CONTRACT + ".sol"):
        id_to_path = {int(k): v for k, v in m.items()}
        break
assert id_to_path, "build-info not found"

# function name by (file, offset): the declaration starting last before the offset
FUNCS = {}
for i, p in id_to_path.items():
    fp = os.path.join(REPO, p)
    if not os.path.exists(fp):
        continue
    txt = open(fp).read()
    decl = [(m.start(), m.group(1)) for m in re.finditer(r"\bfunction\s+(\w+)\s*\(", txt)]
    decl += [(m.start(), "contract " + m.group(1)) for m in re.finditer(r"\bcontract\s+(\w+)", txt)]
    FUNCS[i] = sorted(decl)


def func_of(fid, off):
    d = FUNCS.get(fid)
    if not d:
        return f"file{fid}"
    name = os.path.basename(id_to_path[fid]) + ":?"
    for start, n in d:
        if start <= off:
            name = n
        else:
            break
    return name


# pc -> instruction index -> source map entry
pcs = []
pc = 0
while pc < len(code):
    pcs.append(pc)
    op = code[pc]
    pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
entries = []
s = l = f = 0
for e in srcmap.split(";"):
    parts = e.split(":")
    if len(parts) > 0 and parts[0] != "":
        s = int(parts[0])
    if len(parts) > 1 and parts[1] != "":
        l = int(parts[1])
    if len(parts) > 2 and parts[2] != "":
        f = int(parts[2])
    entries.append((s, l, f))
pc_to_entry = {}
for idx, p in enumerate(pcs):
    pc_to_entry[p] = entries[idx] if idx < len(entries) else (0, 0, -1)

TRACE = defaultdict(lambda: [0, 0])
SEQ = []  # executed pcs in order (first 400k)


class Tracing(CancunComputation):
    pass


def wrap(op):
    def fn(computation):
        if computation.msg.depth == 0:
            p = computation.code.program_counter - 1
            g0 = computation._gas_meter.gas_remaining
            op(computation=computation)
            TRACE[p][0] += 1
            TRACE[p][1] += g0 - computation._gas_meter.gas_remaining
            SEQ.append(p)
        else:
            op(computation=computation)

    fn.mnemonic = getattr(op, "mnemonic", getattr(getattr(op, "__wrapped__", None), "mnemonic", "?"))
    return fn


Tracing.opcodes = {k: wrap(v) for k, v in CancunComputation.opcodes.items()}


class TracingState(CancunState):
    computation_class = Tracing


ctx = ExecutionContext(
    coinbase=SENDER, timestamp=0, block_number=1, difficulty=0, mix_hash=b"\0" * 32, gas_limit=30_000_000,
    prev_hashes=[], chain_id=1, base_fee_per_gas=0, excess_blob_gas=0,
)
state = TracingState(AtomicDB(), ctx, BLANK_ROOT_HASH)
state.set_code(HELPER, bytes.fromhex(open(HELPER_HEX).read().strip()))
state.set_code(TARGET, code)
state.set_balance(SENDER, 10**18)
msg = Message(gas=10_000_000, to=TARGET, sender=SENDER, value=0, data=CALLDATA, code=code)
comp = Tracing.apply_computation(state, msg, BaseTransactionContext(gas_price=0, origin=SENDER))
assert not comp.is_error, comp.error
print("output", comp.output.hex(), "gas used", comp.get_gas_used())

names = {
    0x01: "ADD", 0x02: "MUL", 0x03: "SUB", 0x04: "DIV", 0x06: "MOD", 0x08: "ADDMOD", 0x09: "MULMOD", 0x0A: "EXP",
    0x10: "LT", 0x11: "GT", 0x14: "EQ", 0x15: "ISZERO", 0x16: "AND", 0x17: "OR", 0x18: "XOR", 0x19: "NOT",
    0x1A: "BYTE", 0x1B: "SHL", 0x1C: "SHR", 0x20: "KECCAK", 0x35: "CALLDATALOAD", 0x36: "CALLDATASIZE",
    0x37: "CALLDATACOPY", 0x3B: "EXTCODESIZE", 0x3D: "RETURNDATASIZE", 0x3E: "RETURNDATACOPY", 0x3F: "EXTCODEHASH",
    0x50: "POP", 0x51: "MLOAD", 0x52: "MSTORE", 0x53: "MSTORE8", 0x54: "SLOAD", 0x56: "JUMP", 0x57: "JUMPI",
    0x5B: "JUMPDEST", 0x5E: "MCOPY", 0x5F: "PUSH0", 0xF1: "CALL", 0xFA: "STATICCALL", 0xF3: "RETURN", 0xFD: "REVERT",
}


def opname(b):
    if 0x60 <= b <= 0x7F:
        return "PUSH"
    if 0x80 <= b <= 0x8F:
        return "DUP"
    if 0x90 <= b <= 0x9F:
        return "SWAP"
    return names.get(b, hex(b))


# attribution: the source map of via-IR code points literal pushes at the first function
# that used the literal; smooth it by a majority vote over a window of executed steps
# (the gas of a step is what its own execution cost, recorded per pc as an average)
from collections import Counter
raw = []
for p in SEQ:
    s_, l_, fid = pc_to_entry.get(p, (0, 0, -1))
    raw.append(func_of(fid, s_) if fid >= 0 else "?")
WIN = 12
smooth = []
window = Counter(raw[: WIN + 1])
for i in range(len(raw)):
    if i + WIN < len(raw):
        window[raw[i + WIN]] += 1
    if i - WIN - 1 >= 0:
        window[raw[i - WIN - 1]] -= 1
    cands = [(c, f) for f, c in window.items() if c > 0 and not f.startswith("contract ")]
    smooth.append(max(cands)[1] if cands else raw[i])
avg_gas = {p: g / n for p, (n, g) in TRACE.items()}
per_func = defaultdict(lambda: [0, 0])
per_func_op = defaultdict(lambda: defaultdict(lambda: [0, 0]))
for p, fn in zip(SEQ, smooth):
    g = avg_gas[p]
    per_func[fn][0] += 1
    per_func[fn][1] += g
    per_func_op[fn][opname(code[p])][0] += 1
    per_func_op[fn][opname(code[p])][1] += g
per_func = {k: [n, int(round(g))] for k, (n, g) in per_func.items()}
per_func_op = {k: {o: [n, int(round(g))] for o, (n, g) in v.items()} for k, v in per_func_op.items()}
tot = sum(g for _, g in per_func.values())
print(f"{'function':40s} {'opcodes':>9s} {'gas':>9s}")
for fn, (n, g) in sorted(per_func.items(), key=lambda kv: -kv[1][1]):
    print(f"{fn:40s} {n:9d} {g:9d}")
    if BY_OP:
        for o, (on, og) in sorted(per_func_op[fn].items(), key=lambda kv: -kv[1][1])[:14]:
            print(f"    {o:14s} {on:9d} {og:9d}")
print(f"{'total':40s} {sum(n for n, _ in per_func.values()):9d} {tot:9d}")

DUMP = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--dump=")]
if DUMP:
    parts = DUMP[0].split(",")
    want, nmax, skip = parts[0], int(parts[1]) if len(parts) > 1 else 300, int(parts[2]) if len(parts) > 2 else 0
    fns = []
    for p in SEQ:
        s_, l_, fid = pc_to_entry.get(p, (0, 0, -1))
        fns.append(func_of(fid, s_) if fid >= 0 else "?")
    start = next(i for i, f in enumerate(fns) if f == want) + skip
    last = None
    for p, fn in list(zip(SEQ, fns))[start : start + nmax]:
        b = code[p]
        imm = ""
        if 0x60 <= b <= 0x7F:
            n = b - 0x5F
            imm = " 0x" + code[p + 1 : p + 1 + n].hex()
        tag = f"   <- {fn}" if fn != last else ""
        last = fn
        print(f"{p:6d} {opname(b) + (str(b - 0x7F) if 0x80 <= b <= 0x8F else str(b - 0x8F) if 0x90 <= b <= 0x9F else '') + imm}{tag}")
