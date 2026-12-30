# SPDX-License-Identifier: MIT
"""The two helpers against hashlib, through revm (needs `cast`/anvil: no; uses forge-free
harness txbench). python3 test_falcon_helper.py KSBENCH"""
import hashlib, json, random, subprocess, sys, tempfile
from pathlib import Path
import falcon_helper as fh
from falcon_hint import chain, hint_passes

rng = random.Random(1)
BENCH = sys.argv[1]
H = '0x' + '00' * 19 + 'aa'


def stream(data, blocks):
    """The blocks in the order of the sampler: 16-bit candidates, last first."""
    s = hashlib.shake_256(data).digest(136 * blocks)
    return b''.join(s[i:i + 2] for i in range(len(s) - 2, -1, -2))


def lanes(s):
    return b''.join(v.to_bytes(32, 'big') for v in s)


def run(code, spec, calls):
    sc = dict(sender='0x' + '11' * 20, spec=spec, deploy=[], accounts=[dict(addr=H, code=code.hex())],
              calls=[dict(to=H, data=d.hex(), expect='print', label=str(i)) for i, d in enumerate(calls)])
    with tempfile.NamedTemporaryFile('w', suffix='.json') as f:
        json.dump(sc, f)
        f.flush()
        out = subprocess.run([BENCH, 'bench', f.name], capture_output=True, text=True, check=True).stdout.split('\n')
    return [bytes.fromhex(l.split()[2][2:]) if l.split()[1] == 'ok' else None for l in out if l]


for fork, spec in (('osaka', 'OSAKA'), ('bogota', 'AMSTERDAM')):
    code = fh.build(fork)
    calls, checks = [], []
    for L in (1, 2, 3, 4):
        for size in (0, 1, 72, 126, 127, 128, 135, 136, 137, 159, 198, 199, 200, 263, 264, 272, 500, 1000):
            data = rng.randbytes(size)
            h = hint_passes(L, data)
            calls.append(bytes([16 + L]) + h + data)
            s = chain(data, 4 * L + 2)
            checks.append((data, L, s))
    # every bit of a hint
    data = rng.randbytes(72)
    h = hint_passes(2, data)
    n = len(calls)
    for b in range(4800):
        w = bytearray(h)
        w[b // 8] ^= 1 << b % 8
        calls.append(bytes([18]) + bytes(w) + data)
    out = run(code, spec, calls)
    nxt = []
    for o, (data, L, s) in zip(out, checks):
        assert o is not None and len(o) == 832 + 544 * L, (fork, L, len(data))
        assert not any(o[:32]), ('differ', fork, L, len(data))
        assert o[832:] == stream(data, 4 * L), ('blocks', fork, L, len(data))
        nxt.append(bytes([1]) + o[32:832])
    for o in out[n:]:
        assert any(o[:32]), 'a wrong hint is accepted'
    one = run(code, spec, nxt)
    two = run(code, spec, [bytes([2]) + o[:800] for o in one])
    for a, b, (data, L, s) in zip(one, two, checks):
        full = hashlib.shake_256(data).digest(136 * (4 * L + 2))
        st = lambda k: b''.join(full[136 * k:136 * (k + 1)][i:i + 2] for i in range(134, -1, -2))
        assert a == lanes(s[4 * L + 1]) + st(4 * L), (fork, L, len(data))
        assert b == lanes(s[4 * L + 2]) + st(4 * L + 1)
    raw = run(code, spec, [lanes(checks[0][2][0]), b'', b'\3' * 10, bytes(799), b'\1'])
    assert raw[0] == lanes(checks[0][2][1]) and raw[1] is None and raw[2] is None and raw[3] is None, 'raw'
    print(fork, len(code), 'bytes:', len(checks), 'chains, 4800 wrong hints: ok')
