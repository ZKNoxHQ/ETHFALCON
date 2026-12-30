# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
"""Stack residency for straight-line EVM kernels (EIP-8024: DUPN, SWAPN, EXCHANGE).

A memory word that is written once and only read back whole (a spill) stays on
the stack instead: its MSTORE disappears and each MLOAD becomes a copy of the
value where it lies, at any depth up to 235. The instruction order of the
kernel is kept. Stack shuffles are derived again from the values each
instruction consumes. Memory addresses must be constants.

translate(code, init, live_out, ...) -> new code
check(old, new, ...) compares both programs as expression DAGs.

Immediates, as Geth b3564aed (core/vm/instructions.go) and revm 43 decode
them: DUPN and SWAPN take n = (x + 145) mod 256 for x outside 91..127, so n
is 17..235; SWAPN exchanges the top with item n + 1. EXCHANGE takes a pair
1 <= n < m with n + m <= 30 and exchanges items n + 1 and m + 1.
"""
from collections import deque

DUPN, SWAPN, EXCHANGE = 0xE6, 0xE7, 0xE8
COMMUTATIVE = {0x01, 0x02, 0x16, 0x17, 0x18, 0x14}
ARITY = {0x01: 2, 0x02: 2, 0x03: 2, 0x04: 2, 0x05: 2, 0x06: 2, 0x07: 2, 0x08: 3, 0x09: 3, 0x0A: 2, 0x0B: 2,
         0x10: 2, 0x11: 2, 0x12: 2, 0x13: 2, 0x14: 2, 0x15: 1, 0x16: 2, 0x17: 2, 0x18: 2, 0x19: 1, 0x1A: 2,
         0x1B: 2, 0x1C: 2, 0x1D: 2, 0x35: 1}
NULLARY = {0x30, 0x33, 0x34, 0x36, 0x3D, 0x5A}
GAS = {0x01: 3, 0x02: 5, 0x03: 3, 0x04: 5, 0x05: 5, 0x06: 5, 0x07: 5, 0x08: 8, 0x09: 8, 0x0B: 5, 0x10: 3, 0x11: 3,
       0x12: 3, 0x13: 3, 0x14: 3, 0x15: 3, 0x16: 3, 0x17: 3, 0x18: 3, 0x19: 3, 0x1A: 3, 0x1B: 3, 0x1C: 3, 0x1D: 3,
       0x30: 2, 0x33: 2, 0x34: 2, 0x35: 3, 0x36: 2, 0x3D: 2, 0x50: 2, 0x51: 3, 0x52: 3, 0x56: 8, 0x57: 10, 0x59: 2,
       0x5A: 2, 0x5B: 1, 0x5F: 2, 0xF3: 0, DUPN: 3, SWAPN: 3, EXCHANGE: 3}


def encode_single(n):
    assert 17 <= n <= 235, n
    return (n + 111) % 256


def decode_single(x):
    assert not 90 < x < 128, x
    return (x + 145) % 256


def encode_pair(n, m):
    assert 1 <= n < m and n + m <= 30, (n, m)
    if m <= 16:
        k = (n - 1) * 16 + (m - 1)
    else:
        k = (29 - m) * 16 + (n - 1)
    x = k ^ 143
    assert decode_pair(x) == (n, m), (n, m, x)
    return x


def decode_pair(x):
    assert not 81 < x < 128, x
    k = x ^ 143
    q, r = divmod(k, 16)
    return (q + 1, r + 1) if q < r else (r + 1, 29 - q)


def ops(b):
    """(pc, opcode, immediate, immediate size). The immediate of DUPN, SWAPN
    and EXCHANGE is one byte."""
    i = 0
    while i < len(b):
        op = b[i]
        n = op - 0x5F if 0x5F <= op <= 0x7F else 1 if op in (DUPN, SWAPN, EXCHANGE) else 0
        yield i, op, int.from_bytes(b[i + 1:i + 1 + n], 'big'), n
        i += 1 + n
    assert i == len(b)


def gas(code):
    return sum(3 if 0x60 <= op <= 0x9F else GAS[op] for _, op, _, _ in ops(code))


class Dag:
    """Hash-consed expressions."""

    def __init__(self):
        self.ids = {}
        self.nodes = []

    def get(self, *key):
        if key not in self.ids:
            self.ids[key] = len(self.nodes)
            self.nodes.append(key)
        return self.ids[key]

    def const(self, i):
        k = self.nodes[i]
        return k[1] if k[0] == 'const' else None


class Machine:
    """Symbolic run. Memory holds whole words at constant addresses; a load
    that is not exactly the last word stored there reads an opaque value
    named by its address and by the stores that precede it."""

    def __init__(self, dag, init, msize=0):
        self.d = dag
        self.stack = list(init)
        self.msize = msize
        self.log = []       # observable events
        self.stores = []    # (addr, value)
        self.epoch = 0

    def touch(self, a, n=32):
        if n:
            self.msize = max(self.msize, (a + n + 31) // 32 * 32)

    def load(self, a):
        over = [(i, s) for i, s in enumerate(self.stores) if s[0] < a + 32 and a < s[0] + 32]
        if over and over[-1][1][0] == a:
            return over[-1][1][1], over[-1][0]
        # opaque: named by the overlapping stores (addr, value) in order
        return self.d.get('mem', a, tuple((s[0], s[1]) for _, s in over)), None

    def step(self, op, v):
        st, d = self.stack, self.d
        if 0x5F <= op <= 0x7F:
            st.append(d.get('const', v))
        elif 0x80 <= op <= 0x8F:
            st.append(st[-(op - 0x7F)])
        elif 0x90 <= op <= 0x9F:
            k = op - 0x8F
            st[-1], st[-k - 1] = st[-k - 1], st[-1]
        elif op == DUPN:
            st.append(st[-decode_single(v)])
        elif op == SWAPN:
            k = decode_single(v)
            st[-1], st[-k - 1] = st[-k - 1], st[-1]
        elif op == EXCHANGE:
            n, m = decode_pair(v)
            st[-n - 1], st[-m - 1] = st[-m - 1], st[-n - 1]
        elif op == 0x50:
            st.pop()
        elif op == 0x59:
            st.append(d.get('const', self.msize))
        elif op == 0x51:
            a = d.const(st.pop())
            assert a is not None, 'dynamic mload'
            self.touch(a)
            st.append(self.load(a)[0])
        elif op == 0x52:
            a = d.const(st.pop())
            val = st.pop()
            assert a is not None, 'dynamic mstore'
            self.touch(a)
            self.stores.append((a, val))
        elif op == 0xF3:
            a, n = d.const(st.pop()), d.const(st.pop())
            self.log.append(('return', a, n, self.image(a, n)))
        elif op == 0x57:
            t, c = st.pop(), st.pop()
            self.log.append(('jumpi', d.const(t), c))
        elif op in ARITY:
            args = tuple(st.pop() for _ in range(ARITY[op]))
            if op in COMMUTATIVE:
                args = tuple(sorted(args))
            elif op in (0x08, 0x09):
                args = tuple(sorted(args[:2])) + args[2:]
            st.append(d.get('op', op, args))
        elif op in NULLARY:
            st.append(d.get('op', op, ()))
        elif op == 0x5B:
            pass
        else:
            raise ValueError(hex(op))

    def image(self, a, n):
        """Words of [a, a+n) as (addr, value) of the visible stores, byte exact."""
        owner = {}
        for i, (sa, val) in enumerate(self.stores):
            for b in range(max(sa, a), min(sa + 32, a + n)):
                owner[b] = i
        out = []
        for b in range(a, a + n):
            i = owner.get(b)
            out.append(None if i is None else (self.stores[i][1], b - self.stores[i][0]))
        return tuple(out)


def run(code, dag, init, msize=0):
    m = Machine(dag, init, msize)
    for pc, op, v, n in ops(code):
        m.step(op, v)
    return m


# ---------------------------------------------------------------------------
# Translation
# ---------------------------------------------------------------------------


class Item:
    __slots__ = ('d', 'state', 'store')

    def __init__(self, d, state='live', store=None):
        self.d, self.state, self.store = d, state, store

    def __repr__(self):
        return f'{self.state[0]}{self.d}'


class Unreachable(Exception):
    def __init__(self, store):
        self.store = store


def analyse(code, init, msize, live_out, pinned=()):
    """Trace the kernel on definitions (one per producing instruction).

    Returns the instruction list with operands, the stores that can stay on
    the stack and the definitions that are only addresses of those."""
    defs = []                      # def -> ('in', k) | ('const', v) | ('op', pc)
    stack = []
    for k in range(init):
        defs.append(('in', k))
        stack.append(len(defs) - 1)

    def new(d):
        defs.append(d)
        return len(defs) - 1

    def const(i):
        return defs[i][1] if defs[i][0] == 'const' else None

    prog = []                      # (kind, op, immediate, operands, result, extra)
    stores = []                    # [addr, value def, index in prog, readers(prog idx of exact loads), dirty]
    size = msize

    def touch(a):
        nonlocal size
        size = max(size, (a + 63) // 32 * 32)

    for pc, op, v, n in ops(code):
        if 0x5F <= op <= 0x7F:
            r = new(('const', v))
            stack.append(r)
            prog.append(('push', op, v, (), r, n))
        elif 0x80 <= op <= 0x8F:
            k = op - 0x7F
            stack.append(stack[-k])
            prog.append(('dup', op, k, (), stack[-1], None))
        elif 0x90 <= op <= 0x9F:
            k = op - 0x8F
            stack[-1], stack[-k - 1] = stack[-k - 1], stack[-1]
            prog.append(('swap', op, k, (), None, None))
        elif op == 0x50:
            d = stack.pop()
            prog.append(('pop', op, 0, (d,), None, None))
        elif op == 0x59:
            r = new(('const', size))
            stack.append(r)
            prog.append(('msize', op, size, (), r, None))
        elif op == 0x51:
            a = stack.pop()
            addr = const(a)
            assert addr is not None, (pc, 'dynamic mload')
            touch(addr)
            over = [i for i, s in enumerate(stores) if s[0] < addr + 32 and addr < s[0] + 32]
            if over and stores[over[-1]][0] == addr:
                src = over[-1]
                stores[src][3].append(len(prog))
                r = stores[src][1]          # the stored value itself
            else:
                src = None
                for i in over:
                    stores[i][4] = True
                r = new(('op', pc))
            stack.append(r)
            prog.append(('mload', op, addr, (a,), r, src))
        elif op == 0x52:
            a = stack.pop()
            val = stack.pop()
            addr = const(a)
            assert addr is not None, (pc, 'dynamic mstore')
            touch(addr)
            stores.append([addr, val, len(prog), [], False])
            prog.append(('mstore', op, addr, (a, val), None, len(stores) - 1))
        elif op in (0xF3, 0x57):
            args = (stack.pop(), stack.pop())
            if op == 0xF3:
                lo, n_ = const(args[0]), const(args[1])
                live_out = tuple(live_out) + ((lo, lo + n_),)
            prog.append(('op', op, 0, args, None, None))
        elif op in ARITY:
            args = tuple(stack.pop() for _ in range(ARITY[op]))
            r = new(('op', pc))
            stack.append(r)
            prog.append(('op', op, 0, args, r, None))
        elif op in NULLARY:
            r = new(('op', pc))
            stack.append(r)
            prog.append(('op', op, 0, (), r, None))
        elif op == 0x5B:
            prog.append(('op', op, 0, (), None, None))
        else:
            raise ValueError((pc, hex(op)))
    # visible at the end, byte exact
    owner = {}
    for i, s in enumerate(stores):
        for b in range(s[0], s[0] + 32):
            owner[b] = i
    out = set()
    for lo, hi in live_out:
        out.update(owner[b] for b in range(lo, hi) if b in owner)
    resident = {i for i, s in enumerate(stores) if s[3] and not s[4] and i not in out and i not in pinned}
    # a definition that is only ever the address of a resident store or of a load from one
    uses = {}
    for idx, (kind, op, v, args, r, extra) in enumerate(prog):
        for j, a in enumerate(args):
            addr_use = (kind == 'mstore' and j == 0 and extra in resident) or \
                       (kind == 'mload' and extra is not None and extra in resident)
            uses.setdefault(a, []).append(addr_use)
    copies = {}
    for kind, op, v, args, r, extra in prog:
        if kind == 'dup':
            copies[r] = copies.get(r, 0) + 1
    phantom = {d for d, u in uses.items() if all(u) and defs[d][0] == 'const' and not copies.get(d)}
    return defs, prog, stores, resident, phantom, stack, size



def push_bytes(v, width=0):
    n = max(width, (v.bit_length() + 7) // 8)
    return bytes([0x5F + n]) + v.to_bytes(n, 'big')


def dup_bytes(depth):
    if depth <= 16:
        return bytes([0x7F + depth])
    if depth <= 235:
        return bytes([DUPN, encode_single(depth)])
    raise OverflowError(depth)


def swap_bytes(k):
    return bytes([0x8F + k]) if k <= 16 else bytes([SWAPN, encode_single(k)])


def arrangements(phys, want, commutative, limit=3, every=False):
    """Move lists that put the items `want` (top first) on top of phys.

    Moves: ('swap', k), ('xchg', n, m), ('dup', index in want). A copied item
    leaves a dead one behind. Returns the cheapest list, or with every=True
    all lists of the cheapest length."""
    c = len(want)

    def ok(order):
        top = order[len(order) - c:][::-1]
        if all(a is b for a, b in zip(top, want)):
            return True
        return bool(commutative and c >= 2 and top[0] is want[1] and top[1] is want[0]
                    and all(a is b for a, b in zip(top[2:], want[2:])))

    if ok(phys):
        return [[]] if every else []
    ids = {id(w): i for i, w in enumerate(want)}
    start = tuple(phys)
    seen = {tuple(ids.get(id(x), -1 - (x.state == 'dead')) if id(x) in ids or len(phys) - i <= 34 else None
                  for i, x in enumerate(start))}
    level = [(start, [])]
    for depth in range(limit):
        found, nxt = [], []
        for order, moves in level:
            m_ = len(order)
            pos = {}
            for i, x in enumerate(order):
                if id(x) in ids:
                    pos[ids[id(x)]] = m_ - i
            depths = sorted(set(pos.values()) | set(range(1, c + 1)))
            cand = []
            for dp in depths:
                if 1 < dp <= m_ and dp - 1 <= 235:
                    cand.append(('swap', dp - 1))
            for a in depths:
                for b in depths:
                    if 1 < a < b <= m_ and (a - 1) + (b - 1) <= 30:
                        cand.append(('xchg', a - 1, b - 1))
            for i, dp in pos.items():
                if dp <= 235:
                    cand.append(('dup', i))
            for mv in cand:
                o = list(order)
                if mv[0] == 'swap':
                    k = mv[1]
                    o[-1], o[-k - 1] = o[-k - 1], o[-1]
                elif mv[0] == 'xchg':
                    a, b = mv[1], mv[2]
                    o[-a - 1], o[-b - 1] = o[-b - 1], o[-a - 1]
                else:
                    w = want[mv[1]]
                    i = max(i for i, x in enumerate(o) if x is w)
                    o[i] = Item(w.d, 'dead')
                    o.append(w)
                if ok(o):
                    found.append(moves + [mv])
                    if not every:
                        return found[0]
                    continue
                key = tuple(ids.get(id(x), -1 - (x.state == 'dead')) if id(x) in ids or len(o) - i <= 34 else None
                            for i, x in enumerate(o))
                if key in seen:
                    continue
                seen.add(key)
                nxt.append((tuple(o), moves + [mv]))
        if found:
            return found
        level = nxt
    return [] if every else None


class State:
    def __init__(self, t, init, msize):
        self.t = t
        self.phys = [Item(k) for k in range(init)]
        self.orig = list(self.phys)
        self.out = []
        self.size = msize
        self.cost = 0
        self.idx = 0
        self.length = 0
        self.where = {}       # original pc -> offset of the instruction in the output
        self.shapes = {}      # original pc -> physical stack when that instruction is reached
        self.floor = {}       # original pc -> lowest physical index touched afterwards

    def clone(self):
        s = State.__new__(State)
        s.t = self.t
        m = {}
        def cp(x):
            y = m.get(id(x))
            if y is None:
                y = m[id(x)] = Item(x.d, x.state, x.store)
            return y
        s.phys = [cp(x) for x in self.phys]
        s.orig = [cp(x) for x in self.orig]
        s.out = None          # rollouts do not emit
        s.size, s.cost, s.idx = self.size, self.cost, self.idx
        s.length, s.where, s.shapes, s.floor = 0, {}, {}, {}
        return s

    def emit(self, b, cost=3):
        self.cost += cost
        if self.out is not None:
            self.out.append(b)
            self.length += len(b)

    def touch(self, index):
        for pc in self.floor:
            if index < self.floor[pc]:
                self.floor[pc] = index

    def depth_of(self, item):
        phys = self.phys
        for i in range(len(phys) - 1, -1, -1):
            if phys[i] is item:
                return len(phys) - i
        raise KeyError

    def apply(self, moves, want):
        phys = self.phys
        for mv in moves:
            if mv[0] == 'swap':
                self.emit(swap_bytes(mv[1]))
                self.touch(len(phys) - mv[1] - 1)
                phys[-1], phys[-mv[1] - 1] = phys[-mv[1] - 1], phys[-1]
            elif mv[0] == 'xchg':
                self.emit(bytes([EXCHANGE, encode_pair(mv[1], mv[2])]))
                self.touch(len(phys) - mv[2] - 1)
                phys[-mv[1] - 1], phys[-mv[2] - 1] = phys[-mv[2] - 1], phys[-mv[1] - 1]
            else:
                w = want[mv[1]]
                i = max(i for i, x in enumerate(phys) if x is w)
                self.emit(dup_bytes(len(phys) - i))
                self.touch(i)
                phys[i] = Item(w.d, 'dead')
                phys.append(w)

    def options(self):
        """Choices of the instruction at self.idx: None, or a list of move lists."""
        kind, op, v, args, r, extra = self.t.prog[self.idx]
        if kind in ('push', 'msize', 'dup', 'swap', 'pop'):
            return None
        if kind == 'mstore' and extra in self.t.resident:
            return None
        if kind == 'mload' and extra is not None and extra in self.t.resident:
            return None
        c = len(args)
        if not c:
            return None
        want = self.operands(c)
        comm = op in COMMUTATIVE or op in (0x08, 0x09)
        found = arrangements(self.phys, want, comm, every=True)
        if not found:
            found = [[('dup', i) for i in reversed(range(c))]]
        return found

    def operands(self, c):
        orig, phys = self.orig, self.phys
        want = [orig[-1 - i] for i in range(c)]
        # equal definitions stand for each other
        for i, w in enumerate(want):
            at = phys[-1 - i] if len(phys) > i else None
            if at is not None and at is not w and at.d == w.d and at.state == 'live' and w.state == 'live':
                for j in range(len(orig)):
                    if orig[j] is at:
                        orig[j] = w
                    elif orig[j] is w:
                        orig[j] = at
                want[i] = at
        return want

    def step(self, moves=None):
        t = self.t
        idx = self.idx
        kind, op, v, args, r, extra = t.prog[idx]
        phys, orig = self.phys, self.orig
        pc = t.pcs[idx]
        if self.out is not None:
            self.where[pc] = self.length
            if pc in t.marks:
                self.shapes[pc] = list(phys)
                self.floor[pc] = len(phys)
        if kind == 'push' or kind == 'msize':
            item = Item(r)
            orig.append(item)
            if r in t.phantom:
                item.state = 'phantom'
            else:
                if kind == 'push':
                    self.emit(bytes([op]) + v.to_bytes(extra, 'big'), 3 if extra else 2)
                elif self.size == v:
                    self.emit(b'\x59', 2)
                else:
                    self.emit(push_bytes(v))
                phys.append(item)
        elif kind == 'dup':
            src = orig[-v]
            depth = None
            for i in range(len(phys) - 1, -1, -1):
                if phys[i].d == src.d:
                    depth = len(phys) - i
                    break
            if depth is None or depth > 235:
                if t.defs[src.d][0] != 'const':
                    raise OverflowError(depth)
                self.emit(push_bytes(t.defs[src.d][1]))
            else:
                self.emit(dup_bytes(depth))
                self.touch(len(phys) - depth)
            item = Item(src.d)
            phys.append(item)
            orig.append(item)
        elif kind == 'swap':
            orig[-1], orig[-v - 1] = orig[-v - 1], orig[-1]
        elif kind == 'pop':
            item = orig.pop()
            if phys and phys[-1] is item:
                self.emit(b'\x50', 2)
                self.touch(len(phys) - 1)
                phys.pop()
            else:
                item.state = 'dead'
        elif kind == 'mstore' and extra in t.resident:
            a, val = orig.pop(), orig.pop()
            assert a.state == 'phantom'
            val.state, val.store = 'kept', extra
        elif kind == 'mload' and extra is not None and extra in t.resident:
            a = orig.pop()
            assert a.state == 'phantom'
            kept = next(x for x in phys if x.state == 'kept' and x.store == extra)
            last = t.last_reader[extra] == idx
            if last and phys[-1] is kept:
                self.touch(len(phys) - 1)
                kept.state, kept.store = 'live', None
                orig.append(kept)
            else:
                d = self.depth_of(kept)
                if d > 235:
                    raise Unreachable(extra)
                self.emit(dup_bytes(d))
                self.touch(len(phys) - d)
                item = Item(kept.d)
                phys.append(item)
                orig.append(item)
                if last:
                    kept.state = 'dead'
        else:
            c = len(args)
            if c:
                want = self.operands(c)
                if moves is None:
                    comm = op in COMMUTATIVE or op in (0x08, 0x09)
                    moves = arrangements(phys, want, comm)
                    if moves is None:
                        moves = [('dup', i) for i in reversed(range(c))]
                self.apply(moves, want)
                self.touch(len(phys) - c)
                del phys[len(phys) - c:]
                del orig[len(orig) - c:]
            if kind in ('mstore', 'mload'):
                self.size = max(self.size, (v + 63) // 32 * 32)
            self.emit(bytes([op]), GAS[op])
            if r is not None:
                item = Item(r)
                phys.append(item)
                orig.append(item)
        self.idx += 1


class Translation:
    def __init__(self, code, init, msize, live_out, pinned, marks=()):
        self.defs, self.prog, self.stores, self.resident, self.phantom, self.final, self.size = \
            analyse(code, init, msize, live_out, pinned)
        self.last_reader = {i: s[3][-1] for i, s in enumerate(self.stores) if i in self.resident}
        self.pcs = [pc for pc, op, v, n in ops(code)]
        self.marks = set(marks)
        assert len(self.pcs) == len(self.prog)


def translate(code, init=0, msize=0, live_out=(), pinned=(), stats=None, horizon=0, marks=(), info=None):
    """Rewrite straight-line `code`. init: stack items below, never touched
    by the kernel. live_out: memory ranges read after the kernel. horizon:
    instructions looked ahead when several arrangements cost the same."""
    pinned = set(pinned)
    while True:
        try:
            t = Translation(code, init, msize, live_out, pinned, marks)
            s = State(t, init, msize)
            n = len(t.prog)
            choices = 0
            while s.idx < n:
                opts = s.options() if horizon else None
                if opts is None or len(opts) <= 1:
                    s.step(opts[0] if opts else None)
                    continue
                choices += 1
                best = None
                for moves in opts:
                    r = s.clone()
                    r.step(moves)
                    stop = min(n, s.idx + 1 + horizon)
                    try:
                        while r.idx < stop:
                            r.step()
                    except (Unreachable, OverflowError):
                        continue
                    key = (r.cost, sum(1 for m in moves if m[0] == 'dup'))
                    if best is None or key < best[0]:
                        best = (key, moves)
                s.step(best[1] if best else opts[0])
            if stats is not None:
                stats.update(resident=len(t.resident), stores=len(t.stores), height=len(s.phys),
                             phantom=len(t.phantom), pinned=len(pinned), choices=choices)
            if info is not None:
                info.update(where=s.where, shapes=s.shapes, floor=s.floor, stores=t.stores, resident=t.resident, defs=t.defs)
            return b''.join(s.out)
        except Unreachable as e:
            pinned.add(e.store)


def check(old, new, init=0, msize=0):
    """Both programs as expression DAGs: same observable events."""
    dag = Dag()
    base = [dag.get('in', k) for k in range(init)]
    a, b = run(old, dag, base, msize), run(new, dag, base, msize)
    assert a.log == b.log, 'events differ'
    return a, b
