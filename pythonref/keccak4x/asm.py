# SPDX-License-Identifier: MIT
"""Label assembler and bytecode helpers shared by the tail generators."""

H = bytes.fromhex


def ops(b):
    """Yield (pc, opcode, immediate, immediate size)."""
    i = 0
    while i < len(b):
        n = b[i] - 0x5F if 0x5F <= b[i] <= 0x7F else 0
        yield i, b[i], int.from_bytes(b[i + 1:i + 1 + n], 'big'), n
        i += 1 + n
    assert i == len(b)


def straight(code):
    """No jump and no code introspection: the bytes run at any offset."""
    return all(op not in (0x56, 0x57, 0x58, 0x38, 0x39) for _, op, _, _ in ops(code))


# Stack effect (pops, pushes) of the opcodes that occur in the kernels.
EFFECT = {0x00: (0, 0), 0x01: (2, 1), 0x02: (2, 1), 0x03: (2, 1), 0x04: (2, 1), 0x06: (2, 1), 0x08: (3, 1),
          0x09: (3, 1), 0x10: (2, 1), 0x11: (2, 1), 0x14: (2, 1), 0x15: (1, 1), 0x16: (2, 1), 0x17: (2, 1),
          0x18: (2, 1), 0x19: (1, 1), 0x1A: (2, 1), 0x1B: (2, 1), 0x1C: (2, 1), 0x35: (1, 1), 0x36: (0, 1),
          0x50: (1, 0), 0x51: (1, 1), 0x52: (2, 0), 0x53: (2, 0), 0x59: (0, 1), 0x5B: (0, 0), 0x5E: (3, 0),
          0xF3: (2, 0)}


def trace(code, init=0):
    """Run straight-line code on a stack of constants and unknowns.

    Returns (events, final height, lowest height, highest height). An event
    is (pc, opcode, [operands, top first]) with None for a non-constant.
    """
    st = [None] * init
    low = high = init
    events = []
    for pc, op, v, n in ops(code):
        if 0x5F <= op <= 0x7F:
            st.append(v)
        elif 0x80 <= op <= 0x8F:
            k = op - 0x7F
            assert len(st) >= k, (pc, 'DUP underflow')
            st.append(st[-k])
        elif 0x90 <= op <= 0x9F:
            k = op - 0x8F
            assert len(st) > k, (pc, 'SWAP underflow')
            st[-1], st[-k - 1] = st[-k - 1], st[-1]
        else:
            p, q = EFFECT[op]
            assert len(st) >= p, (pc, hex(op), 'underflow')
            args = st[len(st) - p:][::-1]
            del st[len(st) - p:]
            low = min(low, len(st))
            if op in (0x35, 0x36, 0x51, 0x52, 0x53, 0x59, 0x5E, 0xF3):
                events.append((pc, op, args))
            if q:
                st.append(None)
        high = max(high, len(st))
    return events, len(st), low, high


class Asm:
    """Items: bytes, ('label', name), ('push2', name). Labels are JUMPDESTs."""

    def __init__(self):
        self.items = []

    def raw(self, b):
        self.items.append(bytes(b))
        return self

    def op(self, *codes):
        self.items.append(bytes(codes))
        return self

    def push(self, v, width=None):
        n = max(width or 0, (v.bit_length() + 7) // 8)
        self.items.append(bytes([0x5F + n]) + v.to_bytes(n, 'big'))
        return self

    def label(self, name):
        self.items.append(('label', name))
        return self

    def to(self, name):
        self.items.append(('push2', name))
        return self

    def size(self):
        return sum(1 if i[0] == 'label' else 3 if isinstance(i, tuple) else len(i) for i in self.items)

    def labels(self, base=0):
        out, pos = {}, base
        for i in self.items:
            if isinstance(i, tuple):
                if i[0] == 'label':
                    assert i[1] not in out, i[1]
                    out[i[1]] = pos
                    pos += 1
                else:
                    pos += 3
            else:
                pos += len(i)
        return out

    def bytes(self, base=0, external=None):
        """Assemble at absolute offset `base`. Unknown names resolve through
        `external`; with external None they assemble to zero (layout pass)."""
        labels = self.labels(base)
        out = bytearray()
        for i in self.items:
            if not isinstance(i, tuple):
                out += i
            elif i[0] == 'label':
                out.append(0x5B)
            else:
                if i[1] in labels:
                    t = labels[i[1]]
                elif external is None:
                    t = 0
                else:
                    t = external[i[1]]
                out += b'\x61' + t.to_bytes(2, 'big')
        return bytes(out)
