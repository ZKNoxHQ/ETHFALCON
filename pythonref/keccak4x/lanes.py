# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
"""Between bytes and the bit-interleaved words of the four-way Keccak-f.

The permutation keeps lane i of its four states in one word, bit z of state k
at bit 4 z + k. A rotation of the four 64-bit lanes by s is then a rotation of
the whole word by 4 s, without a mask.

Going from bytes to that layout only moves index bits. Take four words of
message, one per state, of four lanes each. A bit is named by ten index bits,
two for the word and eight for the position p7..p0. FIPS 202 reads bytes in
little-endian order and the EVM words in big-endian order, so

  lane t = not p7p6    byte of the lane = not p5p4p3    bit of the byte = p2p1p0

and the wanted layout has word = lane, position = (byte, bit, state). The odd
and the even index bits make one cycle each, through one word bit each. Such a
cycle of five is four exchanges of the word bit with a position bit, and an
exchange is the masked swap between two words. So one pass of eight swaps over
two pairs of words transposes the lanes, undoes the byte order and interleaves
(gather).

Inside one word (weave, unweave) the two cycles close on themselves, with three
exchanges of two position bits each, for one numbering of the states only:
lane t of the word is state t ^ 2.
"""

W = 256
FULL = (1 << W) - 1
# MASK[d]: the positions whose index bit d is zero.
MASK = [sum(1 << p for p in range(W) if not p >> d & 1) for d in range(8)]
MASK += [FULL ^ m for m in MASK]                        # MASK[d + 8]: where it is one
ONES = sum(1 << 4 * z for z in range(64))               # state 0 of every nibble


# --- on integers, for hint.py-like references and the checks ---------------------

def interleave(lanes):
    """Four lanes, state 0 first -> word."""
    return sum((lanes[k] >> z & 1) << (4 * z + k) for k in range(4) for z in range(64) if lanes[k] >> z & 1)


def separate(word):
    return [sum((word >> (4 * z + k) & 1) << z for z in range(64)) for k in range(4)]


# --- code ------------------------------------------------------------------------
#
# c is a helper.Code. In the comments the top of the stack is on the right.

def swap_bits(c, d, up, first=None):
    """[v, u] -> [v', u'] (up) or [u', v']: exchange the bits of u whose index
    bit d is one with the bits of v where it is zero.
    first 'u': [u] with v = 0. first 'v': [v] with u = 0."""
    s = 1 << d
    if first == 'u':
        c.dup().push(s, 'SHR').push(MASK[d], 'AND').swap().push(MASK[d], 'AND')
        if not up:
            c.swap()
    elif first == 'v':
        c.dup().push(MASK[d], 'AND').push(s, 'SHL')                           # [v, u']
        c.swap().push(MASK[d + 8], 'AND')                                     # [u', v']
        if up:
            c.swap()
    else:
        c.dup().push(s, 'SHR').dup(3).do('XOR').push(MASK[d], 'AND')          # [v, u, t]
        if up:
            c.dup().swap(3).do('XOR').swap(2).push(s, 'SHL', 'XOR')
        else:
            c.swap().dup(2).push(s, 'SHL', 'XOR').swap(2).do('XOR')


# Index bits of the exchanges of each cycle, and whether the two words trade
# places before the exchange.
HIGH, LOW = ((1, 0), (3, 0), (5, 1), (7, 1)), ((0, 0), (2, 0), (4, 0), (6, 1))


def chain(c, steps, up, first=None):
    for n, (d, _) in enumerate(steps):
        last = n == len(steps) - 1
        swap_bits(c, d, up if last else not steps[n + 1][1], first if n == 0 else None)


def gather(c, load, sink):
    """Four words of four lanes, one per state, to four interleaved words.

    load: {state: function that pushes its word}; a missing state is zero.
    sink(t) consumes the interleaved lane t; it runs for t = 2, 3, 0, 1."""
    kind = {}
    for v, u in ((2, 0), (3, 1)):
        kind[v] = None if v in load and u in load else 'u' if u in load else 'v'
        if v in load or u in load:
            for k in (v, u):
                if k in load:
                    load[k]()
            chain(c, HIGH, v == 2, kind[v])                                  # [a, b], then [d, c]
    even, odd = 0 in load or 2 in load, 1 in load or 3 in load
    if even and odd:
        # [a, b, d, c] -> [a, c, d, b]
        c.swap(2)
        chain(c, LOW, False); sink(2); sink(3)
        c.swap()
        chain(c, LOW, False); sink(0); sink(1)
    else:
        # One word of each pair is zero. [a, b] or [d, c]: rows 2, 3 come from b, d.
        if odd:
            c.swap()
        chain(c, LOW, False, 'u' if even else 'v'); sink(2); sink(3)
        chain(c, LOW, False, 'u' if even else 'v'); sink(0); sink(1)


def scatter(c, load, sink):
    """gather for one word, in state 0, as a shared routine."""
    def emit():
        chain(c, HIGH, True, 'u')                                             # [a, b]
        c.swap()
        chain(c, LOW, False, 'u')                                             # [b, row 1, row 0]
        c.swap(2)
        chain(c, LOW, False, 'u')                                             # [row 0, row 1, row 3, row 2]
    load[0]()
    c.share('scatter', emit, 4)
    for t in (3, 1, 0, 2) if c.small else (2, 3, 1, 0):
        sink(t)


WEAVE = ((7, 5, 1), (5, 3, 1), (3, 1, 0), (6, 4, 1), (4, 2, 0), (2, 0, 0))
UNWEAVE = ((7, 5, 1), (7, 3, 0), (7, 1, 0), (6, 4, 1), (6, 2, 1), (6, 0, 1))


def exchange(steps):
    """(shift, mask) of the exchanges of index bits i > j, complemented or not."""
    for i, j, comp in steps:
        if comp:
            yield (1 << i) + (1 << j), MASK[i] & MASK[j]
        else:
            yield (1 << i) - (1 << j), MASK[i] & MASK[j + 8]


def weave(c, steps=WEAVE):
    """[four lanes as bytes] -> [their interleaving], lane t in state t ^ 2.
    With UNWEAVE, the inverse."""
    for s, m in exchange(steps):
        c.dup().push(s, 'SHR').dup(2).do('XOR').push(m, 'AND')
        c.dup().push(s, 'SHL', 'XOR', 'XOR')


def _spread_mask(b):
    """Positions of bits z of a lane once their index bits b and above have moved."""
    return sum(1 << ((z >> b) * (4 << b) + z % (1 << b)) for z in range(64))


def spread(c):
    """[one lane as an integer] -> [state 0 of the interleaved word]."""
    for b in reversed(range(6)):
        c.dup().push(3 << b, 'SHL', 'OR').push(_spread_mask(b), 'AND')


def compress(c):
    """[interleaved word] -> [state 0 as an integer]."""
    c.push(ONES, 'AND')
    for b in range(6):
        c.dup().push(3 << b, 'SHR', 'OR').push(_spread_mask(b + 1) if b < 5 else (1 << 64) - 1, 'AND')
