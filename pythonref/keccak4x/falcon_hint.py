# SPDX-License-Identifier: MIT
# Copyright (C) 2026 - ZKNOX
"""The hint of the hinted Falcon verifiers, a function of public data.

hint(n, data) -> 600 bytes, data = salt || message, n = 512 or 1024
python3 falcon_hint.py N SALT_HEX MESSAGE_HEX

S_k: state of SHAKE256(data) after k permutations of the squeezing chain, S_1
giving the first output block. The hint is S_L, S_2L, S_3L with L = 2 for
n = 512, 4 for n = 1024. Lane i of the three states makes a word H_i: bit z of
the j-th state is bit 4 z + j, j = 1, 2, 3. The free bit 0 of the nibbles
carries one lane in four:

  bytes 96 q + 32 j, q < 6, j < 3   H_{4q+j}, with bit z of state j + 1 of
                                    lane 4 q + 3 in the free bit of nibble z
  bytes 576 .. 599                  nibbles 16 .. 63 of H_24, with bit
                                    n mod 16 of state n / 16 in the free bit
                                    of nibble n
"""
from keccak4x import keccak_f

PASSES = {512: 2, 1024: 4}


def absorbed(data):
    """S_0: the state that enters the last permutation of the absorbing phase."""
    m = bytearray(data) + b'\x1f'
    m += bytes(-len(m) % 136)
    m[-1] |= 0x80
    s = [0] * 25
    for b in range(0, len(m), 136):
        if b:
            s = keccak_f(s)
        for i in range(17):
            s[i] ^= int.from_bytes(m[b + 8 * i:b + 8 * i + 8], 'little')
    return s


def chain(data, n):
    """[S_0, S_1, .., S_n]"""
    out = [absorbed(data)]
    for _ in range(n):
        out.append(keccak_f(out[-1]))
    return out


def encode(states):
    bit = lambda j, i, z: states[j - 1][i] >> z & 1
    word = lambda i, free: sum(bit(j, i, z) << 4 * z + j for z in range(64) for j in (1, 2, 3)) | sum(free(z) << 4 * z for z in range(64))
    out = b''
    for i in range(24):
        if i % 4 < 3:
            out += word(i, lambda z: bit(i % 4 + 1, i // 4 * 4 + 3, z)).to_bytes(32, 'big')
    return out + word(24, lambda z: z > 15 and bit(z // 16, 24, z % 16)).to_bytes(32, 'big')[:24]


def hint_passes(L, data):
    s = chain(data, 3 * L)
    return encode([s[L], s[2 * L], s[3 * L]])


def hint(n, data):
    return hint_passes(PASSES[n], data)


if __name__ == '__main__':
    import sys
    n, salt, msg = int(sys.argv[1]), *(bytes.fromhex(a.removeprefix('0x')) for a in sys.argv[2:4])
    sys.stdout.write('0x' + hint(n, salt + msg).hex())
