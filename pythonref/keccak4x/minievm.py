# SPDX-License-Identifier: MIT
"""Tiny interpreter for straight or looping EVM kernels: stack, memory, gas
(static costs only, memory assumed already expanded)."""
M256 = (1 << 256) - 1
GAS = {0x01: 3, 0x02: 5, 0x03: 3, 0x04: 5, 0x10: 3, 0x11: 3, 0x14: 3, 0x15: 3, 0x16: 3, 0x17: 3, 0x18: 3,
       0x19: 3, 0x1A: 3, 0x1B: 3, 0x1C: 3, 0x50: 2, 0x51: 3, 0x52: 3, 0x56: 8, 0x57: 10, 0x5B: 1, 0x5F: 2,
       0xE6: 3, 0xE7: 3, 0xE8: 3, 0x37: 3, 0xF3: 0}


def dec_single(x):
    assert not 90 < x < 128
    return (x + 145) % 256


def dec_pair(x):
    assert not 81 < x < 128
    k = x ^ 143
    q, r = divmod(k, 16)
    return (q + 1, r + 1) if q < r else (r + 1, 29 - q)


def run(code, stack, mem, maxsteps=10 ** 7, calldata=b"", out=None):
    pc, gas, steps = 0, 0, 0
    st = stack
    while pc < len(code):
        op = code[pc]
        steps += 1
        assert steps < maxsteps
        if 0x60 <= op <= 0x7F:
            n = op - 0x5F
            st.append(int.from_bytes(code[pc + 1:pc + 1 + n], "big"))
            gas += 3
            pc += n + 1
            continue
        if 0x80 <= op <= 0x8F:
            st.append(st[-(op - 0x7F)]); gas += 3
        elif 0x90 <= op <= 0x9F:
            k = op - 0x8F
            st[-1], st[-1 - k] = st[-1 - k], st[-1]; gas += 3
        elif op == 0xE6:
            n = dec_single(code[pc + 1]); st.append(st[-n]); gas += 3; pc += 2; continue
        elif op == 0xE7:
            n = dec_single(code[pc + 1]); st[-1], st[-1 - n] = st[-1 - n], st[-1]; gas += 3; pc += 2; continue
        elif op == 0xE8:
            n, m = dec_pair(code[pc + 1]); st[-1 - n], st[-1 - m] = st[-1 - m], st[-1 - n]; gas += 3; pc += 2
            continue
        else:
            gas += GAS[op]
            if op == 0x5F: st.append(0)
            elif op == 0x50: st.pop()
            elif op == 0x51:
                a = st.pop(); st.append(int.from_bytes(mem[a:a + 32], "big"))
            elif op == 0x52:
                a = st.pop(); v = st.pop(); mem[a:a + 32] = v.to_bytes(32, "big")
            elif op == 0x19: st.append(~st.pop() & M256)
            elif op == 0x15: st.append(int(st.pop() == 0))
            elif op == 0x5B: pass
            elif op == 0x37:
                d = st.pop(); o = st.pop(); n = st.pop(); gas += 3 * ((n + 31) // 32)
                mem[d:d + n] = (calldata + bytes(o + n))[o:o + n]
            elif op == 0xF3:
                o = st.pop(); n = st.pop()
                if out is not None: out.append(bytes(mem[o:o + n]))
                return gas
            elif op == 0x56:
                pc = st.pop(); assert code[pc] == 0x5B; continue
            elif op == 0x57:
                d = st.pop(); c = st.pop()
                if c:
                    pc = d; assert code[pc] == 0x5B; continue
            else:
                a = st.pop(); b = st.pop()
                r = {0x01: lambda: a + b, 0x02: lambda: a * b, 0x03: lambda: a - b,
                     0x16: lambda: a & b, 0x17: lambda: a | b, 0x18: lambda: a ^ b,
                     0x1B: lambda: b << a if a < 256 else 0, 0x1C: lambda: b >> a,
                     0x10: lambda: int(a < b), 0x11: lambda: int(a > b), 0x14: lambda: int(a == b)}[op]()
                st.append(r & M256)
        pc += 1
    return gas
