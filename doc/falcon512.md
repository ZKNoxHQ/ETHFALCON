# ZKNOX_falcon512: Falcon-512 on two generated kernels, without hint

Verifier for NIST round 3 Falcon-512 (SHAKE256(salt || message), 40-byte salt, norm bound 34,034,726). It accepts the same signatures as `ZKNOX_falcon8`, in another encoding, and needs nothing more than the signature: no hint, nothing stored.

Experimental: tested, not audited. The bytecode of the contract and those of both kernels are proved in Lean against the specification of Falcon: [lean/README.md](../lean/README.md) says what is proved and what is not.

## Gas

`revm`, whole transactions through a cold ERC-1967 proxy, 100 NIST KAT keys, one 32-byte digest signed per key, means ([falcon512_bench.py](../pythonref/falcon512_bench.py)). The receipt includes the calldata.

| Fork | | Execution | Receipt | |
|---|---|---:|---:|---:|
| Osaka | `ZKNOX_falcon8` | 319,633 | 372,960 | |
| | `ZKNOX_falcon512` | 257,282 | **306,739** | -17.8 % |
| | `ZKNOX_falcon512_shake4x` (600-byte hint) | 232,261 | 291,195 | -21.9 % |
| Bogota | `ZKNOX_falcon8` | 320,433 | 367,760 | |
| | `ZKNOX_falcon512` | 258,482 | **301,939** | -17.9 % |

Called directly on the NIST vectors (`test_gas` of [falcon512.t.sol](../test/falcon512.t.sol)), `verify` costs 264,482 gas on KAT 0 and 269,184 on average over KAT 0 to 9. `ZKNOX_falcon8` is at 340,168 on its own benchmark.

The number of SHAKE256 blocks depends on the salt: 53 of the 100 signatures need a ninth one.

| Program | Bytes | Creation, Osaka |
|---|---:|---:|
| `ZKNOX_falcon512` | 5,150 | 1,162,935 |
| `test/h2p512.hex` | 14,308 | 3,110,124 |
| `test/falcon512_kernel.hex` | 24,256 | 5,285,564 |

One copy of each kernel per chain is enough. The constructor pins both code hashes.

## Formats

* key, 896 bytes: the residues of the public polynomial modulo the X^8 - zeta_w, 14 bits each, as `setKey` returns them for the 897 bytes of NIST. It is the key of `ZKNOX_falcon512_shake4x`. `setKey` is `pure`: call it off chain. The caller must authenticate the key, typically by a hash; this is not in the figures.
* signature, 808 bytes: the salt (40), then s2 (768) in 12-bit fields holding s2 + 2048. It is the signature of `ZKNOX_falcon512_shake4x` without its last 600 bytes.

A field of s2 equal to 0 (-2048, which no Falcon signature encodes) and a field of the key above q - 1 are refused.

`verify` returns its selector, or `0xffffffff`. Another length of the key or of the signature gives `0xffffffff`. A kernel that runs out of gas makes the call revert: a valid signature is never reported invalid for lack of gas.

## The two kernels

**Hash to a point** ([gen_h2p512.py](../pythonref/gen_h2p512.py)). One program absorbs salt || message, of any length, permutes, and samples. The state stays on the stack from one round to the next. The rate is written so that one word holds sixteen candidates; when the sixteen are below 5q, about one time out of three, they are copied at once, otherwise the rejected ones are dropped one by one. The number of permutations is that of the definition. Before, each permutation was a call and the sampler was Solidity.

**Arithmetic** ([gen_falcon512_kernel.py](../pythonref/gen_falcon512_kernel.py)). One program without branch on its input: the forward transform of s2, the product with the key in the rings X^8 - zeta_w, the inverse transform, the subtraction from the point, the two squared norms and the range checks. A word holds eight lanes of 32 bits. A product by a root w multiplies the word by ceil(2^32 w / q): a lane then holds 2^32 (x w mod q) / q plus an error, and sums of products are sums of words. One recovery per word gives the residues back. It is exact as long as the error stays in an interval that the generator computes for the worst inputs, and that the Lean proof checks again.

Both are exact: no probabilistic check, no assumption beyond those of Falcon.

## Checks

    python3 pythonref/check_falcon512_kernel.py                 # the kernels against hashlib and schoolbook arithmetic
    forge test --match-path test/falcon512.t.sol                # the 100 NIST KAT, altered inputs, the bound one unit at a time
    python3 pythonref/falcon512_bench.py KSBENCH                # whole transactions
    cd lean && ONLY=falcon512 ./check.sh                        # the proofs
