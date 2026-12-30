# Falcon with a hinted four-way SHAKE256

Four verifiers for NIST round 3 Falcon (SHAKE256(salt || message), 40-byte salt). They accept the same signatures as `ZKNOX_falcon8` and `ZKNOX_falcon1024`, re-encoded with 600 more bytes that let four Keccak-f run side by side.

| | Key in the calldata, nothing stored | Key prepared in a contract (SSTORE2) |
|---|---|---|
| Falcon-512 | `ZKNOX_falcon512_shake4x` | `ZKNOX_falcon512p_shake4x` |
| Falcon-1024 | `ZKNOX_falcon1024_shake4x` | `ZKNOX_falcon1024p_shake4x` |

Experimental: tested, not audited. The four bytecodes and both helpers are proved in Lean against the specification of Falcon: [lean/README.md](../lean/README.md) says what is proved and what is not.

## Gas

`revm`, whole transactions through a cold ERC-1967 proxy, 100 NIST KAT keys, one 32-byte digest signed per key, means. "Before" is `ZKNOX_falcon8` / `ZKNOX_falcon1024` in the same bench. The receipt includes the calldata, that of the hint too.

| Level | Fork | | Execution | Receipt | |
|---|---|---|---:|---:|---:|
| 512 | Osaka | before | 319,633 | 372,960 | |
| | | key in calldata | 232,261 | **291,195** | -21.9 % |
| | | key stored | 230,533 | **275,331** | -26.2 % |
| 512 | Bogota | before | 320,433 | 367,760 | |
| | | key in calldata | 220,450 | **273,384** | -25.7 % |
| | | key stored | 219,222 | **258,020** | -29.8 % |
| 1024 | Osaka | before | 628,655 | 711,907 | |
| | | key in calldata | 451,044 | **536,535** | -24.6 % |
| | | key stored | 444,934 | **502,007** | -29.5 % |
| 1024 | Bogota | before | 629,455 | 706,707 | |
| | | key in calldata | 426,955 | **506,446** | -28.3 % |
| | | key stored | 421,345 | **472,418** | -33.2 % |

"Bogota" is the Amsterdam rule set of revm with EIP-7954 (code size) and EIP-8024 (DUPN, SWAPN, EXCHANGE), which only the helper uses. The four verifiers are the same bytecode on both forks.

The number of SHAKE256 blocks depends on the salt. 53 of the 100 signatures of Falcon-512 need a ninth block and 68 of Falcon-1024 a seventeenth, about 27,500 gas each. A signer may draw another salt until 8 or 16 blocks are enough. The number of accepted candidates is independent of their values, so the point is still uniform. Receipts are then 276,593 / 260,733 (512, Osaka) and 517,441 / 482,904 (1024, Osaka).

Recording a key, once per account: the prepared form costs a transaction of 693,329 gas for 512 and 1,385,740 for 1024 on Osaka, 3,576,489 and 6,993,124 on Bogota, where new state is dearer. It is paid back against the calldata form after about 44 / 40 signatures on Osaka and 233 / 206 on Bogota. `setKey` of the calldata form is `pure`: call it off chain. The account must authenticate the 896 or 1,792 bytes itself, typically by a hash; this is not in the figures.

| Contract | Bytes | Creation, Osaka | Creation, Bogota |
|---|---:|---:|---:|
| helper `test/f1600x4_falcon.hex` | 24,414 | 5,278,395 | |
| helper `test/f1600x4_falcon_8024.hex` | 42,365 | | 65,668,503 |
| `ZKNOX_falcon512_shake4x` | 12,517 | 2,729,650 | 19,534,738 |
| `ZKNOX_falcon512p_shake4x` | 13,303 | 2,897,222 | 20,747,834 |
| `ZKNOX_falcon1024_shake4x` | 16,223 | 3,518,229 | 25,252,987 |
| `ZKNOX_falcon1024p_shake4x` | 17,030 | 3,690,352 | 26,498,576 |

One helper per chain serves the four verifiers. Their constructor pins its code hash.

## Why both forms use the hint

ML-DSA expands its matrix with independent SHAKE128 streams, which a four-way Keccak runs side by side as they are. Falcon has no matrix: a verification computes one SHAKE256, a chain where each permutation needs the result of the previous one. Without the hint there is nothing to run in parallel for one signature, whether the key is stored or not. Four-way without a hint would only serve a contract that checks four signatures in one call.

## The hint

S_k is the state after k permutations of the squeezing chain, S_0 the state with the last block absorbed. With L = 2 (512) or 4 (1024), the hint is S_L, S_2L, S_3L.

| State | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| starts at | S_0, computed from salt and message | S_L (hint) | S_2L (hint) | S_3L (hint) |
| ends at | S_L ? | S_2L ? | S_3L ? | S_4L |

The three ends marked "?" are compared with the hint on their 1,600 bits. If the first holds, S_L is right because it was reached from S_0; then the second is, then the third. So the blocks are those of SHAKE256(salt || message) whatever the origin of the hint. No property of Keccak-f is used and no assumption is added. A wrong hint makes `verify` return `0xffffffff`.

The hint is a function of public data: a wallet or a relayer adds it to the signature of any Falcon signer. Format and generator: [falcon_hint.py](../pythonref/keccak4x/falcon_hint.py).

## What else changed

* s2 comes in 12-bit fields holding s2 + 2048 and is never unpacked in memory: spread to lanes, squared norm, range check and first NTT layer are one pass over the calldata. A field 0 (-2048, which no Falcon signature encodes) is refused.
* The stored key holds, for each pair of residues, K and zeta K mod q. The product in X^8 - zeta then takes one Montgomery reduction per word instead of two and a multiplication.
* The calldata key is packed on 14 bits: every eighth word travels in the two free bits of the fields of the seven others.
* s1 is written backwards, so that the sixteen coefficients from any index are one unaligned `mload`; the helper returns the candidates in the order of the sampler, without gaps between blocks.
* The lane bounds are recomputed exactly for this input range (`pythonref/sched.py`).

## Interface

`verify(bytes key, bytes32 hash, bytes signature)` (ERC-7913) and `verify(bytes key, bytes message, bytes signature)` return the selector of the function called, or `0xffffffff`.

* `signature = salt (40) || s2 (768 or 1536) || hint (600)`: 1,408 or 2,176 bytes. [falcon4x_encode.py](../pythonref/falcon4x_encode.py) builds it.
* `key`: what `setKey(publicKey)` returns for the standard public key of 897 or 1,793 bytes. 896 or 1,792 bytes for the calldata form, the 20-byte address of the prepared key for the other. That address is trusted: record only one that `setKey` returned.

## Replay

```bash
(cd jsref && npm ci && node gen_falcon4x_wallet.mjs)   # test/falcon4x_wallet.json
python3 pythonref/keccak4x/falcon_helper.py            # test/f1600x4_falcon*.hex
python3 pythonref/gen_falcon4x.py && forge fmt src/ZKNOX_falcon4x_512.sol src/ZKNOX_falcon4x_1024.sol
python3 pythonref/falcon4x_encode.py vectors           # test/falcon4x_vectors.json
forge test --match-path test/falcon4x.t.sol
python3 pythonref/keccak4x/test_falcon_helper.py KSBENCH
python3 pythonref/falcon4x_bench.py KSBENCH --checks   # or --detail
```

KSBENCH is the harness `bench/key-specific/glam/ksbench` of [ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM), built with `cargo build --release`.

* Forge: the 100 NIST KAT signatures of each level with both key forms and with a wrong message; the squared norm equal to that of `ZKNOX_falcon8` / `ZKNOX_falcon1024` on random and extreme s2 and keys; bits of the salt and of the hint flipped; every range check; wrong lengths and malformed keys.
* Helpers, both forks: against hashlib for 1 to 4 passes and inputs of 0 to 1,000 bytes, each of the 4,800 bits of a hint flipped, further blocks.
* Bench, both forks: wrong messages, keys, salts, hints and s2, the outcome compared with the exact norm.

## Prior work

Supplying the intermediate states of a sequential computation, so that its steps can be rechecked side by side, is a known technique.

* The Keccak library of Cairo, [`cairo_keccak/keccak.cairo`](https://github.com/starkware-libs/cairo-lang/blob/082af75faa8e3a099bae8183e017398e211121f5/src/starkware/cairo/common/cairo_keccak/keccak.cairo#L334-L471) (StarkWare, 2022): a hint supplies the output of each permutation.
* D. Boneh, J. Bonneau, B. Bünz and B. Fisch, [Verifiable Delay Functions](https://www.doi.org/10.1007/978-3-319-96884-1_25), CRYPTO 2018: intermediate points of an iterated function, checked in parallel.
* Four Keccak states in one EVM word: `src/ZKNOX_shake4x.sol` of ETHDILITHIUM (commit `4b2fd43`, February 2026). The kernel and the hint layout here are those of its `bench/key-specific/keccak4x` and `hinted`. The Osaka helper also embeds the one-way permutation of `bench/key-specific/fast`, adapted from pq-ratchets (MIT, attribution in `pythonref/keccak4x/f1600_65.json`).
