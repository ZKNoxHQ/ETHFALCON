# Falcon-1024 on generated kernels

`ZKNOX_falcon1024_verity` verifies the same signatures as `ZKNOX_falcon1024`, with the same interface and the same key format. It ports to Falcon-1024 the structure of the ML-DSA verifiers of ZKNoxHQ/ETHDILITHIUM, branch `mldsa-verity` (V22 and V23): a Solidity host that owns the ABI, stateless kernels generated outside solc, a packed Keccak-f[1600] core, fixed-point phase arithmetic, and Verity word functions that the generated code is compared with.

| `verify` | `ZKNOX_falcon1024` | `ZKNOX_falcon1024_verity` | |
|---|---:|---:|---:|
| KAT 0, `test/Benchmarks.t.sol` | 645,502 | 528,592 | −18.1 % |
| mean of KAT 0 to 9 | 654,220 | 530,565 | −18.9 % |
| 100 NIST KAT as transactions, mean execution | 908,075 | 756,291 | −16.7 % |
| the same, mean receipt | 1,017,462 | 865,678 | −14.9 % |

The transactions run on Anvil with Cancun rules, every account cold, messages of 33 to 3,300 bytes (`pythonref/bench_verity1024.py`). Execution is the receipt less 21,000 and the calldata.

## One verification

The host checks the three lengths, lays out one 8,192-byte frame at the free pointer and makes three static calls.

| Kernel | Bytes | Input | Output | Gas, KAT 0 |
|---|---:|---|---|---:|
| hash-to-point, `test/h2p1024.hex` | 14,308 | salt and message | 1,024 candidates below 5q on 16 bits, laid backwards | 368,399 |
| forward, `generated/forward1024.hex` | 20,577 | s2, 64 words | 128 words after six NTT layers, range flag, squared norm of s2 | 46,554 |
| inverse, `generated/inverse1024.hex` | 20,136 | those 128 words, the key, the candidates | range flag of the key, squared norm of hashed − s2·h | 89,402 |

The host adds 10,463 gas on that call, of which 7,800 are the three cold accounts. It accepts when both flags are zero and the sum of the two norms is at most 70,265,242. A kernel call that fails reverts the verification: a valid signature is never reported invalid because the caller capped the gas (`test_verity1024_gas_limit_never_rejects`).

The two arithmetic kernels have no branch on their input and cost the same for every input. Their sections, from `python3 pythonref/check_verity1024.py --profile`:

| Forward kernel | Gas | Inverse kernel | Gas |
|---|---:|---|---:|
| range of s2 | 1,781 | range of the key | 1,782 |
| norm of s2 | 14,073 | seventh layer and products modulo X^8 − ζ | 28,371 |
| 16-bit fields to 32-bit lanes | 8,028 | layers t = 8, 16, 32 | 13,054 |
| six layers in two radix-8 passes | 22,672 | layers t = 64, 128, 256 | 14,873 |
| | | last layer, hashed point and norm | 31,322 |

## Arithmetic

q = 12289. A word holds eight 32-bit lanes, coefficient 8w + j in lane j of word w, with the roots of `ZKNOX_NTT_falcon1024.sol`.

**Phases.** A product by a root w is the word multiplied by C(w) = ⌈2^32 w / q⌉. A lane then holds 2^32 (x w mod q) / q plus an error, and a sum of such products is a sum of words. One recovery turns eight lanes back into residues: the top 18 bits of each lane times q, of which the top 14 bits are kept, through one `MULMOD` by 2^256 − 1 with the multiplier q·2^224. Writing a lane as L with L q = 2^32 r + D, the result is r when (2^14 − 1) q ≤ D < 2^32 (`Words1024.lean`, `recoverLane`). D is the sum of the errors of the constants times their inputs, plus q times the bias and the carry from the lane below. Subtracted products need a larger bias, so that no lane goes negative.

**Radix-8 groups.** Three butterfly layers on eight words take 22 products by constants and 8 recoveries. In the forward direction the products apply to the inputs and each output is one recovery of a signed sum (bias 185,088). In the inverse direction the sums and differences of the first two layers stay integers, kept positive by multiples of q, and the products apply to them (bias 65,536). A group costs about 710 gas forward and 820 inverse for 64 coefficients.

**Products.** After six layers the forward kernel stops. The inverse kernel applies the seventh layer, then multiplies each pair of residues modulo X^8 − ζ by the key, which the caller gives in that form as for `ZKNOX_falcon1024`: one `MUL` and one `MULMOD` by 2^256 − 1 give the two halves of the 512-bit product, whose 16-bit pieces enter one phase sum with the roots 1, 2^16, ζ and 2^16 ζ.

**Norms.** With H = 6144 and y = (x + H) mod q, the squared norm is n H² less the sum of y (2H − y). Sixteen values enter two products against their complements in reverse lane order, read in lane 7. The last inverse layer, the scaling by 1/128 of the seven inverse layers, the hashed point and the offset H are one phase sum per output word, so hashed − s1 is never reduced separately.

**Hash-to-point.** SHAKE256 runs on the packed core of ETHDILITHIUM V20 (seven state words on the stack), taken unchanged from `pythonref/gen_f1600_65.py` with its MIT attributions. After each permutation the kernel reads the seventeen rate lanes as five groups of 16-bit candidates, drops those not below 5q and appends the others to a stream. It permutes again only when a block is consumed and fewer than 1,024 candidates are accepted, which is the number of permutations of the definition. A permutation with its sampling costs 21,200 to 21,700 gas.

## What Verity does here

`Words1024.lean` defines the 21 word functions of the two arithmetic kernels in the Verity EDSL (recovery, phase terms, range flags, centring, lane reversal, scalar product, the two spreads, the pieces of the 512-bit product). Verity compiles them to Yul; `generated/words1024.yul` is that output.

`Emit1024.lean` emits the kernels directly as stack code, as `Direct87.lean` does for ML-DSA-87. Its assembler (`Asm.lean`) keeps a symbolic copy of the stack and refuses a `DUP` or `SWAP` out of reach or a register consumed under the wrong name. Before each recovery it bounds D for the worst inputs, carries between lanes included.

`Check1024.lean` ties the two together. It describes each kernel as a composition of the Verity functions, evaluates that description on symbolic words, executes the emitted bytes on the same symbolic words (`Symbolic.lean`), and requires every returned word to be the same value on both sides. `Build1024.lean` writes the runtimes only after that. The description also carries the range of every word: the 832 recoveries that a verification executes are bounded a second time from it, independently of the 596 sites the emitter bounded. The combination tables of the groups are compared with three butterfly layers on the unit vectors for the 27 sets of roots.

Values are linear forms modulo 2^256 over opaque terms. `ADD`, `SUB`, `NOT`, `SHL` and `MUL` by a literal stay linear, `AND`, `OR` and `XOR` are flattened and sorted, and nothing else is rewritten. The comparison is therefore insensitive to the scheduling of the stack and to memory traffic, and to nothing else: `Mutate1024.lean` changes one byte of a runtime at a time and `test.sh` requires each change to be refused (200 of 200 for each kernel).

| | Bytes | Instructions | Symbolic steps | Distinct terms |
|---|---:|---:|---:|---:|
| forward | 20,577 | 14,000 | 14,000 | 2,944 |
| inverse | 20,136 | 13,683 | 26,779 | 4,864 |

Error of the recoveries, times q, against the window [201,330,687, 4,294,967,296):

| Recoveries | Count | Lowest | Highest |
|---|---:|---:|---:|
| forward groups | 256 | 802,045,381 | 3,694,391,966 |
| seventh layer | 64 | 805,371,904 | 1,084,332,407 |
| products | 128 | 805,371,904 | 3,258,445,216 |
| inverse groups | 144 | 805,371,904 | 2,824,509,360 |
| last layer | 4 | 805,371,904 | 1,177,274,687 |

`Words1024.lean` also proves eight local facts with `omega`, `grind` and `bv_decide`: the recovery in one lane and the separation of adjacent lanes, the rotation by 128 bits, the range flag of one field and of two adjacent fields with their carry, the centring of one field, the identity behind the norm, and the reversal of eight lanes by two delta swaps. `rebuild.sh` fails on `sorryAx`.

## Rebuild and test

```bash
verity/rebuild.sh     # Lean 4.36.0 through elan, Verity pinned at ab64f5c
verity/test.sh        # model, interpreter, generators, mutations, Foundry
```

`rebuild.sh` builds the four Verity modules in a narrow Lake project under `out/verity1024` (set `VERITY_DIR` to reuse a checkout), compiles and runs the Lean files, regenerates `test/h2p1024.hex` with `pythonref/gen_h2p1024.py`, and writes the three code hashes to `src/ZKNOX_falcon1024_verity_kernels.sol`.

| Check | Command | Covers |
|---|---|---|
| word model | `pythonref/model_verity1024.py` | the operations of the kernels on Python integers against the scalar NTT of `replay.py`, the 112 recorded norms, saturated inputs; same error ranges as the Lean emitter |
| interpreter | `pythonref/check_verity1024.py` | the three runtimes on a small EVM interpreter: SHAKE256 of pycryptodome on 105 inputs of 35 lengths, the model word for word, the chained norm of the 112 vectors |
| Foundry | `test/falcon1024_verity.t.sol` | 100 NIST KAT, the recorded norms, the same norm and decision as `ZKNOX_falcon1024` on fuzzed, saturated and single-bit inputs and on 22 message lengths, ranges, lengths, bindings, EIP-170 and EIP-3860 sizes, gas limits |

## Deployment

The hash-to-point kernel is deployed first as a plain runtime. The constructor takes its address and the two arithmetic runtimes:

```solidity
new ZKNOX_falcon1024_verity(h2p, forwardRuntime, inverseRuntime)
```

It checks the code hash of the first and creates the two others, whose code hashes it checks too. The runtimes come as arguments because solc stores a long literal word by word under the IR pipeline, which would put the creation code above the 49,152 bytes of EIP-3860. Creation takes 43,023 bytes and 9,263,310 gas, the hash-to-point kernel 3,110,124 gas. `ZKNOX_falcon1024` and its Keccak helper take 4,510,390 and 5,130,466.

## Limits

The list below is that of the checks of this directory. The bytecode of the contract and of its three kernels is now proved against the specification of Falcon-1024 by the Lean kernel, without the emitter, the Verity functions or this comparison: [lean/README.md](../lean/README.md#zknox_falcon1024_verity-without-a-hint). That proof covers the first four points, for the three programs as they are committed.

- The comparison with the Verity functions is a program run by `lean --run`. It relies on the Verity compiler, on `Symbolic.lean` and on the opcode semantics written there. It is not a proof checked by the Lean kernel. The eight lemmas are.
- The bounds hold for inputs that the kernels do not flag: fields of s2 and of the key below q. For other inputs the kernels return arbitrary norms with a nonzero flag, and the host rejects.
- The index structure of the passes (which words enter which group with which roots) is established by the tests against the scalar reference and against `ZKNOX_falcon1024`, not by the Lean comparison, which takes that structure from the description.
- The hash-to-point kernel is generated by Python and checked by execution only. Its Keccak-f[1600] core is third-party MIT code received through ETHDILITHIUM; the symbolic proof announced by its authors was not replayed here.
- Three kernel accounts are touched instead of one helper: 5,200 gas more of cold access, included in every figure above.
- The kernels use `PUSH0`; the project compiles for Cancun.
