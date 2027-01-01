# Lean proofs of the Falcon verifiers

Four libraries: `Falcon4x`, the four verifiers with a hinted four-way SHAKE256, and three verifiers without a hint: `Falcon1024` for
`ZKNOX_falcon1024` ([below](#zknox_falcon1024-without-a-hint)), `Falcon512` for `ZKNOX_falcon512` ([then](#zknox_falcon512-without-a-hint))
and `Falcon1024v` for `ZKNOX_falcon1024_verity` ([at the end](#zknox_falcon1024_verity-without-a-hint)).

# The hinted four-way verifiers

What is proved here speaks of the **deployed bytecode**, from the first instruction to the RETURN, for the four contracts of
[doc/falcon4x.md](../doc/falcon4x.md) and both of their helpers:

| contract | key | bytes |
|---|---|---|
| `ZKNOX_falcon512_shake4x` | in the calldata, 896 bytes | 12,517 |
| `ZKNOX_falcon1024_shake4x` | in the calldata, 1,792 bytes | 16,223 |
| `ZKNOX_falcon512p_shake4x` | prepared in an account (SSTORE2) | 13,303 |
| `ZKNOX_falcon1024p_shake4x` | prepared in an account (SSTORE2) | 17,030 |
| `test/f1600x4_falcon.hex` | helper, Osaka | 24,414 |
| `test/f1600x4_falcon_8024.hex` | helper, Bogota (EIP-8024) | 42,365 |

The method and the EVM model are those of the Lean project of [ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM/tree/main/lean),
which this project imports.

## The theorems

`F512`, `F1024`, `F512p`, `F1024p` are the four contracts. All of these are in `Falcon4x/Final.lean` unless said otherwise.

- **`digest_iff`**: `verify(bytes,bytes32,bytes)` returns its selector if and only if the signature is accepted (`Accept`):
  the fields are in range, the 600 bytes are the hint of SHAKE256(salt || message), and `Spec.Verify` holds.
- **`digest_sound`**: what it accepts is accepted by the specification, with no hypothesis on the hash.
- **`bytes_iff`, `bytes_sound`**: the same for `verify(bytes,bytes,bytes)` and a message of at most 87 bytes.
- **`digest_len`, `bytes_len`**: with another length of the key or of the signature it returns `0xffffffff`.
- `answers_total`: with the right lengths a call returns the success word or `0xffffffff`, or reverts when the blocks drawn do not
  hold the n coefficients (`Drawn` false).
- **`complete`** (`Acc.lean`): for every h, salt, 32-byte message and s2 in [-2047, 2047] that Falcon accepts, there is a call that the
  contract accepts, with either helper.
- **`accepts`** (`Vac.lean`): such a call exists, with no hypothesis left. SHAKE256 is computed by the kernel. The hypotheses of the
  theorems are therefore not contradictory.

`Spec.Verify` (`Spec.lean`) is algorithm 16 of the round 3 submission of Falcon, once the signature is decoded: HashToPoint (algorithm 3),
s1 = c - s2 h in Z_q[X]/(X^n + 1), centred, and |(s1, s2)|^2 at most 34,034,726 or 70,265,242.

- `xof_shake256` (`Shake.lean`): the stream hashed is SHAKE256 of FIPS 202, as ETHDILITHIUM defines it.
- `keyPoly_ok`, `keyPoly_resid` (`Key.lean`): a key is the list of the residues of h modulo the X^8 - z; every key has its h, and the residues
  of h give h back.
- `jd512` ... `jdg` (`Jd.lean`): the jump destinations used are valid ones for the EVM.

**Nothing is assumed on Keccak**: `World` says that the account called runs the code of one of the two helpers, and its answers follow from
that code (`HRunx.lean`, `HRung.lean`).

The axioms are `propext`, `Classical.choice` and `Quot.sound`. No `sorry`, no `native_decide`, no `bv_decide`.

## What is not proved

- `verify(bytes,bytes,bytes)` with a message of 88 bytes or more: the verifier then absorbs the first blocks itself.
- The decoding of NIST's compressed signature: the contracts read s2 as fields of 12 bits, and so does `Accept`.
- `setKey` and the constructors. For the stored key, the theorems ask that the account holds a prepared key (`Prepared`).
- Malformed calldata: offsets out of range, less than 100 bytes, a call with value. `Frm` and `Arg` describe a well-formed call, whose
  size is under 2^32 bytes.
- That the revert for a short draw is rare: this is a probability. The contracts draw 944 candidates for 512 and 1,488 for 1,024, each
  kept with probability 61445/65536.
- Gas, and the limit of 1,024 stack words. The security of Falcon itself.

## Files

- The arithmetic: `Exec`, `ExecS` run the bytecode on symbolic words; `Lin*`, `Chk*`, `Arith`, `Ring` check that each word is the right
  linear form. `Img*` the bytecodes, `Ev*`, `Cut*`, `K*`, `Fin*` the certificates that the kernel checks.
- The hash to a point and the comparison of the norm: `Samp*`, `Sw*`, `SpecA`. Together with the arithmetic: `Core`, `Kit*`.
- The helpers: `HImg*`, `HV*`, `HPerm*`, `HChk*`, `HMain`, `HRefill`, `HRun*`, `HLink`.
- From the calldata to the answer: `Front`, `Fr*`, `End`, `World`, `WorldS`, `Key`, `Final`.

## Checking

    ./check.sh

It builds everything, reads the axioms of all the theorems, compares the bytes with the artifacts of `forge build` and with the two `.hex`
files, and runs the specification on the 200 known answers of NIST. `lakefile.toml` fetches ETHDILITHIUM at a pinned commit; the part of it that
is needed is built too. `MLDSA=<clone>/lean ./check.sh` uses a clone that is already built.

`HVx0` to `HVx3` and `HVg0` to `HVg3` need up to 8 GB of memory each, so the script builds them one at a time.

`ONLY=falcon4x`, `ONLY=falcon1024`, `ONLY=falcon512` or `ONLY=falcon1024v` before `./check.sh` checks one of the four libraries.

# ZKNOX_falcon1024, without a hint

The runtime bytecode of [`src/ZKNOX_falcon1024.sol`](../src/ZKNOX_falcon1024.sol) (20,829 bytes with its metadata) and that of its Keccak helper
`test/f1600_zknox.hex` (23,833 bytes), from the first instruction to the RETURN:

    verify(bytes h, bytes salt, uint256[] s2, uint256[] ntth) returns (bool)

Here `h` is the message; `ntth` is the key, the residues of the public polynomial modulo the X^8 - z.

## The theorems

In `Falcon1024/Final.lean` unless said otherwise. The calldata is well formed (`Frm`, `Arg`, `ArrE`), its size is under 2^32 bytes, the salt has
40 bytes, s2 and the key 64 words.

- **`verify_iff`**: it returns true if and only if the 2,048 fields are below q and `Spec.Verify 1024` accepts. For every length of
  the message, and without any hypothesis on the number of draws: this contract squeezes as many blocks as it needs.
- **`verify_false`**: it returns false if and only if a field is not below q, or the point exists and the norm is above the bound.
- `verify_never`: the case that is left, a SHAKE256 stream that never gives 1,024 candidates. The run does not end, whatever the number of steps:
  on a chain it is out of gas. No such input is known.
- `verify_len`, `verify_hash`: another length of the salt, of s2 or of the key, or another code hash at the address of the helper: a revert.
- **`complete`** (`Wit.lean`): for every h, every salt of 40 bytes, every message under 2^31 bytes and every s2 in [-6144, 6144], the calldata that
  the ABI makes is accepted if and only if Falcon-1024 accepts.
- **`accepts`, `refuses`** (`Vac.lean`): a call that returns true and a call that returns false, with no hypothesis left.
- `hash_code` (`KHash.lean`): the constant `F1600_CODEHASH` is the Keccak-256 of the code of the helper that these proofs run.
- `World.perm`: that code answers Keccak-f[1600]. Nothing is assumed on Keccak.
- `jd_verifier`, `jd_helper` (`Jd.lean`): the jump destinations are valid ones for the EVM.

`Spec.Verify` is the same as above, and the axioms too.

## What is not proved

- The decoding of the compressed signature and of the public key of NIST: the contract reads words of 16 fields of 16 bits. `Kat.lean` does it on
  the 100 known answers, as a run and not as a theorem.
- The constructor, which refuses a helper with another code hash. The theorems ask that the immutable is the address of an account with the code of the helper.
- Malformed calldata, and a call with value.
- Gas, and the limit of 1,024 stack words. The security of Falcon itself.

## Files

- The arithmetic: `CutC`, `RunC`, `ChkC`, `ArithC`, `A*`, `NormA` (certificates, on the symbolic executor of `Falcon4x`). `NormS`, `NormL`: the norm of s2.
- SHAKE256 and the hash to a point: `Abs*` (the message, any length), `Smp*` (the loop on the blocks, with no bound). `CoreV`: the three together.
- The helper: `K*`. Its hash: `KHash*`.
- From the calldata to the answer: `Fr*`, `Ent`, `Ends`, `Final`, `Wit`, `Vac`.

`KHash0` to `KHash3` take a few minutes each: 176 permutations by the kernel.

# ZKNOX_falcon512, without a hint

The runtime bytecode of [`src/ZKNOX_falcon512.sol`](../src/ZKNOX_falcon512.sol) (5,150 bytes with its metadata) and those of its two kernels
([doc/falcon512.md](../doc/falcon512.md)), `test/h2p512.hex` (14,308 bytes) and `test/falcon512_kernel.hex` (24,256 bytes), from the first
instruction to the RETURN:

    verify(bytes key, bytes32 digest, bytes signature) returns (bytes4)
    verify(bytes key, bytes message, bytes signature) returns (bytes4)

## The theorems

In `Falcon512/V/Final.lean` unless said otherwise. The calldata is well formed (`Frm`, `Arg`), its size is under 2^32 bytes, the key has 896 bytes
and the signature 808.

- **`digest_iff`, `bytes_iff`**: each entry returns its selector if and only if the fields of s2 and of the key are in range (`Fields`) and
  `Spec.Verify 512` accepts. For every length of the message (40 + the length under 2^32), and without any hypothesis on the number of draws.
- **`digest_fail`, `bytes_fail`**: it returns `0xffffffff` if and only if the point exists, and a field is out of range or the norm is above
  the bound.
- `digest_rev`, `bytes_rev`: it reverts if and only if no point exists: a SHAKE256 stream that never gives 512 candidates below 5q. No such
  input is known.
- `digest_len`, `bytes_len`: with another length of the key or of the signature it returns `0xffffffff`.
- **`complete`, `complete2`** (`V/Wit.lean`): for every h, every salt of 40 bytes, every digest (every message under 2^31 bytes) and every s2
  in [-2047, 2047], the calldata that the ABI makes is accepted if and only if Falcon-512 accepts.
- **`accepts`, `refuses`** (`V/Vac.lean`): calls that return the success word and one that returns `0xffffffff`, with no hypothesis left.
- `H.h2p_point`, `H.h2p_never` (`H/Kern.lean`): the first kernel returns the point of algorithm 3 on every input of 40 bytes or more, and
  its run does not end when there is none. Nothing is assumed on Keccak: `H` proves the 24 rounds from the code.
- `kernel_run` (`Kern.lean`): the second kernel returns 1 if and only if the fields are in range and the norm is at most the bound.
- `KH.H.hash_code`, `KH.K.hash_code` (`HashH.lean`, `HashK.lean`): the two constants of the constructor are the Keccak-256 of the codes of the kernels
  that these proofs run.
- `jd_verifier`, `jd_point`, `jd_kernel` (`V/Jd.lean`): the jump destinations are valid ones for the EVM.

`Spec.Verify` is the same as above, and the axioms too.

`World` (`V/Link.lean`) says what the contract finds around it: its two immutables are the addresses of accounts with the codes of the kernels; a call
succeeds with the bytes that the run of this code returns, and fails when this run never ends, since it spends all its gas.

## What is not proved

- The decoding of the compressed signature of NIST: the contract reads s2 as fields of 12 bits. `V/Kat.lean` runs the specification on the 100
  known answers, and `tools/kat_check.py` ties these vectors to the file of NIST; both are runs, not theorems.
- `setKey`, and the constructor, which refuses kernels with other code hashes. The theorems ask that the immutables are the addresses of the kernels.
- Gas. The theorems speak of a call that has enough of it; the contract reverts when a kernel lacks some (read in the source, not proved).
- Malformed calldata, and a call with value.
- The limit of 1,024 stack words. The security of Falcon itself.

## Files

- The arithmetic kernel: `Img`, `Cut`, `RunK`, `Chk`, `Refl`, `ArS`, `FrmS`, `PrdS`, `NrmS`, `Ph*`, `A*` (certificates, on the symbolic executor
  of `Falcon4x`), `Kern`.
- The hash-to-point kernel, in `H/`: `R*`, `Chain`, `Fin` (the 24 rounds), `T*`, `S*`, `Cks`, `Abs` (the absorption, any length), `Dmp`, `Smp*`
  (the sampler, with no bound on the blocks), `Kern`.
- The contract, in `V/`: `Walks`, `Ent`, `Mid`, `Link`, `Final`, `Wit`, `Vac`, `Jd`, `Kat`.

The whole library takes about an hour on four cores; `Hash*` is about half of it (283 permutations by the kernel of Lean).

# ZKNOX_falcon1024_verity, without a hint

The runtime bytecode of [`src/ZKNOX_falcon1024_verity.sol`](../src/ZKNOX_falcon1024_verity.sol) (1,468 bytes with its metadata) and those of its three
kernels ([verity/README.md](../verity/README.md)), from the first instruction to the RETURN:

| code | what | bytes |
|---|---|---:|
| `test/h2p1024.hex` | SHAKE256 and the sampler | 14,308 |
| `verity/generated/forward1024.hex` | ranges and norm of s2, six NTT layers | 20,577 |
| `verity/generated/inverse1024.hex` | ranges of the key, seventh layer, products, inverse NTT, norm of s1 | 20,136 |

    verify(bytes h, bytes salt, uint256[] s2, uint256[] ntth) returns (bool)

The proof starts from the bytes. It uses neither the emitter nor the Verity functions nor the comparison of `verity/`.

## The theorems

In `Falcon1024v/V/Final.lean` unless said otherwise. The calldata is well formed (`Frm`, `Arg`, `ArrE`), its size is under 2^32 bytes, the salt has
40 bytes, s2 and the key 64 words. The fields and the polynomials are those of the theorems on `ZKNOX_falcon1024`.

- **`verify_iff`**: it returns true if and only if the 2,048 fields are below q and `Spec.Verify 1024` accepts. For every length of
  the message, and without any hypothesis on Keccak or on the number of draws.
- **`verify_false`**: it returns false if and only if the point exists, and a field is not below q or the norm is above the bound.
- `verify_rev`: with these lengths it reverts if and only if no point exists: a SHAKE256 stream that never gives 1,024 candidates below 5q.
  No such input is known.
- `verify_len`, `verify_hash`: another length of the salt, of s2 or of the key, or another code hash at the address of the hash-to-point kernel:
  a revert.
- **`complete`** (`V/Wit.lean`): for every h, every salt of 40 bytes, every message under 2^31 bytes and every s2 in [-6144, 6144], the calldata that
  the ABI makes is accepted if and only if Falcon-1024 accepts.
- **`same`** (`V/Wit.lean`): on the calldata that the ABI makes, whatever the 128 words of s2 and of the key, this contract returns true if and only
  if `ZKNOX_falcon1024` does.
- **`accepts`, `refuses`** (`V/Vac.lean`): a call that returns true and a call that returns false, with no hypothesis left.
- `H.h2p_point`, `H.h2p_never` (`H/Kern.lean`): the first kernel returns the point of algorithm 3, and its run does not end when there is none.
- `fwd_run`, `inv_run` (`Kern.lean`): what the two arithmetic kernels return: the range flags, the residues of s2, the two norms.
- `pin_point`, `pin_forward`, `pin_inverse` (`V/Pins.lean`): the three constants of `src/ZKNOX_falcon1024_verity_kernels.sol` are the Keccak-256 of
  the codes that these proofs run.
- `jd_verifier`, `jd_point`, `jd_forward`, `jd_inverse` (`V/Pins.lean`): the jump destinations are valid ones for the EVM.

`Spec.Verify` is the same as above, and the axioms too.

`World` (`V/Link.lean`) says what the contract finds around it: its three immutables are the addresses of accounts with the codes of the kernels; a
call succeeds with the bytes that the run of this code returns, and fails when this run never ends, since it spends all its gas.

## What is not proved

- The decoding of the compressed signature and of the public key of NIST. `Falcon1024/Kat.lean` does it on the 100 known answers, as a run and
  not as a theorem; the definitions are the same.
- The constructor, which creates the two arithmetic kernels and refuses other code hashes. The theorems ask that the immutables are the
  addresses of the kernels.
- Gas. The theorems speak of a call that has enough of it; the contract reverts when a kernel lacks some (read in the source, not proved).
- Malformed calldata, and a call with value.
- The limit of 1,024 stack words. The security of Falcon itself.

## Files

- The two arithmetic kernels, `F/` and `I/` (certificates, on the symbolic executor of `Falcon4x`): `Img`, `Lit`, `Ai*`, `Aq*`, `At`, `Ac`, `Ap`, `Ad`, `A`.
  Their meaning: `Cut`, `Spr`, `Ph*`, `Pcs`, `Chk`, `ChkS`, `PrdS`, `Sums`, `ArF`, `ArI`, `Kern`.
- The hash-to-point kernel, in `H/`: generated from `Falcon512/H` by `tools/f1024v_h2p.py`, with the sizes of 1024.
- The contract, in `V/`: `Walks`, `Ent`, `Mid`, `Link`, `Final`, `Wit`, `Vac`, `Pins`.
- The hashes of the kernels: `Hash*` (407 permutations by the kernel of Lean).
