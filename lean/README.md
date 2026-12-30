# Lean proofs of the Falcon verifiers with a hinted four-way SHAKE256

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
