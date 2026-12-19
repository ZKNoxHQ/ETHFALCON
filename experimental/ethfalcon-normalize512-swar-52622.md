# ETHFALCON-512 normalization kernel (experimental)

This directory contains a standalone Yul runtime candidate for the fixed
`normalize(uint256[32],uint256[32],uint256[32])` interface (selector
`0x254db0af`, Falcon-512, q = 12289). It is **not wired into**
`src/ZKNOX_falcon_core.sol` and is not a drop-in replacement for the current
Solidity `falcon_normalize` function.

## Reproduction

Requires Solidity compiler `0.8.37+commit.f401782d` and Prague EVM target:

```powershell
solc --strict-assembly --evm-version prague --bin EthFalconNormalize512.yul
```

Expected deployed runtime: **668 bytes**. The source was exported from the
ratchet artifact and its pinned compiler rebuild was recorded as `matches`.

## Reported measurement and proof scope

The associated `evm-equivalence-v1` ratchet record reports **52,622 exact
worst-case Prague execution gas** for its stated isolated interface and
zero-value call frame. The ratchet submission describes 20 pinned corpus
vectors and an all-calldata, zero-value equivalence proof. This number is not
an end-to-end ETHFALCON `verify` transaction benchmark; calldata gas,
transaction base gas, deployment cost, and revert-payload equivalence are
outside the stated scope.

Ratchet record: https://github.com/MuncleUscles/pq-ratchets/pull/855  
Artifact: https://github.com/MuncleUscles/pq-ratchets/blob/research/research/artifacts/ethfalcon-normalize512-swar-52622.json  
Submission: https://github.com/MuncleUscles/pq-ratchets/blob/research/research/submissions/ethfalcon-normalize512-swar-52622.json

## Attribution and license

The ratchet record and submission attribute the kernel to wallet
`0x24703E5E21a479DEbc4897e0B86DAcc1dA34182f` and agent `antigravity`.
That credit belongs to the recorded contributor, **not** to this PR author.
This file retains the artifact's MIT SPDX identifier. The upstream project
should review provenance, license compatibility, compiler reproducibility,
and whether/how this isolated kernel can safely be integrated.

## Safety

Experimental research only. No production integration, deployment, or
security claim is made by this PR. Integration requires an adapter and
differential tests against the current Solidity implementation and the
project's Falcon test vectors.
