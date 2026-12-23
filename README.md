# ETHFALCON

ETHFALCON gather experimentations around FALCON adaptations for the ETHEREUM ecosystem. [Falcon signature scheme](https://falcon-sign.info/) is a post-quantum digital signature algorithm. 
This repo provides:

* on-chain [contracts](https://github.com/ZKNoxHQ/ETHFALCON/tree/main/src) for verification
* [python](https://github.com/ZKNoxHQ/ETHFALCON/tree/main/pythonref) signers and verification for testing (offchain and on-chain wrapping cast).
* [c](https://github.com/ZKNoxHQ/ETHFALCON/tree/main/falcon/nistfalcon) signers and verification for testing (based on the NIST reference implementation, with added functionalities).

**This is an experimental work, not audited: DO NOT USE IN PRODUCTION, LOSS OF FUND WILL OCCUR.**

## SPECIFICATION

The repo implements several versions of FALCON:

* FALCON is the legacy NIST round3 compliant (tested against the 100 official [KATS](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions) in [test/falcon_KAT_file.t.sol](https://github.com/ZKNoxHQ/ETHFALCON/blob/main/test/falcon_KAT_file.t.sol), plus single vectors in [test/falconKATS.t.sol](https://github.com/ZKNoxHQ/ETHFALCON/blob/main/test/falconKATS.t.sol)).

* ETHFALCON is an EVM friendly version, security equivalent replacing SHAKE by keccak to reduce costs (100 KAT vectors in [test/ethfalcon_KAT_file.t.sol](https://github.com/ZKNoxHQ/ETHFALCON/blob/main/test/ethfalcon_KAT_file.t.sol)).

* EPERVIER is a 'FALCON with recovery' EVM version, enabling to mimic the ecrecover functionning (recover address from signature).


Detailed specification is provided in the [EIP 8052](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8052.md) and [here](./doc/specification.md). 


## I/O Description

This section describes the mathematical encodings used in ZKNOX implementation and NIST.

### Polynomials representations:


#### Expanded polynomials 

Expanded polynomials are arrays sorted from lowest to highest degree, thus a polynomial $P=a_0+a_1X+...+a_{511}X^{511}$ is encoded as the array $$A=[a0, ..., a_{511}]$$

#### Compacted polynomials 

Polynomials in FALCON512 are polynomial of degree 511 defined over $F_{12289}$. As such they are represented by packing 16 coefficients of 16 bits by word, thus a polynomial $P=a_0+a_1X+...+a_{511}X^{511}$ is encoded as the uin256 array $$A=[a0+2^{16}a_1+ ...+2^{16\times 15}a_{15}, ..., a_{240}+ ...+2^{16\times 15}a_{511}]$$

Conversion from and to compact/expanded polynomials are performed by ```_ZKNOX_NTT_Expand``` and ```_ZKNOX_NTT_Compact```. On chain external functions use compacted representation to reduce call data cost.

##### NTT and standard representation

The NTT (frequency) domain is used to speed up polynomial multiplication. Switching to and from the NTT domain is performed using ```_ZKNOX_NTTFW``` and ```_ZKNOX_NTTINV```. Those operation are the most expensive, thus the verification functions takes the public key in its NTT representation.




#### Compressed polynomials

Compressed polynomials uses a custom RLE encoding defined in  [Algorithm 17](https://falcon-sign.info/falcon.pdf) of FALCON specification. 
Decompression of polynomials is performed by ```_ZKNOX_NTT_Decompress```.

#### NIST KATS

NIST KAT are made of

     * the encoded public key:0x09+ public key compressed value
     * the signature bundled with the message. Format is:
	 *   signature length     slen encoded on 2 bytes, big-endian
	 *   nonce                40 bytes
	 *   message              mlen bytes
	 *   signature            slen bytes

Conversion from NIST KATS to ZKNOX encodings are performed by  ```decompress_KAT``` (`src/ZKNOX_falcon_encodings.sol`, a test helper, not used by the verifiers). It decodes strictly, as the NIST reference `crypto_sign_open`: `slen` must match the actual length (no trailing bytes), the compressed s2 must use exactly `slen - 1` bytes with zero padding bits and no "-0" coefficient, and the public key must be exactly 897 bytes. The public key it returns is in coefficient form: apply `_ZKNOX_NTTFW_vectorized` before compacting it into `ntth`.

#### Keys from the ZKNOX C signer

The ZKNOX C signer (`falcon/nistfalcon`, `zknox_crypto_sign_keypair*`, and `falcon/falcon.js`) outputs the public key **already in the NTT domain**: `0x09 || ntt(h)[i]` as 512 big-endian 16-bit words. Compact those words as-is into `ntth` (see `test/falconKATS.t.sol::test_kats_vector0_from_c`); applying the NTT again yields a key that rejects every signature.

## INTEGRATION NOTES

* **Public keys (`setKey` / ERC-7913).** `setKey(abi.encode(ntth))` stores the key in an SSTORE2 data contract and returns its 20-byte address, which is the ERC-7913 key passed to `verify(bytes pubkey, bytes32 digest, bytes sig)`. `setKey` is permissionless and only checks the key encoding (canonical `abi.encode(uint256[32])`, every coefficient `< q`): the account must store the returned pointer itself, and a key is only as trusted as that pointer. `verify` rejects a `pubkey` that is not exactly 20 bytes or that does not point to such a data contract. The same `ntth` can sit behind several pointers: deduplicate on `keccak256(ntth)` if key uniqueness matters (e.g. multisig).
* **No domain binding.** No verifier binds the chain id, the verifying contract or a nonce, and a FALCON signature and an EPERVIER signature for the same key convert into each other (an EPERVIER signature for address A is a valid `ZKNOX_falcon` signature under the matching `ntth`, and conversely whenever `ntt(s2)` has no zero coefficient; same for ETHFALCON / ETHEPERVIER). Callers **must** put the domain (chain id, account, nonce, purpose) inside the signed message to prevent replay across chains, accounts and schemes.
* **Failure semantics.** `verify(h, salt, s2, ntth)` reverts on malformed lengths (salt not 40 bytes, s2 or ntth not 32 words) and returns `false` for an invalid signature (including an out-of-range s2 coefficient or a public key coefficient `>= q`). The ERC-7913 `verify(pubkey, digest, sig)` reverts on a malformed `pubkey` or `sig` length and returns `0xFFFFFFFF` for an invalid signature. EPERVIER `recover` always **reverts** on invalid input or signature (out-of-range coefficients, norm too large, wrong or non-canonical hint, which must satisfy `0 < hint < q`); unlike `ecrecover`, it never returns `address(0)`. Wrap the call (`try`/`catch` or a low-level call) if a boolean result is needed.
* **Messages.** `h` / `msgs` is the raw message, of any length: it is hashed together with the 40-byte salt by the hash-to-point (`SHAKE256(salt || msg)` or Keccak-CTR), so there is no need to pre-hash it.


## INSTALLATION


The repo contains a solidity verifier and a python signer. 

* **Installation:**
    ```bash
    make install
    ```
    (or `make install_signer` or `make install_verifier`)

* **Tests:**
    ```bash
    make test
    ```
    (or `make test_signer` or `make test_verifier`)

## BENCHMARKS

**NIST Falcon-512 and Falcon-1024 signatures verify in 326k and 515k execution gas on Ethereum.**

Results from the [falcon1024-verity branch](https://github.com/ZKNoxHQ/ETHFALCON/tree/falcon1024-verity), which also carries the Falcon-512 verifier of `exp/pq-verifier-gas`.

| Verifier | NIST category | Contract | Execution | Total transaction¹ |
|:---|:---:|:---|---:|---:|
| Falcon-512 | 1 | `ZKNOX_falcon8` | **326,442** | 379,962 |
| Falcon-1024 | 5 | `ZKNOX_falcon1024_verity` | **514,818** | 598,262 |

Execution figures show the cold execution gas of `verify(bytes,bytes,uint256[],uint256[])` for the first NIST round-3 KAT of each size (33-byte message), sent as a standalone transaction on Anvil with Cancun rules. Solidity 0.8.30, via IR, 1M optimizer runs. Longer messages add one Keccak-f[1600] permutation per 136 bytes. `make bench` on the branch calls the verifiers from a test contract and reports 340,168 and 528,592, caller included.

Both verifiers keep the `verify(h, salt, s2, ntth)` interface of `ZKNOX_falcon` and pass the 100 NIST round-3 KAT of their size. Public keys are supplied through calldata, in a partial NTT form. No per-key storage or cache is required. SHAKE256 runs in helper contracts bound by code hash and deployed once per chain.

¹ Receipt of the transaction: execution, 21,000 intrinsic gas and calldata (2,436 bytes for Falcon-512, 4,484 for Falcon-1024). The EIP-7623 floor is not reached.

[Falcon-1024 kernels, measurements and Lean checks](https://github.com/ZKNoxHQ/ETHFALCON/blob/5574a4e16c782c0d00c3cd1cd8f865596a1b6fc2/verity/README.md) · [All verifiers of the branch](https://github.com/ZKNoxHQ/ETHFALCON/blob/5574a4e16c782c0d00c3cd1cd8f865596a1b6fc2/README.md#benchmarks) · [Measurement history](https://github.com/ZKNoxHQ/ETHFALCON/blob/5574a4e16c782c0d00c3cd1cd8f865596a1b6fc2/VERSION.md) · [Design decisions](https://github.com/ZKNoxHQ/ETHFALCON/blob/5574a4e16c782c0d00c3cd1cd8f865596a1b6fc2/DECISIONS.md)

The Keccak-f[1600] cores are adapted from pq-ratchets contributions (PR #615 and PR #943, MIT) through [ZKNoxHQ/ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM). The generators on the branch carry the full attributions.

### Main branch

The contracts of `main` are measured using
```bash
make bench
```

| Function                   | Description               | gas cost | Tests Status |
|------------------------|---------------------|---------------------|---------------------|
| ZKNOX_falcon.verify       | NIST       | 3.8M | :white_check_mark:|
| ZKNOX_ethfalcon.verify       | EVM Friendly      | 1.4 M | :white_check_mark:|
| ZKNOX_ethepervier.recover       | Recover EVM friendly      | 1.6 M | :white_check_mark:|

More benchmark details for both solidity code and python  available [here](./doc/benchmarks.md).
Those are measured on compacted polynomial representation. For decompressed/kats, add 900K to benchmarks.

## EXAMPLE


Use the following commands to generate, sign a message and verify it with the onchain contract
```bash
# generate public and private keys using 'falcon', 'ethfalcon' or 'epervier'
./sign_cli.py genkeys --version='falcon'
# generate a signature
./sign_cli.py sign --privkey='private_key.pem' --data=546869732069732061207472616e73616374696f6e
# verify onchain the  signature using address of contract specified below (ensure --version is compliant with address)
./sign_cli.py verifyonchain --pubkey='public_key.pem' --data=546869732069732061207472616e73616374696f6e --signature='sig' --contractaddress='0xD088Ede58BD1736477d66d114D842bDE279A41Fa' --rpc='https://sepolia.optimism.io'w
```
The contract address refers to the contract implementing FALCON in Solidity. This should output:
```
0x0000000000000000000000000000000000000000000000000000000000000001
```
More details [here](./doc/example.md).

https://ethresear.ch/t/lattice-based-signature-aggregation/22282
https://github.com/leanEthereum/leanSpec/pull/9
https://github.com/leanEthereum/leanMultisig/tree/main/crates/leanVm

## DEPLOYMENTS

Contract deployments are provided in [kohaku project](https://github.com/ethereum/kohaku/blob/master/packages/pq-account/deployments/deployments.json).


## 7702 DELEGATION

Before Native Account Abstraction is pushed, FALCON can be integrated in a 7702 delegation through the ERC-7913 `verify(bytes pubkey, bytes32 digest, bytes sig)` entry point of `ZKNOX_falcon` / `ZKNOX_ethfalcon` (see [Integration notes](#integration-notes); it also works when reached through `DELEGATECALL`).

One of Kohaku goals is to integrate these contracts in a 4337 account.

## SECURITY
This repository has not been audited. We ran internal audits, and we also thank external developers for their review of the code (@007bsd for finding a vulnerability in the sampler seed and salt computation in some of the signers).

## CONCLUSION

This repo provides a highly optimized version of FALCON. Order of magnitudes were gained compared to other implementations. In our search, we also devise a way to implement falcon with recovery without requiring the inverse NTT transformation (only forward).
Despite those efforts, it does not seem plausible to reach operational (below 1M) verification cost. Nevertheless, the provided code allow Account Abtraction using 7702 or 4337 from today.
The architecture also demonstrates that providing NTT would allow an acceptable cost, and provide more genericity and agility in the PQ signature candidate of Ethereum. For this reason [NTT-EIP]() is submitted.

## REFERENCES
- [[EXTCODE COPY TRICK]](https://eprint.iacr.org/2023/939) section 3.3
- [[FALCON]](https://falcon-sign.info/falcon.pdf) Falcon: Fast-Fourier Lattice-based
Compact Signatures over NTRU
- [[NTT-EIP]]() NTT-EIP as a building block for FALCON, DILITHIUM and Stark verifiers 
- [[Tetration]](https://github.com/Tetration-Lab/falcon-solidity/blob/main/src/Falcon.sol) Falcon solidity.
