// SPDX-License-Identifier: MIT
// FILE: ZKNOX_falcon8.sol
// ZKNOX_falcon_fused on the eight-lane Montgomery chain with the norm folded
// into hash-to-point. Same external interface and helper binding rules, same
// accept/reject decision (asserted against ZKNOX_falcon / falcon_core), but the
// public key is taken in the subring form of the six aligned NTT layers
// (falconProduct8: the residues of h mod X^8 - zeta_w, word u = residues 2u and
// 2u + 1 interleaved), not in the full NTT domain; its fields must be below q.
pragma solidity ^0.8.25;

import "./ZKNOX_common.sol";
import "./ZKNOX_falcon_utils.sol";
import "./ZKNOX_falcon_core8.sol";

contract ZKNOX_falcon8 {
    /// @notice keccak256 of the expected helper RUNTIME (helpers/f1600_170.hex,
    ///         21,622 bytes, fireblocks-labs/evm-ml-dsa-verifier @ cca262b).
    /// @dev    See ZKNOX_falcon_turbo: the binding is by code hash, not address,
    ///         so that what SHAKE256 means here is fixed by this source.
    /// @dev our Keccak-f[1600] helper (test/f1600_zknox.hex, 23,062 bytes, generated
    ///      by pythonref/gen_keccak_helper.py): 801 bytes = 25 replicated lanes (+ one
    ///      ignored byte) in, 25 replicated lanes out; 800 bytes = 25 clean lanes in
    ///      and out; any other length = SHAKE256 of the calldata, 136 bytes out
    bytes32 internal constant F1600_CODEHASH = 0x3e4c343bb4881b86e89b9fa29f276ddb3f74e42efbacecc108ebe2b1925c2fc0;

    function F1600_CODEHASH_PUBLIC() external pure returns (bytes32) {
        return F1600_CODEHASH;
    }

    /// @notice the bound Keccak-f[1600] helper
    address public immutable f1600Helper;

    error BadHelper();

    constructor(address helper) {
        if (helper.codehash != F1600_CODEHASH) revert BadHelper();
        f1600Helper = helper;
    }

    function verify(
        bytes calldata h, // a 32 bytes hash
        bytes calldata salt, // compacted signature salt part
        uint256[] calldata s2, // compacted signature s2 part
        uint256[] calldata ntth // public key in the subring form of the six aligned NTT layers (falconProduct8), 32 words
    )
        external
        view
        returns (bool result)
    {
        // Re-assert the binding by CONTENT, not by address (absorbs the cold-account charge).
        if (f1600Helper.codehash != F1600_CODEHASH) revert BadHelper();

        if (salt.length != 40) revert("invalid salt length");
        if (s2.length != falcon_S256) revert("invalid s2 length");
        if (ntth.length != falcon_S256) revert("invalid ntth length");

        // the arrays are copied to memory by one calldatacopy each (the ABI decoder of a
        // memory parameter copies them word by word)
        uint256[] memory s2m = new uint256[](32);
        uint256[] memory ntthm = new uint256[](32);
        assembly ("memory-safe") {
            calldatacopy(add(s2m, 32), s2.offset, 1024)
            calldatacopy(add(ntthm, 32), ntth.offset, 1024)
        }
        result = falcon_core8(salt, h, f1600Helper, s2m, ntthm);
        return result;
    }
}
