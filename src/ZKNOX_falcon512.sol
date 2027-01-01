// SPDX-License-Identifier: MIT
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// FILE: ZKNOX_falcon512.sol
pragma solidity ^0.8.25;

import {f4x512WireKey} from "./ZKNOX_falcon4x_keys.sol";
import {ISigVerifier} from "InterfaceVerifier/IVerifier.sol";

/// @title Falcon-512 verifier without hint, on two generated kernels
/// @notice Falcon round 3 conventions (SHAKE256(salt || message), 40-byte salt), beta^2 = 34034726.
///
/// signature = salt (40) || s2 (768), 808 bytes
///   s2    chunk w of 12 bytes is the big-endian integer sum of (s2_(8w+j) + 2048) 2^(12 j), j < 8
///
/// key = the public polynomial h in the subring form of the aligned NTT layers (h mod X^8 - zeta_w),
///         896 bytes, as setKey returns it. Nothing is stored; the caller authenticates the key,
///         for instance by a hash. Every field is checked to be below q.
///
/// The key is the one of ZKNOX_falcon512_shake4x and the signature is the one of that contract
/// without its last 600 bytes (the hint).
///
/// The contract checks the lengths, lays out one frame and makes two static calls:
///   h2p     salt || message -> the 512 coefficients of the hashed point (pythonref/gen_h2p512.py)
///   kernel  the point, the key and s2 -> 1 or 0 (pythonref/gen_falcon512_kernel.py)
/// Both are programs without storage and without call. doc/falcon512.md describes them.
contract ZKNOX_falcon512 is ISigVerifier {
    uint256 internal constant SIG = 808;
    uint256 internal constant KEY = 896;
    bytes4 internal constant FAIL = 0xffffffff;

    bytes32 internal constant H2P_CODEHASH = 0x2cae04d16e5b072571a6b886ceceb11468a0fe78bb41c6a00424dfa4b9d78757; // test/h2p512.hex
    bytes32 internal constant KERNEL_CODEHASH = 0xb2cdacbacc5c69713674edf8d4e46dd6f74a36c32188449ccfd3f3453ba15588; // test/falcon512_kernel.hex

    /// @notice the hash-to-point kernel
    address public immutable h2p;
    /// @notice the arithmetic kernel
    address public immutable kernel;

    error BadKernel();

    constructor(address h2p_, address kernel_) {
        if (h2p_.codehash != H2P_CODEHASH || kernel_.codehash != KERNEL_CODEHASH) revert BadKernel();
        h2p = h2p_;
        kernel = kernel_;
    }

    /// @notice The `key` of verify for a Falcon-512 public key (897 bytes, header included).
    ///         Nothing is stored. Reverts if the key is malformed.
    function setKey(bytes calldata pubkey) external pure returns (bytes memory) {
        return f4x512WireKey(pubkey);
    }

    /// @notice ERC-7913 entry: signature of a 32-byte message
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != KEY || signature.length != SIG) return FAIL;
        uint256 p;
        assembly ("memory-safe") {
            p := mload(0x40)
            mstore(add(p, 40), hash)
        }
        return _verify(key, p, 72, signature) ? ISigVerifier.verify.selector : FAIL;
    }

    /// @notice the same for a message of any length
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        if (key.length != KEY || signature.length != SIG) return FAIL;
        uint256 p;
        uint256 size;
        assembly ("memory-safe") {
            p := mload(0x40)
            calldatacopy(add(p, 40), message.offset, message.length)
            size := add(message.length, 40)
        }
        return _verify(key, p, size, signature) ? bytes4(msg.sig) : FAIL;
    }

    /// @dev p: the free pointer, with the message 40 bytes further; size: 40 + its length.
    ///      A call that fails can only be out of gas: it reverts, and a valid signature is never
    ///      reported invalid for lack of gas.
    function _verify(bytes calldata key, uint256 p, uint256 size, bytes calldata signature)
        internal
        view
        returns (bool result)
    {
        address h2p_ = h2p;
        address kernel_ = kernel;
        assembly ("memory-safe") {
            calldatacopy(p, signature.offset, 40)
            if iszero(and(eq(returndatasize(), 1024), staticcall(gas(), h2p_, p, size, p, 1024))) { revert(0, 0) }
            calldatacopy(add(p, 1024), key.offset, 896)
            calldatacopy(add(p, 1920), add(signature.offset, 40), 768)
            if iszero(and(eq(returndatasize(), 32), staticcall(gas(), kernel_, p, 2688, 0, 32))) { revert(0, 0) }
            result := mload(0)
        }
    }
}
