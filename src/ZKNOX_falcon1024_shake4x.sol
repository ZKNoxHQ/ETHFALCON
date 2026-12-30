// SPDX-License-Identifier: MIT
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// FILE: ZKNOX_falcon1024_shake4x.sol
pragma solidity ^0.8.25;

import {f4x1024Product} from "./ZKNOX_falcon4x_1024.sol";
import {f4xHashNorm} from "./ZKNOX_falcon4x_hash.sol";
import {f4x1024WireKey} from "./ZKNOX_falcon4x_keys.sol";
import {ISigVerifier} from "InterfaceVerifier/IVerifier.sol";

/// @title Falcon-1024 verifier with a hinted four-way SHAKE256, key in the calldata
/// @notice Falcon round 3 conventions (SHAKE256(salt || message), 40-byte salt), beta^2 = 70265242.
///
/// signature = salt (40) || s2 (1536) || hint (600), 2176 bytes
///   s2    chunk w of 12 bytes is the big-endian integer sum of (s2_(8w+j) + 2048) 2^(12 j), j < 8
///   hint  three states of the SHAKE256 chain (pythonref/keccak4x/falcon_hint.py), a
///         function of salt || message. It adds no assumption: the chain is recomputed.
///
/// key = the public polynomial h in the subring form of the aligned NTT layers (h mod X^8 - zeta_w),
///         1792 bytes, as setKey returns it. Nothing is stored; the caller authenticates the key,
///         for instance by a hash. Every field is checked to be below q.
contract ZKNOX_falcon1024_shake4x is ISigVerifier {
    uint256 internal constant SIG = 2176;
    uint256 internal constant KEY = 1792;
    bytes4 internal constant FAIL = 0xffffffff;

    /// @dev Runtimes built by pythonref/keccak4x/falcon_helper.py
    bytes32 internal constant HELPER_OSAKA = 0xc05615a5a99db73ef05dda1a4728ab913953ebd758cdfc066bf1dc7e3c7aa904; // test/f1600x4_falcon.hex
    bytes32 internal constant HELPER_BOGOTA = 0x958321b976457d5e9ba28139532d067ee7015bd8c68ee861b4e0c30f33b39bcf; // test/f1600x4_falcon_8024.hex

    /// @notice the bound four-way SHAKE256 helper
    address public immutable helper;

    error BadHelper();

    constructor(address helper_) {
        if (helper_.codehash != HELPER_OSAKA && helper_.codehash != HELPER_BOGOTA) revert BadHelper();
        helper = helper_;
    }

    uint256 internal constant FIELD1 = 0x0001000100010001000100010001000100010001000100010001000100010001;
    uint256 internal constant FIELD14 = 0x3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff;

    /// @notice The `key` of verify for a Falcon-1024 public key (1793 bytes, header included).
    ///         Nothing is stored. Reverts if the key is malformed.
    function setKey(bytes calldata pubkey) external pure returns (bytes memory) {
        return f4x1024WireKey(pubkey);
    }

    /// @notice ERC-7913 entry: signature of a 32-byte message
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != KEY || signature.length != SIG) return FAIL;
        uint256 io;
        assembly ("memory-safe") {
            io := mload(0x40)
            mstore(io, 32)
            mstore(add(io, 673), hash)
            mstore(0x40, add(io, 736))
        }
        return _verify(key, io, signature) ? ISigVerifier.verify.selector : FAIL;
    }

    /// @notice the same for a message of any length
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        if (key.length != KEY || signature.length != SIG) return FAIL;
        uint256 io;
        assembly ("memory-safe") {
            io := mload(0x40)
            mstore(io, message.length)
            calldatacopy(add(io, 673), message.offset, message.length)
            mstore(0x40, and(add(add(io, message.length), 736), not(31)))
        }
        return _verify(key, io, signature) ? bytes4(msg.sig) : FAIL;
    }

    /// @dev io: the length of the message, then room for the call of the helper with the message
    ///      already at its place (601 bytes further)
    function _verify(bytes calldata key, uint256 io, bytes calldata signature) internal view returns (bool) {
        uint256 kp;
        uint256 sp;
        uint256 size;
        assembly ("memory-safe") {
            size := add(mload(io), 641)
            io := add(io, 32)
            mstore8(io, 20)
            calldatacopy(add(io, 1), add(signature.offset, 1576), 600)
            calldatacopy(add(io, 601), signature.offset, 40)
            sp := add(signature.offset, 40)
            // 56 words of sixteen 14-bit fields, the 2 bits above each field spelling one more
            // word every seven
            kp := mload(0x40)
            mstore(0x40, add(kp, 2048))
            let kc := key.offset
            for {
                let k := kp
                let e := add(kp, 2048)
            } lt(k, e) { k := add(k, 256) } {
                let t := 0
                let last := 0
                t := calldataload(kc)
                mstore(k, and(t, FIELD14))
                last := or(last, and(shr(14, t), mul(FIELD1, 3)))
                t := calldataload(add(kc, 32))
                mstore(add(k, 32), and(t, FIELD14))
                last := or(last, and(shr(12, t), mul(FIELD1, 12)))
                t := calldataload(add(kc, 64))
                mstore(add(k, 64), and(t, FIELD14))
                last := or(last, and(shr(10, t), mul(FIELD1, 48)))
                t := calldataload(add(kc, 96))
                mstore(add(k, 96), and(t, FIELD14))
                last := or(last, and(shr(8, t), mul(FIELD1, 192)))
                t := calldataload(add(kc, 128))
                mstore(add(k, 128), and(t, FIELD14))
                last := or(last, and(shr(6, t), mul(FIELD1, 768)))
                t := calldataload(add(kc, 160))
                mstore(add(k, 160), and(t, FIELD14))
                last := or(last, and(shr(4, t), mul(FIELD1, 3072)))
                t := calldataload(add(kc, 192))
                mstore(add(k, 192), and(t, FIELD14))
                last := or(last, and(shr(2, t), mul(FIELD1, 12288)))
                mstore(add(k, 224), last)
                kc := add(kc, 224)
            }
        }
        (uint256 s1, uint256 norm, uint256 bad) = f4x1024Product(sp, kp, false);
        if (bad != 0) return false;
        uint256 rest = f4xHashNorm(helper, io, size, 4, s1, 1024);
        return rest <= 70265242 && norm + rest <= 70265242;
    }
}
