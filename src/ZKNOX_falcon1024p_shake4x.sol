// SPDX-License-Identifier: MIT
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// FILE: ZKNOX_falcon1024p_shake4x.sol
pragma solidity ^0.8.25;

import {f4x1024Product} from "./ZKNOX_falcon4x_1024.sol";
import {f4xHashNorm} from "./ZKNOX_falcon4x_hash.sol";
import {f4x1024StoredKey} from "./ZKNOX_falcon4x_keys.sol";
import {SSTORE2} from "sstore2/SSTORE2.sol";
import {ISigVerifier} from "InterfaceVerifier/IVerifier.sol";

/// @title Falcon-1024 verifier with a hinted four-way SHAKE256, key prepared in a contract
/// @notice Falcon round 3 conventions (SHAKE256(salt || message), 40-byte salt), beta^2 = 70265242.
///
/// signature = salt (40) || s2 (1536) || hint (600), 2176 bytes
///   s2    chunk w of 12 bytes is the big-endian integer sum of (s2_(8w+j) + 2048) 2^(12 j), j < 8
///   hint  three states of the SHAKE256 chain (pythonref/keccak4x/falcon_hint.py), a
///         function of salt || message. It adds no assumption: the chain is recomputed.
///
/// key = the 20-byte address setKey returns. The contract at this address holds, for each pair of
///         subrings, the key and its product by zeta_w (4096 bytes). It is trusted as far as the
///         account that recorded the address goes: an address that does not come from setKey is
///         not a Falcon key.
contract ZKNOX_falcon1024p_shake4x is ISigVerifier {
    uint256 internal constant SIG = 2176;
    uint256 internal constant KEY = 20;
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

    /// @notice Prepares a Falcon-1024 public key (1793 bytes, header included) and stores it in the
    ///         code of a new contract. Reverts if the key is malformed.
    /// @return the 20-byte address of this contract, the `key` of verify
    function setKey(bytes calldata pubkey) external returns (bytes memory) {
        bytes memory code = f4x1024StoredKey(pubkey);
        return abi.encodePacked(SSTORE2.write(code));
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
            kp := mload(0x40)
            mstore(0x40, add(kp, 4096))
            extcodecopy(shr(96, calldataload(key.offset)), kp, 1, 4096)
        }
        (uint256 s1, uint256 norm, uint256 bad) = f4x1024Product(sp, kp, true);
        if (bad != 0) return false;
        uint256 rest = f4xHashNorm(helper, io, size, 4, s1, 1024);
        return rest <= 70265242 && norm + rest <= 70265242;
    }
}
