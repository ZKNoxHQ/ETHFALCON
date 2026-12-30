// SPDX-License-Identifier: MIT
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// FILE: ZKNOX_falcon4x_keys.sol
// From a Falcon public key (header, then n big-endian 14-bit coefficients of h) to the two key
// formats of the hinted verifiers. Not optimised: an account does this once.
pragma solidity ^0.8.25;

import {f4x512KeyForward, f4x512Zeta} from "./ZKNOX_falcon4x_512.sol";
import {f4x1024KeyForward, f4x1024Zeta} from "./ZKNOX_falcon4x_1024.sol";

error BadPublicKey();

/// @dev h in eight 32-bit lanes per word, at a fresh memory address
function _f4xDecode(bytes calldata pubkey, uint256 n) pure returns (uint256 A) {
    if (pubkey.length != 1 + n * 14 / 8 || uint8(pubkey[0]) != (n == 512 ? 9 : 10)) revert BadPublicKey();
    uint256 bad;
    assembly ("memory-safe") {
        A := mload(0x40)
        mstore(0x40, add(A, shl(2, n)))
        for { let i := 0 } lt(i, n) { i := add(i, 8) } {
            // 8 coefficients in 14 bytes
            let c := shr(144, calldataload(add(add(pubkey.offset, 1), mul(shr(3, i), 14))))
            let w := 0
            for { let j := 0 } lt(j, 8) { j := add(j, 1) } {
                let x := and(shr(mul(14, sub(7, j)), c), 0x3fff)
                bad := or(bad, gt(x, 12288))
                w := or(w, shl(shl(5, j), x))
            }
            mstore(add(A, shl(2, i)), w)
        }
    }
    if (bad != 0) revert BadPublicKey();
}

/// @dev the n / 16 key words: word u holds the residues 2u and 2u + 1 in 16-bit fields, field
///      2j + s = coefficient j of residue 2u + s, below q
function _f4xPack(uint256 A, uint256 n) pure returns (uint256 P) {
    assembly ("memory-safe") {
        P := mload(0x40)
        mstore(0x40, add(P, shl(1, n)))
        for { let w := 0 } lt(w, shr(3, n)) { w := add(w, 2) } {
            let a := mload(add(A, shl(5, w)))
            let b := mload(add(A, shl(5, add(w, 1))))
            let c := 0
            for { let s := 0 } lt(s, 256) { s := add(s, 32) } {
                c := or(c, shl(s, mod(and(shr(s, a), 0xffffffff), 12289)))
                c := or(c, shl(add(s, 16), mod(and(shr(s, b), 0xffffffff), 12289)))
            }
            mstore(add(P, shl(4, w)), c)
        }
    }
}

/// @dev fields of 14 bits; words 7, 15, .. go to the two free bits of the fields of the seven before them
function _f4xWire(uint256 P, uint256 n) pure returns (bytes memory key) {
    key = new bytes(n * 14 / 8);
    assembly ("memory-safe") {
        let k := add(key, 32)
        for { let e := add(P, shl(1, n)) } lt(P, e) { P := add(P, 256) } {
            let last := mload(add(P, 224))
            for { let i := 0 } lt(i, 7) { i := add(i, 1) } {
                let two := and(shr(shl(1, i), last), 0x0003000300030003000300030003000300030003000300030003000300030003)
                mstore(k, or(mload(add(P, shl(5, i))), shl(14, two)))
                k := add(k, 32)
            }
        }
    }
}

/// @dev pairs (key word, the same word with residue w multiplied by zeta_w mod q)
function _f4xStored(uint256 P, uint256 n, function(uint256) pure returns (uint256) zeta)
    pure
    returns (bytes memory data)
{
    data = new bytes(4 * n);
    for (uint256 u = 0; u < n / 16; u++) {
        // zeta comes in Montgomery form; 2304 = 2^-16 mod q
        uint256 z0 = mulmod(zeta(2 * u), 2304, 12289);
        uint256 z1 = mulmod(zeta(2 * u + 1), 2304, 12289);
        assembly ("memory-safe") {
            let c := mload(add(P, shl(5, u)))
            let d := 0
            for { let s := 0 } lt(s, 256) { s := add(s, 32) } {
                d := or(d, shl(s, mulmod(and(shr(s, c), 0xffff), z0, 12289)))
                d := or(d, shl(add(s, 16), mulmod(and(shr(add(s, 16), c), 0xffff), z1, 12289)))
            }
            let p := add(add(data, 32), shl(6, u))
            mstore(p, c)
            mstore(add(p, 32), d)
        }
    }
}

function f4x512WireKey(bytes calldata pubkey) pure returns (bytes memory) {
    uint256 A = _f4xDecode(pubkey, 512);
    f4x512KeyForward(A);
    return _f4xWire(_f4xPack(A, 512), 512);
}

function f4x1024WireKey(bytes calldata pubkey) pure returns (bytes memory) {
    uint256 A = _f4xDecode(pubkey, 1024);
    f4x1024KeyForward(A);
    return _f4xWire(_f4xPack(A, 1024), 1024);
}

function f4x512StoredKey(bytes calldata pubkey) pure returns (bytes memory) {
    uint256 A = _f4xDecode(pubkey, 512);
    f4x512KeyForward(A);
    return _f4xStored(_f4xPack(A, 512), 512, f4x512Zeta);
}

function f4x1024StoredKey(bytes calldata pubkey) pure returns (bytes memory) {
    uint256 A = _f4xDecode(pubkey, 1024);
    f4x1024KeyForward(A);
    return _f4xStored(_f4xPack(A, 1024), 1024, f4x1024Zeta);
}
