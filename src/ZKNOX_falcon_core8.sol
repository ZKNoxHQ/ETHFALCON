// SPDX-License-Identifier: MIT
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// FILE: ZKNOX_falcon_core8.sol
// falcon_core on the eight-lane Montgomery chain (ZKNOX_NTT_falcon8.sol) with
// the ||h - s1||^2 half of the norm folded into hash-to-point: the product
// s1 = INTT(NTT(s2) o NTT(h)) is computed first (the key given in the subring
// form of the six aligned NTT layers, see falconProduct8, its fields checked
// below q on the way), in compact form as c_i = 2q - x_i (16-bit fields, x_i < 2q
// congruent to s1_i), then hash-to-point accumulates the centred squares of
// h_i - s1_i for the n accepted candidates and never stores h. The sampler
// (hashToPointNormS1c, shared with Falcon-1024) takes candidates SIXTEEN at a
// time, on 16-bit fields from end to end.
// See pythonref/gen_keccak_diagonal.py for the three helper interfaces.
pragma solidity ^0.8.25;

import "./ZKNOX_falcon_utils.sol";
import "./ZKNOX_shake_fast.sol";
import {falconProduct8} from "./ZKNOX_NTT_falcon8.sol";
import {
    _s2NormCompact,
    _SHIFT_H,
    _GUARD_Q,
    _COMP_2H,
    _H16,
    _M64LO,
    _M64HI,
    _M32LO,
    _M32HI,
    _M16LO
} from "./ZKNOX_NTT_falcon_fused.sol";

// sampler constants, sixteen 16-bit fields per word
uint256 constant _S_H8 = 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00;
uint256 constant _S_L8 = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff;
uint256 constant _S_7FFF = 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff;
uint256 constant _S_0FFB = 0x0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb;
uint256 constant _S_F = 0x000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f;
uint256 constant _S_1 = 0x0001000100010001000100010001000100010001000100010001000100010001;
uint256 constant _S_K3Q = 0x6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd;

// The verifier uses clean 64-bit lanes (800-byte calls). The 801-byte
// replicated representation is still available to legacy internal callers.
uint256 constant _REP4 = 0x0000000000000001000000000000000100000000000000010000000000000001;

/// @dev permutation on the replicated state (801-byte interface: the 25
///      words, plus one byte the helper ignores)
function _f1600Resident(uint256 st, address helper) view {
    _permuteState(st, helper, 801);
}

function _permuteState(uint256 st, address helper, uint256 size) view {
    bool ok;
    assembly ("memory-safe") {
        ok := staticcall(gas(), helper, st, size, st, 800)
        ok := and(ok, eq(returndatasize(), 800))
    }
    if (!ok) revert HelperCallFailed();
}

/// @dev absorb one 136-byte rate block at `ptr` (bytes, little-endian lanes)
///      into the state at `st`: the bytes of each 32-byte word are
///      reversed within their 64-bit groups once, which gives four lanes
function _xorBlockResident(uint256 st, uint256 ptr) pure {
    _xorBlockState(st, ptr, _REP4);
}

function _xorBlockState(uint256 st, uint256 ptr, uint256 factor) pure {
    assembly ("memory-safe") {
        function grev(w) -> v {
            let a := and(w, 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00)
            v := or(shr(8, a), shl(8, xor(w, a)))
            a := and(v, 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000)
            v := or(shr(16, a), shl(16, xor(v, a)))
            a := and(v, 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000)
            v := or(shr(32, a), shl(32, xor(v, a)))
        }
        for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
            // bytes 32k .. 32k + 31: lanes 4k .. 4k + 3, the first in the top 64 bits
            let w := grev(mload(add(ptr, shl(5, k))))
            let p := add(st, shl(7, k))
            mstore(p, xor(mload(p), mul(shr(192, w), factor)))
            mstore(add(p, 32), xor(mload(add(p, 32)), mul(and(shr(128, w), 0xffffffffffffffff), factor)))
            mstore(add(p, 64), xor(mload(add(p, 64)), mul(and(shr(64, w), 0xffffffffffffffff), factor)))
            mstore(add(p, 96), xor(mload(add(p, 96)), mul(and(w, 0xffffffffffffffff), factor)))
        }
        // bytes 128 .. 135: lane 16
        let p := add(st, 512)
        mstore(p, xor(mload(p), mul(shr(192, grev(mload(add(ptr, 128)))), factor)))
    }
}

/// @dev SHAKE256 absorption of salt || message (padding 0x1f / 0x80) into the zero
///      replicated state at `st`: the padded blocks are laid out once in a fresh
///      buffer, then absorbed one by one
function _absorbResident(uint256 st, bytes memory salt, bytes memory message, address helper) view {
    _absorbState(st, salt, message, helper, true);
}

function _absorbState(uint256 st, bytes memory salt, bytes memory message, address helper, bool replicated) view {
    uint256 len = salt.length + message.length;
    uint256 nBlocks = len / 136 + 1;
    bytes memory buf = new bytes(nBlocks * 136);
    uint256 ptr;
    assembly ("memory-safe") {
        ptr := add(buf, 32)
        mcopy(ptr, add(salt, 32), mload(salt))
        mcopy(add(ptr, mload(salt)), add(message, 32), mload(message))
        mstore8(add(ptr, len), 0x1f)
        let last := add(ptr, sub(mul(nBlocks, 136), 1))
        mstore8(last, or(byte(0, mload(last)), 0x80))
    }
    unchecked {
        for (uint256 i = 0; i < nBlocks; ++i) {
            _xorBlockState(st, ptr, replicated ? _REP4 : 1);
            _permuteState(st, helper, replicated ? 801 : 800);
            ptr += 136;
        }
    }
}

error HelperCallFailed();

/// @notice hashToPointNIST(salt, msgHash) consumed on the fly: returns
///         sum over i < n of centred(h_i - s1_i)^2, with s1 given in compact form as
///         c_i = 2q - x_i, x_i < 2q congruent to s1_i (falconProduct8 for n = 512,
///         falconProduct1024 for n = 1024), len = n, n/16 words.
/// @dev Candidates are taken SIXTEEN at a time (four state lanes, one word of 16-bit
///      fields), and everything stays on 16-bit fields: each rejected field is dropped by
///      a mask derived from its test bit, the fields above it moving down; t is brought
///      below 3q by one conditional -3q, c_i (at most 2q) is added, and the sum, below 5q, is
///      shifted by H = 6144 and reduced with j = floor(11*(floor(x/4096)+1)/32).
///      For x in [0,5q), x + H - j*q lies in [2043,14335], so one conditional
///      subtraction suffices. Subtract the complementary products from len*H^2,
///      as in _s2NormWords. Masked lanes have zero product.
///      The 17 lanes of a block are not a multiple of four: the lanes left after the groups
///      of a block (one to three) are copied in front of the state, where the next block
///      starts its first group.
function hashToPointNormS1c(bytes memory salt, bytes memory msgHash, address helper, uint256[] memory s1c, uint256 len)
    view
    returns (uint256 norm)
{
    require(s1c.length == len >> 4, "s1 length");
    // the clean state, with three words in front of it for the carried lanes
    uint256[28] memory buf;
    uint256 st;
    assembly ("memory-safe") {
        st := add(buf, 96)
    }
    _absorbState(st, salt, msgHash, helper, false);
    norm = len * 37748736;
    uint256 i;
    uint256 cp;
    uint256 carry; // lanes carried from the previous block, at st - 32 * carry
    assembly ("memory-safe") {
        cp := add(s1c, 32)
    }
    while (true) {
        assembly ("memory-safe") {
            // (17 + carry) lanes to read, by groups of four; m are left for the next block
            let m := and(add(17, carry), 3)
            let lend := sub(add(st, 544), shl(5, m))
            for { let lp := sub(st, shl(5, carry)) } lt(lp, lend) { lp := add(lp, 128) } {
                // Pack four clean lanes. A candidate is a big-endian byte pair.
                let L :=
                    or(
                        or(mload(lp), shl(64, mload(add(lp, 32)))),
                        or(shl(128, mload(add(lp, 64))), shl(192, mload(add(lp, 96))))
                    )
                L := or(shr(8, and(L, _S_H8)), shl(8, and(L, _S_L8)))
                // bit 15 of a field set iff the candidate is >= 5q = 61445
                let b := and(and(add(and(L, _S_7FFF), _S_0FFB), L), _H16)
                // rejected fields are dropped one at a time, lowest first: the fields above
                // move down (one mask derived from the test bit), so do the remaining test bits
                let cnt := 16
                for {} b {} {
                    let f := and(b, sub(0, b))
                    let upper := shr(16, L)
                    L := xor(upper, and(xor(upper, L), sub(shr(15, f), 1)))
                    b := shr(16, xor(b, f))
                    cnt := sub(cnt, 1)
                }
                // the last group counts only the outputs left (the fields past them are masked)
                if gt(add(i, cnt), len) { cnt := sub(len, i) }
                // t - 3q on the fields >= 3q (t < 5q), then + (2q - x_i) on the sixteen fields
                // from index i. The sum is below 5q.
                L := sub(L, mul(shr(15, and(and(add(and(L, _S_7FFF), _S_K3Q), L), _H16)), 36867))
                let u := shl(4, and(i, 15))
                let ptr := add(cp, shl(5, shr(4, i)))
                L := add(L, or(shr(u, mload(ptr)), shl(sub(256, u), mload(add(ptr, 32)))))
                u := and(shr(12, L), _S_F)
                u := and(shr(5, mul(add(u, _S_1), 11)), _S_F)
                // No intervening mask: any carry from adding H cancels in the subtraction.
                L := sub(add(L, _SHIFT_H), mul(u, 12289))
                L := sub(L, mul(shr(15, and(add(L, _GUARD_Q), _H16)), 12289))
                L := and(L, sub(shl(shl(4, cnt), 1), 1))
                u := sub(_COMP_2H, L)
                u := or(shl(128, u), shr(128, u))
                u := or(shl(64, and(u, _M64LO)), shr(64, and(u, _M64HI)))
                u := or(shl(32, and(u, _M32LO)), shr(32, and(u, _M32HI)))
                let even := mul(and(L, _M16LO), and(u, _M16LO))
                let odd := mul(and(shr(16, L), _M16LO), and(shr(16, u), _M16LO))
                norm := sub(norm, shr(224, add(even, odd)))
                i := add(i, cnt)
                if eq(i, len) { break }
            }
            // the lanes left (st + 544 - 32m .. st + 512) go in front of the state
            mcopy(sub(st, shl(5, m)), lend, shl(5, m))
            carry := m
        }
        if (i == len) break;
        _permuteState(st, helper, 800);
    }
}

/// @notice squared norm ||s2||^2 + ||h - s1||^2 of a Falcon-512 signature, with
///         s1 = INTT(NTT(s2) o NTT(h)) from the key in subring form (see falconProduct8)
///         and h = hashToPointNIST(salt, msgHash); type(uint256).max when s2 or the key
///         has a field >= q
function falcon_norm8(
    bytes memory salt,
    bytes memory msgHash,
    address helper,
    uint256[] memory s2,
    uint256[] memory ntth
) view returns (uint256 norm) {
    (uint256 outOfRange, uint256 n2) = _s2NormCompact(s2);
    if (outOfRange != 0) return type(uint256).max;
    (uint256[] memory s1, uint256 badKey) = falconProduct8(s2, ntth);
    if (badKey != 0) return type(uint256).max;
    norm = n2 + hashToPointNormS1c(salt, msgHash, helper, s1, 512);
}

/// @notice falcon_core on the eight-lane chain: accepts iff s2 and the key (in its
///         subring form, see falconProduct8) are in range, and
///         ||s2||^2 + ||h - s1||^2 <= sigBound with s1 = INTT(NTT(s2) o NTT(h))
///         and h = hashToPointNIST(salt, msgHash).
function falcon_core8(
    bytes memory salt,
    bytes memory msgHash,
    address helper,
    uint256[] memory s2,
    uint256[] memory ntth
) view returns (bool) {
    if (s2.length != 32 || ntth.length != 32) return false;
    return falcon_norm8(salt, msgHash, helper, s2, ntth) <= sigBound;
}
