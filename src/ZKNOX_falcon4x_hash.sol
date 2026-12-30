// SPDX-License-Identifier: MIT
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// FILE: ZKNOX_falcon4x_hash.sol
// Hash-to-point of Falcon with a hinted SHAKE256, folded with the norm of h - s1.
//
// SHAKE256(salt || message) is a chain of 8 or 9 permutations for Falcon-512, 16 or 17 for
// Falcon-1024. The hint holds three intermediate states of it. The helper
// (pythonref/keccak4x/falcon_helper.py) runs the four pieces of the chain side by side in
// a four-way Keccak-f[1600] and compares their ends with the hint in full. If they agree, the
// blocks are those of SHAKE256(salt || message), whatever the origin of the hint: nothing is
// assumed about Keccak-f. If they do not, the signature is refused.
pragma solidity ^0.8.25;

// sixteen 16-bit fields per word, eight 32-bit fields per word
uint256 constant _H4X_7FFF = 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff;
uint256 constant _H4X_8000 = 0x8000800080008000800080008000800080008000800080008000800080008000;
uint256 constant _H4X_5Q = 0x0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb; // 2^16 - 5q
uint256 constant _H4X_3Q = 0x6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd; // 2^16 - 3q
uint256 constant _H4X_Q = 0x4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff; // 2^15 - q
uint256 constant _H4X_F = 0x000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f;
uint256 constant _H4X_1 = 0x0001000100010001000100010001000100010001000100010001000100010001;
uint256 constant _H4X_H = 0x1800180018001800180018001800180018001800180018001800180018001800; // H = 6144
uint256 constant _H4X_2H = 0x3000300030003000300030003000300030003000300030003000300030003000;
uint256 constant _H4X_LO16 = 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff;
uint256 constant _H4X_LO32 = 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff;
uint256 constant _H4X_LO64 = 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff;

/// @notice sum over i < n of centred(h_i - s1_i)^2 with h = HashToPoint(input), or a number
///         above any norm bound if the hint is not the one of the input.
/// @param helper the four-way SHAKE256 helper
/// @param io calldata of the helper in memory: 16 + L (1 byte), hint (600), salt || message
/// @param size its length
/// @param passes L: 2 for n = 512, 4 for n = 1024
/// @param s1 n / 16 words, c_i = 2q - x_i in 16-bit fields, x_i < 2q congruent to s1_i,
///        coefficient i at byte 2 (n - 1 - i) (f4x512Product, f4x1024Product)
/// @dev Candidates are taken sixteen at a time, on 16-bit fields. A rejected field (>= 5q) is
///      dropped by moving down the ones above it. t < 5q loses 3q if it can, c_i is added (sum
///      below 5q), then v = (h_i - s1_i + H) mod q = H + centred(h_i - s1_i) comes from
///      j = floor(11 (floor(x / 4096) + 1) / 32), x + H - j q in [2043, 14335], and one conditional
///      -q. centred^2 = H^2 - v (2H - v).
function f4xHashNorm(address helper, uint256 io, uint256 size, uint256 passes, uint256 s1, uint256 n)
    view
    returns (uint256 norm)
{
    assembly ("memory-safe") {
        let out := mload(0x40)
        // differ (32) || state (800) || blocks; then room for the refill
        let base := add(out, 832)
        let total := mul(544, passes)
        let end := add(base, total)
        mstore(0x40, add(end, 992))
        if iszero(
            and(eq(returndatasize(), add(832, total)), staticcall(gas(), helper, io, size, out, add(832, total)))
        ) {
            revert(0, 0)
        }
        norm := not(0)
        if iszero(mload(out)) {
            norm := mul(n, 37748736)
            // the refill reads the state behind a type byte: 1 for the state above, 2 for its own output
            let next := add(out, 31)
            mstore8(next, 1)
            let p := sub(end, 32) // next word of candidates
            s1 := sub(s1, 32) // s1 + 2 r: the sixteen fields from i = n - r
            for { let r := n } 1 {} {
                if lt(p, base) {
                    // Another block, right below the last one. The state is no longer needed there.
                    // Six of them fit; the chance that a seventh is needed is below 2^-200.
                    if iszero(gt(base, add(out, 135))) { revert(0, 0) }
                    if iszero(and(eq(returndatasize(), 936), staticcall(gas(), helper, next, 801, add(end, 32), 936))) {
                        revert(0, 0)
                    }
                    next := add(end, 31)
                    mstore8(next, 2)
                    base := sub(base, 136)
                    mcopy(base, add(end, 832), 136)
                }
                let w := mload(p)
                p := sub(p, 32)
                // bit 15 of a field set iff the candidate is >= 5q = 61445
                let b := and(and(add(and(w, _H4X_7FFF), _H4X_5Q), w), _H4X_8000)
                let count := 16
                for {} b {} {
                    let f := and(b, sub(0, b))
                    let up := shr(16, w)
                    w := xor(up, and(xor(up, w), sub(shr(15, f), 1)))
                    b := shr(16, xor(b, f))
                    count := sub(count, 1)
                }
                if gt(count, r) { count := r }
                w := sub(w, mul(shr(15, and(and(add(and(w, _H4X_7FFF), _H4X_3Q), w), _H4X_8000)), 36867))
                w := add(w, mload(add(s1, shl(1, r))))
                let u := and(shr(5, mul(add(and(shr(12, w), _H4X_F), _H4X_1), 11)), _H4X_F)
                // a carry out of a field when H is added cancels in the subtraction
                w := sub(add(w, _H4X_H), mul(u, 12289))
                w := sub(w, mul(shr(15, and(add(w, _H4X_Q), _H4X_8000)), 12289))
                // fields past the last coefficient or above the accepted ones count for nothing
                w := and(w, sub(shl(shl(4, count), 1), 1))
                u := sub(_H4X_2H, w)
                u := or(shl(128, u), shr(128, u))
                u := or(shl(64, and(u, _H4X_LO64)), and(shr(64, u), _H4X_LO64))
                u := or(shl(32, and(u, _H4X_LO32)), and(shr(32, u), _H4X_LO32))
                norm := sub(
                    norm,
                    shr(
                        224,
                        add(
                            mul(and(w, _H4X_LO16), and(u, _H4X_LO16)),
                            mul(and(shr(16, w), _H4X_LO16), and(shr(16, u), _H4X_LO16))
                        )
                    )
                )
                r := sub(r, count)
                if iszero(r) { break }
            }
        }
    }
}
