// SPDX-License-Identifier: MIT
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// FILE: ZKNOX_falcon1024_core.sol
// Falcon-1024 core on the eight-lane chain (ZKNOX_NTT_falcon1024.sol), same
// structure as ZKNOX_falcon_core8.sol: s1 = INTT(NTT(s2) o NTT(h)) first (the key in
// subring form, its fields checked below q on the way), stored in compact form as
// c_i = 2q - x_i (16-bit fields, x_i < 2q congruent to s1_i), then hash-to-point
// accumulates the centred squares of h_i - s1_i for the 1,024 accepted candidates
// and never stores h, with the sixteen-candidate sampler shared with Falcon-512
// (hashToPointNormS1c in ZKNOX_falcon_core8.sol).
// Norm bound: floor(beta^2) = 70265242 for n = 1024 (Falcon round 3, Table 3.3).
pragma solidity ^0.8.25;

import {hashToPointNormS1c} from "./ZKNOX_falcon_core8.sol";
import {falconProduct1024} from "./ZKNOX_NTT_falcon1024.sol";
import {_Q16, _CEN16, _H16, _M64LO, _M64HI, _M32LO, _M32HI, _M16LO, _M16HI} from "./ZKNOX_NTT_falcon_fused.sol";

uint256 constant falcon1024_S256 = 64;
uint256 constant sigBound1024 = 70265242;

/// @notice range check and centred squared norm of a compact Falcon-1024 s2
///         (64 words of sixteen 16-bit fields), same SWAR as _s2NormCompact
function _s2NormCompact1024(uint256[] memory c) pure returns (uint256 outOfRange, uint256 norm) {
    require(c.length == 64, "s2 length");
    assembly ("memory-safe") {
        let p := add(c, 32)
        let pe := add(p, 2048)
        for {} lt(p, pe) { p := add(p, 32) } {
            let v := mload(p)
            // v >= q  <=>  bit 15 or bit 14 of v, or bit 14 of ((v & 0x3fff) + 2^14 - q)
            outOfRange := or(outOfRange, and(v, 0xc000c000c000c000c000c000c000c000c000c000c000c000c000c000c000c000))
            outOfRange := or(
                outOfRange,
                and(
                    add(
                        and(v, 0x3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff3fff),
                        0x0fff0fff0fff0fff0fff0fff0fff0fff0fff0fff0fff0fff0fff0fff0fff0fff
                    ),
                    0x4000400040004000400040004000400040004000400040004000400040004000
                )
            )
            let f := 0
            // centre: fields with v > q/2 take q - v
            f := and(add(v, _CEN16), _H16)
            f := or(f, sub(f, shr(15, f)))
            v := xor(v, and(f, xor(v, sub(_Q16, v))))
            // reverse the sixteen fields
            f := or(shl(128, v), shr(128, v))
            f := or(shl(64, and(f, _M64LO)), shr(64, and(f, _M64HI)))
            f := or(shl(32, and(f, _M32LO)), shr(32, and(f, _M32HI)))
            f := or(shl(16, and(f, _M16LO)), shr(16, and(f, _M16HI)))
            // even fields against reversed even fields, odd against reversed odd
            norm := add(norm, shr(224, mul(and(v, _M16LO), and(shr(16, f), _M16LO))))
            norm := add(norm, shr(224, mul(and(shr(16, v), _M16LO), and(f, _M16LO))))
        }
    }
}

/// @notice squared norm ||s2||^2 + ||h - s1||^2 of a Falcon-1024 signature, with
///         s1 = INTT(NTT(s2) o NTT(h)) from the key in subring form and
///         h = hashToPointNIST(salt, msgHash); type(uint256).max when s2 or the key has a
///         field >= q
function falcon1024_norm(
    bytes memory salt,
    bytes memory msgHash,
    address helper,
    uint256[] memory s2,
    uint256[] memory ntth
) view returns (uint256 norm) {
    (uint256 outOfRange, uint256 n2) = _s2NormCompact1024(s2);
    if (outOfRange != 0) return type(uint256).max;
    (uint256[] memory s1, uint256 badKey) = falconProduct1024(s2, ntth);
    if (badKey != 0) return type(uint256).max;
    norm = n2 + hashToPointNormS1c(salt, msgHash, helper, s1, 1024);
}

/// @notice accepts iff s2 and the key are in range and ||s2||^2 + ||h - s1||^2 <= 70265242
function falcon1024_core(
    bytes memory salt,
    bytes memory msgHash,
    address helper,
    uint256[] memory s2,
    uint256[] memory ntth
) view returns (bool) {
    if (s2.length != 64 || ntth.length != 64) return false;
    return falcon1024_norm(salt, msgHash, helper, s2, ntth) <= sigBound1024;
}
