// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import "../src/ZKNOX_NTT_falcon.sol";
import "../src/ZKNOX_NTT_falcon_packed.sol";
import "../src/ZKNOX_NTT_falcon8.sol";

/// Differential test of the eight-lane Montgomery chain s1 = INTT(NTT(s2) o NTT(h)),
/// with the key given in its subring form (the six aligned NTT layers of h, computed
/// here by a scalar loop from psi = 49), against the four-lane packed transforms
/// (themselves asserted against the scalar reference in test/ntt_packed.t.sol).
contract Ntt8Test is Test {
    /// psirev[i] = PSI^bitrev9(i) mod q: the twiddle table of the reference transforms
    uint256 constant PSI = 49;

    function _pow(uint256 b, uint256 e) internal pure returns (uint256 r) {
        r = 1;
        while (e > 0) {
            if (e & 1 == 1) r = mulmod(r, b, q);
            b = mulmod(b, b, q);
            e >>= 1;
        }
    }

    function _psirev(uint256 i) internal pure returns (uint256) {
        uint256 r;
        for (uint256 k = 0; k < 9; k++) {
            r = (r << 1) | ((i >> k) & 1);
        }
        return _pow(PSI, r);
    }

    /// the six word-aligned Cooley-Tukey layers (t = 256 .. 8) of the reference NTT on a
    /// compact polynomial, packed as the key falconProduct8 takes: residue w (coefficients
    /// 8w .. 8w + 7 of the result) is h mod (X^8 - zeta_w), word u of the key holds the
    /// residues 2u and 2u + 1 interleaved (field 2j + s = coefficient j of residue 2u + s)
    function _sub6(uint256[] memory h) internal pure returns (uint256[] memory out) {
        uint256[] memory a = new uint256[](512);
        for (uint256 i = 0; i < 512; i++) {
            a[i] = (h[i >> 4] >> (16 * (i & 15))) & 0xffff;
            require(a[i] < q, "key field >= q");
        }
        uint256 t = 512;
        for (uint256 m = 1; m < 64; m <<= 1) {
            t >>= 1;
            for (uint256 i = 0; i < m; i++) {
                uint256 S = _psirev(m + i);
                for (uint256 j = 2 * i * t; j < 2 * i * t + t; j++) {
                    uint256 U = a[j];
                    uint256 V = mulmod(a[j + t], S, q);
                    a[j] = addmod(U, V, q);
                    a[j + t] = addmod(U, q - V, q);
                }
            }
        }
        out = new uint256[](32);
        for (uint256 i = 0; i < 512; i++) {
            out[i >> 4] |= a[i] << (16 * (2 * (i & 7) + ((i >> 3) & 1)));
        }
    }

    function _compact(uint256 seed) internal pure returns (uint256[] memory c) {
        c = new uint256[](32);
        for (uint256 i = 0; i < 32; i++) {
            uint256 w;
            for (uint256 j = 0; j < 16; j++) {
                w |= (uint256(keccak256(abi.encodePacked(seed, i, j))) % q) << (16 * j);
            }
            c[i] = w;
        }
    }

    function _saturated() internal pure returns (uint256[] memory c) {
        c = new uint256[](32);
        uint256 w;
        for (uint256 j = 0; j < 16; j++) {
            w |= (q - 1) << (16 * j);
        }
        for (uint256 i = 0; i < 32; i++) {
            c[i] = w;
        }
    }

    /// falconProduct8(s2, sub6(h)) against INTT(NTT(s2) o NTT(h)) of the packed transforms
    function _check(uint256[] memory s2, uint256[] memory h) internal pure {
        uint256[] memory expected = _unpackTo512(
            _nttInvPacked(_vecMulPacked(_nttFwPacked(_packFromCompact(s2)), _nttFwPacked(_packFromCompact(h))))
        );
        (uint256[] memory got, uint256 bad) = falconProduct8(s2, _sub6(h));
        require(bad == 0, "key flagged");
        require(got.length == 32, "length");
        for (uint256 i = 0; i < 512; i++) {
            uint256 c = (got[i >> 4] >> (16 * (i & 15))) & 0xffff;
            require(c >= 1 && c <= 2 * q, "field not in (0, 2q]");
            require((2 * q - c) % q == expected[i], "product differs");
        }
    }

    /// a key field >= q is flagged (any field, any value from q to 0xffff)
    function test_product8_flags_key_out_of_range() public pure {
        uint256[] memory s2 = _compact(8);
        uint256[] memory h = _sub6(_compact(9));
        (, uint256 ok) = falconProduct8(s2, h);
        require(ok == 0, "canonical key flagged");
        for (uint256 k = 0; k < 6; k++) {
            uint256[] memory bad = new uint256[](32);
            for (uint256 i = 0; i < 32; i++) {
                bad[i] = h[i];
            }
            uint256 w = [uint256(0), 3, 20, 31, 17, 9][k];
            uint256 f = [uint256(0), 5, 15, 8, 1, 14][k];
            uint256 v = [uint256(q), q + 1, 0xffff, 0x4000, 0x3fff + 1, 2 * q][k];
            bad[w] = (bad[w] & ~(uint256(0xffff) << (16 * f))) | (v << (16 * f));
            (, uint256 flag) = falconProduct8(s2, bad);
            require(flag != 0, "key field >= q not flagged");
        }
    }

    function test_product8_matches_packed() public pure {
        for (uint256 s = 0; s < 6; s++) {
            _check(_compact(s), _compact(1000 + s));
        }
        _check(_saturated(), _saturated());
        _check(_saturated(), _compact(3));
        _check(_compact(4), _saturated());
        _check(new uint256[](32), _compact(5));
    }

    function testFuzz_product8_matches_packed(uint256 seed) public pure {
        _check(_compact(seed), _compact(uint256(keccak256(abi.encodePacked(seed)))));
    }

    function test_gas_product8() public view {
        uint256[] memory a = _compact(7);
        uint256[] memory b = _compact(1007);
        uint256[] memory key = _sub6(b);
        uint256 g = gasleft();
        falconProduct8(a, key);
        console.log("falconProduct8 (fw + subring kernel + inv, 8 lanes):", g - gasleft());
    }
}
