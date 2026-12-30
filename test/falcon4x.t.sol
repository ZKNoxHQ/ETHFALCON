// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {ZKNOX_falcon512_shake4x} from "../src/ZKNOX_falcon512_shake4x.sol";
import {ZKNOX_falcon512p_shake4x} from "../src/ZKNOX_falcon512p_shake4x.sol";
import {ZKNOX_falcon1024_shake4x} from "../src/ZKNOX_falcon1024_shake4x.sol";
import {ZKNOX_falcon1024p_shake4x} from "../src/ZKNOX_falcon1024p_shake4x.sol";
import {f4x512Product} from "../src/ZKNOX_falcon4x_512.sol";
import {f4x1024Product} from "../src/ZKNOX_falcon4x_1024.sol";
import {f4xHashNorm} from "../src/ZKNOX_falcon4x_hash.sol";
import {_f4xStored} from "../src/ZKNOX_falcon4x_keys.sol";
import {f4x512Zeta} from "../src/ZKNOX_falcon4x_512.sol";
import {f4x1024Zeta} from "../src/ZKNOX_falcon4x_1024.sol";
import {falcon_norm8} from "../src/ZKNOX_falcon_core8.sol";
import {falcon1024_norm} from "../src/ZKNOX_falcon1024_core.sol";

interface IV {
    function setKey(bytes calldata) external returns (bytes memory);
    function verify(bytes calldata, bytes32, bytes calldata) external view returns (bytes4);
    function verify(bytes calldata, bytes calldata, bytes calldata) external view returns (bytes4);
}

/// @dev the squared norm the new verifiers compare, on arbitrary inputs
contract Norm4x {
    /// data: s2 (12 n / 8 bytes); key: n / 16 words of 16-bit fields
    function norm(bytes calldata s2, uint256[] memory key, bytes memory io, address helper, uint256 passes, bool stored)
        external
        view
        returns (uint256, uint256)
    {
        uint256 n = key.length * 16;
        uint256 sp;
        uint256 kp;
        uint256 ip;
        if (stored) {
            uint256 P;
            assembly { P := add(key, 32) }
            bytes memory d = _f4xStored(P, n, n == 512 ? f4x512Zeta : f4x1024Zeta);
            assembly { kp := add(d, 32) }
        } else {
            assembly { kp := add(key, 32) }
        }
        assembly {
            sp := s2.offset
            ip := add(io, 32)
        }
        (uint256 s1, uint256 n2, uint256 bad) =
            n == 512 ? f4x512Product(sp, kp, stored) : f4x1024Product(sp, kp, stored);
        uint256 r = f4xHashNorm(helper, ip, io.length, passes, s1, n);
        return (r == type(uint256).max ? r : r + n2, bad);
    }
}

contract Falcon4xTest is Test {
    IV[2] wire;
    IV[2] stored;
    address[2] helpers;
    address single;
    string json;
    Norm4x harness;

    function _deploy(string memory path) internal returns (address helper) {
        bytes memory runtime = vm.parseBytes(string.concat("0x", vm.readFile(path)));
        helper = address(uint160(uint256(keccak256(bytes(path)))));
        vm.etch(helper, runtime);
    }

    function setUp() public {
        helpers[0] = _deploy("test/f1600x4_falcon.hex");
        single = _deploy("test/f1600_zknox.hex");
        // the Bogota helper needs EIP-8024: see pythonref/falcon4x_bench.py
        wire[0] = IV(address(new ZKNOX_falcon512_shake4x(helpers[0])));
        wire[1] = IV(address(new ZKNOX_falcon1024_shake4x(helpers[0])));
        stored[0] = IV(address(new ZKNOX_falcon512p_shake4x(helpers[0])));
        stored[1] = IV(address(new ZKNOX_falcon1024p_shake4x(helpers[0])));
        harness = new Norm4x();
        json = vm.readFile("test/falcon4x_vectors.json");
    }

    function _vec(uint256 l, uint256 i) internal view returns (bytes memory pk, bytes memory m, bytes memory sig) {
        string memory p = string.concat(l == 0 ? ".kat512[" : ".kat1024[", vm.toString(i), "]");
        pk = vm.parseJsonBytes(json, string.concat(p, ".pk"));
        m = vm.parseJsonBytes(json, string.concat(p, ".msg"));
        sig = vm.parseJsonBytes(json, string.concat(p, ".sig"));
    }

    function _ok(IV v, bytes memory key, bytes memory m, bytes memory sig) internal view returns (bool) {
        bytes4 r = v.verify(key, m, sig);
        assertTrue(r == 0xffffffff || r == bytes4(keccak256("verify(bytes,bytes,bytes)")));
        return r != 0xffffffff;
    }

    /// the 100 NIST KAT signatures of each level, both key forms; a wrong message is refused
    function _kat(uint256 l, uint256 from, uint256 to) internal {
        for (uint256 i = from; i < to; i++) {
            (bytes memory pk, bytes memory m, bytes memory sig) = _vec(l, i);
            bytes memory k = wire[l].setKey(pk);
            bytes memory kp = stored[l].setKey(pk);
            assertTrue(_ok(wire[l], k, m, sig), "wire");
            assertTrue(_ok(stored[l], kp, m, sig), "stored");
            m[i % m.length] ^= 0x01;
            assertFalse(_ok(wire[l], k, m, sig));
            assertFalse(_ok(stored[l], kp, m, sig));
        }
    }

    function test_kat512() public {
        _kat(0, 0, 100);
    }

    function test_kat1024() public {
        _kat(1, 0, 100);
    }

    function test_gas_kat0() public {
        for (uint256 l = 0; l < 2; l++) {
            (bytes memory pk, bytes memory m, bytes memory sig) = _vec(l, 0);
            bytes memory k = wire[l].setKey(pk);
            bytes memory kp = stored[l].setKey(pk);
            uint256 g = gasleft();
            wire[l].verify(k, m, sig);
            console.log("wire  ", g - gasleft());
            g = gasleft();
            stored[l].verify(kp, m, sig);
            console.log("stored", g - gasleft());
        }
    }

    // ---- against the committed verifiers ------------------------------------

    function _s2(uint256 seed, uint256 n, uint256 mode)
        internal
        pure
        returns (bytes memory packed, uint256[] memory c)
    {
        packed = new bytes(12 * n / 8);
        c = new uint256[](n / 16);
        for (uint256 w = 0; w < n / 8; w++) {
            uint256 r = uint256(keccak256(abi.encode(seed, w)));
            uint256 v;
            for (uint256 j = 0; j < 8; j++) {
                uint256 y = 1 + ((r >> (16 * j)) & 0xffff) % 4095;
                if (mode == 1) y = 4095;
                if (mode == 2) y = 1;
                if (mode == 3) y = 2048;
                if (mode == 4) y = (w + j) & 1 == 0 ? 1 : 4095;
                if (mode == 5) y = 1848 + y % 400;
                v |= y << (12 * j);
                c[w >> 1] |= ((y + 12289 - 2048) % 12289) << (16 * (j + 8 * (w & 1)));
            }
            assembly {
                let p := add(add(packed, 32), mul(12, w))
                mstore(p, or(shl(160, v), and(mload(p), sub(shl(160, 1), 1))))
            }
        }
    }

    function _key(uint256 seed, uint256 n, uint256 mode) internal pure returns (uint256[] memory k) {
        k = new uint256[](n / 16);
        for (uint256 u = 0; u < k.length; u++) {
            for (uint256 j = 0; j < 16; j++) {
                uint256 x = uint256(keccak256(abi.encode(seed, u, j, "k"))) % 12289;
                if (mode == 1) x = 12288;
                if (mode == 2) x = 0;
                k[u] |= x << (16 * j);
            }
        }
    }

    /// hint for L passes, by the committed permutation
    function _io(bytes memory salt, bytes memory m, uint256 L) internal view returns (bytes memory) {
        uint256[25] memory st;
        bytes memory data = abi.encodePacked(salt, m);
        uint256 len = data.length;
        uint256 blocks = len / 136 + 1;
        bytes memory buf = new bytes(blocks * 136);
        for (uint256 i = 0; i < len; i++) {
            buf[i] = data[i];
        }
        buf[len] = 0x1f;
        buf[buf.length - 1] ^= 0x80;
        for (uint256 b = 0; b < blocks; b++) {
            if (b > 0) st = _f(st);
            for (uint256 i = 0; i < 136; i++) {
                st[i / 8] ^= uint256(uint8(buf[136 * b + i])) << (8 * (i % 8));
            }
        }
        uint256[25][3] memory j;
        for (uint256 k = 1; k <= 3 * L; k++) {
            st = _f(st);
            if (k % L == 0) {
                for (uint256 i = 0; i < 25; i++) {
                    j[k / L - 1][i] = st[i];
                }
            }
        }
        return abi.encodePacked(uint8(16 + L), _encode(j), data);
    }

    function _f(uint256[25] memory st) internal view returns (uint256[25] memory out) {
        (bool ok, bytes memory r) = single.staticcall(abi.encode(st));
        require(ok && r.length == 800);
        out = abi.decode(r, (uint256[25]));
    }

    function _encode(uint256[25][3] memory s) internal pure returns (bytes memory h) {
        for (uint256 i = 0; i < 25; i++) {
            if (i < 24 && i % 4 == 3) continue;
            uint256 w;
            for (uint256 z = 0; z < 64; z++) {
                for (uint256 j = 0; j < 3; j++) {
                    w |= ((s[j][i] >> z) & 1) << (4 * z + j + 1);
                }
                if (i < 24) w |= ((s[i % 4][i / 4 * 4 + 3] >> z) & 1) << (4 * z);
                else if (z > 15) w |= ((s[z / 16 - 1][24] >> (z % 16)) & 1) << (4 * z);
            }
            h = i < 24 ? abi.encodePacked(h, w) : abi.encodePacked(h, bytes24(uint192(w >> 64)));
        }
    }

    /// the norm is the one of the committed verifiers, on random and extreme s2 and keys,
    /// messages of 0 to 300 bytes, and with fewer passes so that the refill runs
    function _same(uint256 seed, uint256 n, uint256 mode, uint256 L) internal view {
        (bytes memory packed, uint256[] memory c) = _s2(seed, n, mode);
        uint256[] memory k = _key(seed, n, seed % 5);
        bytes memory salt = abi.encodePacked(keccak256(abi.encode(seed)), bytes8(uint64(seed)));
        bytes memory m = new bytes(seed % 301);
        if (m.length > 0) m[seed % m.length] = 0x5a;
        uint256 want = n == 512 ? falcon_norm8(salt, m, single, c, k) : falcon1024_norm(salt, m, single, c, k);
        bytes memory io = _io(salt, m, L);
        for (uint256 s = 0; s < 2; s++) {
            (uint256 got, uint256 bad) = harness.norm(packed, k, io, helpers[0], L, s == 1);
            assertEq(bad, 0);
            assertEq(got, want);
        }
        assertEq(uint8(io[0]), 16 + L);
        io[1 + seed % 600] ^= bytes1(uint8(1 << (seed % 8)));
        (uint256 wrong,) = harness.norm(packed, k, io, helpers[0], L, false);
        assertEq(wrong, type(uint256).max);
    }

    function test_same_norm_512() public view {
        for (uint256 i = 0; i < 24; i++) {
            _same(uint256(keccak256(abi.encode(i))) >> 8 | (i % 3), 512, i % 6, i % 4 == 3 ? 1 : 2);
        }
    }

    function test_same_norm_1024() public view {
        for (uint256 i = 0; i < 24; i++) {
            _same(uint256(keccak256(abi.encode(i))) >> 8 | (i % 3), 1024, i % 6, i % 4 == 3 ? 3 : 4);
        }
    }

    // ---- refusals -----------------------------------------------------------

    function _flips(uint256 l, uint256 from, uint256 to, uint256 step) internal {
        (bytes memory pk, bytes memory m, bytes memory sig) = _vec(l, 0);
        bytes memory k = wire[l].setKey(pk);
        bytes memory kp = stored[l].setKey(pk);
        for (uint256 b = from; b < to; b += step) {
            sig[b >> 3] ^= bytes1(uint8(1 << (b & 7)));
            // flipping the low bits of s2 can leave the norm below the bound: not tested here
            assertFalse(_ok(wire[l], k, m, sig));
            assertFalse(_ok(stored[l], kp, m, sig));
            sig[b >> 3] ^= bytes1(uint8(1 << (b & 7)));
        }
        assertTrue(_ok(wire[l], k, m, sig));
    }

    /// every byte of the salt and of the hint
    function test_flips() public {
        _flips(0, 0, 320, 9);
        _flips(0, 8 * 808, 8 * 1408, 9);
        _flips(1, 0, 320, 9);
        _flips(1, 8 * 1576, 8 * 2176, 9);
    }

    /// a field 0 of s2 (-2048, which no Falcon signature encodes) is refused, for each field
    function test_s2_range() public {
        for (uint256 l = 0; l < 2; l++) {
            uint256 n = 512 << l;
            uint256[] memory k = new uint256[](n / 16); // zero key: s1 = 0
            bytes memory io = _io(new bytes(40), "", 2 << l);
            for (uint256 i = 0; i < n; i += 7) {
                (bytes memory packed,) = _s2(0, n, 3);
                uint256 bit = 12 * (i % 8) + 11; // 2048 -> 0
                packed[12 * (i / 8) + 11 - bit / 8] ^= bytes1(uint8(1 << (bit % 8)));
                (, uint256 bad) = harness.norm(packed, k, io, helpers[0], 2 << l, true);
                assertTrue(bad != 0);
            }
        }
    }

    /// a wire key with one field >= q is refused, whatever the field (the packed eighth words included)
    function test_key_range() public {
        for (uint256 l = 0; l < 2; l++) {
            uint256 n = 512 << l;
            (bytes memory pk, bytes memory m, bytes memory sig) = _vec(l, 1);
            bytes memory k = wire[l].setKey(pk);
            assertTrue(_ok(wire[l], k, m, sig));
            for (uint256 i = 0; i < n / 16; i += 1) {
                uint256 g = i >> 3;
                uint256 at = 224 * g;
                uint256 fld = (5 * i) & 15;
                bytes memory k2 = bytes.concat(k);
                if (i & 7 < 7) {
                    // 14-bit field to 12289
                    _setField(k2, at + 32 * (i & 7), fld, 12289, 0x3fff);
                } else {
                    for (uint256 t = 0; t < 7; t++) {
                        _setField(k2, at + 32 * t, fld, ((12289 >> (2 * t)) & 3) << 14, 0xc000);
                    }
                }
                assertFalse(_ok(wire[l], k2, m, sig));
            }
        }
    }

    function _setField(bytes memory k, uint256 at, uint256 fld, uint256 v, uint256 mask) internal pure {
        assembly {
            let p := add(add(k, 32), at)
            let w := mload(p)
            let s := shl(4, fld)
            mstore(p, or(and(w, not(shl(s, mask))), shl(s, v)))
        }
    }

    function test_lengths_and_malformed_keys() public {
        for (uint256 l = 0; l < 2; l++) {
            (bytes memory pk, bytes memory m, bytes memory sig) = _vec(l, 2);
            bytes memory k = wire[l].setKey(pk);
            bytes memory kp = stored[l].setKey(pk);
            assertFalse(_ok(wire[l], k, m, bytes.concat(sig, hex"00")));
            assertFalse(_ok(stored[l], bytes.concat(kp, hex"00"), m, sig));
            assertFalse(_ok(wire[l], "", m, sig));
            assertFalse(_ok(stored[l], "", m, sig));
            assertFalse(_ok(stored[l], abi.encodePacked(address(0xdead)), m, sig));
            bytes memory bad = bytes.concat(pk);
            bad[0] ^= 0x01;
            vm.expectRevert();
            wire[l].setKey(bad);
            vm.expectRevert();
            stored[l].setKey(bad);
            bad = bytes.concat(pk);
            bad[1] = 0xff;
            bad[2] = 0xff;
            vm.expectRevert();
            stored[l].setKey(bad);
        }
        vm.expectRevert();
        new ZKNOX_falcon512_shake4x(single);
    }
}
