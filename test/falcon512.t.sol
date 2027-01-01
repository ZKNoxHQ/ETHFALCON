// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {ZKNOX_falcon512} from "../src/ZKNOX_falcon512.sol";
import {ZKNOX_falcon512_shake4x} from "../src/ZKNOX_falcon512_shake4x.sol";
import {falcon_norm8} from "../src/ZKNOX_falcon_core8.sol";

contract Falcon512Test is Test {
    ZKNOX_falcon512 v;
    ZKNOX_falcon512_shake4x hinted;
    address h2p;
    address kernel;
    address single;
    string json;

    function _deploy(string memory path) internal returns (address a) {
        bytes memory runtime = vm.parseBytes(string.concat("0x", vm.readFile(path)));
        assertLe(runtime.length, 24576);
        a = address(uint160(uint256(keccak256(bytes(path)))));
        vm.etch(a, runtime);
    }

    function setUp() public {
        h2p = _deploy("test/h2p512.hex");
        kernel = _deploy("test/falcon512_kernel.hex");
        single = _deploy("test/f1600_zknox.hex");
        hinted = new ZKNOX_falcon512_shake4x(_deploy("test/f1600x4_falcon.hex"));
        v = new ZKNOX_falcon512(h2p, kernel);
        json = vm.readFile("test/falcon4x_vectors.json");
    }

    function _vec(uint256 i) internal view returns (bytes memory pk, bytes memory m, bytes memory sig) {
        string memory p = string.concat(".kat512[", vm.toString(i), "]");
        pk = vm.parseJsonBytes(json, string.concat(p, ".pk"));
        m = vm.parseJsonBytes(json, string.concat(p, ".msg"));
        sig = vm.parseJsonBytes(json, string.concat(p, ".sig"));
    }

    /// the signature of the hinted verifier without its hint
    function _cut(bytes memory sig) internal pure returns (bytes memory) {
        assembly { mstore(sig, 808) }
        return sig;
    }

    function _ok(bytes memory key, bytes memory m, bytes memory sig) internal view returns (bool) {
        bytes4 r = v.verify(key, m, sig);
        assertTrue(r == 0xffffffff || r == bytes4(keccak256("verify(bytes,bytes,bytes)")));
        return r != 0xffffffff;
    }

    /// the 100 NIST KAT; the key is the one of the hinted verifier; one bit of the message, of s2 or of
    /// the key changed is refused, a key field or an s2 field out of range too
    function test_kat() public view {
        for (uint256 i = 0; i < 100; i++) {
            (bytes memory pk, bytes memory m, bytes memory sig) = _vec(i);
            bytes memory k = v.setKey(pk);
            if (i == 0) assertEq(k, hinted.setKey(pk));
            _cut(sig);
            assertTrue(_ok(k, m, sig), "accept");
            m[i % m.length] ^= 0x01;
            assertFalse(_ok(k, m, sig), "message");
            m[i % m.length] ^= 0x01;
            uint256 at = 40 + (i * 77) % 768;
            sig[at] ^= 0x40;
            assertFalse(_ok(k, m, sig), "s2");
            sig[at] ^= 0x40;
            at = (i * 91) % 896;
            k[at] ^= 0x10;
            assertFalse(_ok(k, m, sig), "key");
            k[at] ^= 0x10;
            assertTrue(_ok(k, m, sig), "restored");
        }
    }

    /// both entries, and the 32-byte entry against the other
    function test_digest_entry() public view {
        (bytes memory pk, bytes memory m, bytes memory sig) = _vec(0);
        bytes memory k = v.setKey(pk);
        _cut(sig);
        bytes32 h = bytes32(m);
        assertEq(v.verify(k, h, sig), bytes4(0xffffffff));
        assertEq(v.verify(k, abi.encodePacked(h), sig), bytes4(0xffffffff));
    }

    function test_lengths() public view {
        (bytes memory pk, bytes memory m, bytes memory sig) = _vec(0);
        bytes memory k = v.setKey(pk);
        assertFalse(_ok(k, m, sig));
        _cut(sig);
        assertTrue(_ok(k, m, sig));
        assembly { mstore(sig, 807) }
        assertFalse(_ok(k, m, sig));
        assembly {
            mstore(sig, 808)
            mstore(k, 895)
        }
        assertFalse(_ok(k, m, sig));
    }

    function test_binding() public {
        vm.expectRevert(ZKNOX_falcon512.BadKernel.selector);
        new ZKNOX_falcon512(kernel, h2p);
        vm.expectRevert(ZKNOX_falcon512.BadKernel.selector);
        new ZKNOX_falcon512(h2p, address(0));
    }

    /// decisions of the arithmetic kernel against the norm of falcon_norm8, on vectors whose norm is
    /// moved around the bound by s2 and the point
    function testFuzz_kernel(uint256 seed, uint256 spread) public view {
        uint256[] memory key = new uint256[](32);
        uint256[] memory s2 = new uint256[](32);
        bytes memory wire = new bytes(768);
        spread = bound(spread, 1, 2047);
        for (uint256 i = 0; i < 512; i++) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            // a key that is zero leaves the norm of the point and of s2
            key[i / 16] |= (seed % 3 == 0 ? r % 12289 : (seed % 3 == 1 ? 12288 * (r & 1) : 0)) << (16 * (i % 16));
            uint256 y = 2048 + (r >> 128) % (2 * spread + 1) - spread;
            s2[i / 16] |= ((y + 12289 - 2048) % 12289) << (16 * (i % 16));
            uint256 w = i / 8;
            assembly {
                // chunk w: field j at bit 12 j of the big-endian integer
                let a := add(add(wire, 32), mul(w, 12))
                mstore(a, or(mload(a), shl(add(160, mul(12, and(i, 7))), y)))
            }
        }
        bytes memory salt = abi.encodePacked(keccak256(abi.encode(seed)), bytes8(0));
        bytes memory m = abi.encodePacked(seed);
        uint256 norm = falcon_norm8(salt, m, single, s2, key);
        (bool ok, bytes memory c) = h2p.staticcall(abi.encodePacked(salt, m));
        assertTrue(ok && c.length == 1024);
        // a point small enough to accept: the candidates are replaced by small ones
        (ok, c) = kernel.staticcall(abi.encodePacked(c, _pack(key), wire));
        assertTrue(ok && c.length == 32);
        assertEq(abi.decode(c, (uint256)), norm <= 34034726 ? 1 : 0);
    }

    function _pack(uint256[] memory key) internal pure returns (bytes memory out) {
        out = new bytes(896);
        for (uint256 g = 0; g < 4; g++) {
            uint256 last = key[8 * g + 7];
            for (uint256 i = 0; i < 7; i++) {
                uint256 w = key[8 * g + i]
                    | (((last >> (2 * i)) & 0x0003000300030003000300030003000300030003000300030003000300030003) << 14);
                assembly { mstore(add(add(out, 32), mul(32, add(mul(7, g), i))), w) }
            }
        }
    }

    /// The kernel on a zero key accepts exactly when |point|^2 + |s2|^2 <= bound: the norm is swept across
    /// the bound one unit at a time
    function test_bound() public view {
        bytes memory c = new bytes(1024);
        bytes memory wire = new bytes(768);
        for (uint256 i = 0; i < 64; i++) {
            assembly { mstore(add(add(wire, 32), mul(i, 12)), shl(160, 0x800800800800800800800800)) }
        }
        // 34034726 = 5833^2 + 106^2 + 30^2 + 8^2 + 7^2 + ...
        uint256 left = 34034726;
        for (uint256 i = 0; left > 0; i++) {
            uint256 x = 1;
            while ((x + 1) * (x + 1) <= left) x++;
            left -= x * x;
            c[2 * i] = bytes1(uint8(x >> 8));
            c[2 * i + 1] = bytes1(uint8(x));
        }
        bytes memory zero = new bytes(896);
        (bool ok, bytes memory r) = kernel.staticcall(abi.encodePacked(c, zero, wire));
        assertTrue(ok && abi.decode(r, (uint256)) == 1);
        c[1023] = 0x01; // one more unit
        (ok, r) = kernel.staticcall(abi.encodePacked(c, zero, wire));
        assertTrue(ok && abi.decode(r, (uint256)) == 0);
        c[1023] = 0x00;
        // a field of s2 that is 0 (-2048), a field of the key that is q
        assertEq(wire[766], bytes1(0x08));
        wire[766] = 0x00;
        (ok, r) = kernel.staticcall(abi.encodePacked(c, zero, wire));
        assertTrue(ok && abi.decode(r, (uint256)) == 0);
        wire[766] = 0x08;
        (ok, r) = kernel.staticcall(abi.encodePacked(c, zero, wire));
        assertTrue(ok && abi.decode(r, (uint256)) == 1);
        zero[895] = 0x01;
        zero[894] = 0x30;
        (ok, r) = kernel.staticcall(abi.encodePacked(c, zero, wire));
        assertTrue(ok && abi.decode(r, (uint256)) == 0);
    }

    function test_gas() public view {
        uint256 total;
        for (uint256 i = 0; i < 10; i++) {
            (bytes memory pk, bytes memory m, bytes memory sig) = _vec(i);
            bytes memory k = v.setKey(pk);
            _cut(sig);
            uint256 g = gasleft();
            v.verify(k, m, sig);
            g -= gasleft();
            total += g;
            if (i == 0) console.log("KAT 0", g);
        }
        console.log("mean of KAT 0 to 9", total / 10);
    }
}
