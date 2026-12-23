// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {ZKNOX_falcon1024_verity} from "../src/ZKNOX_falcon1024_verity.sol";
import "../src/ZKNOX_falcon1024_verity_kernels.sol";
import {ZKNOX_falcon1024} from "../src/ZKNOX_falcon1024.sol";
import {falcon1024_norm} from "../src/ZKNOX_falcon1024_core.sol";

/// Falcon-1024 on the generated kernels: the 100 NIST round-3 KAT vectors and the exact
/// squared norms of test/falcon1024_vectors.json, the same norm and the same decision as
/// ZKNOX_falcon1024 on random and saturated inputs and on every message length class,
/// tampering, range and length checks, bindings, sizes, behaviour under a gas limit.
contract Falcon1024VerityTest is Test {
    uint256 constant Q = 12289;
    uint256 constant BOUND = 70265242;
    ZKNOX_falcon1024_verity verity;
    ZKNOX_falcon1024 falcon1024;
    address h2p;
    address helper;
    bytes forwardRuntime;
    bytes inverseRuntime;
    string json;

    function _runtime(string memory path) internal returns (bytes memory) {
        string[] memory cmds = new string[](2);
        cmds[0] = "cat";
        cmds[1] = path;
        return vm.ffi(cmds);
    }

    function _deploy(string memory path) internal returns (address a) {
        bytes memory runtime = _runtime(path);
        bytes memory initCode = abi.encodePacked(hex"61", uint16(runtime.length), hex"8061000b5f395ff3", runtime);
        assembly {
            a := create(0, add(initCode, 32), mload(initCode))
        }
        require(a != address(0), "CREATE failed");
    }

    function setUp() public {
        h2p = _deploy("test/h2p1024.hex");
        forwardRuntime = _runtime("verity/generated/forward1024.hex");
        inverseRuntime = _runtime("verity/generated/inverse1024.hex");
        verity = new ZKNOX_falcon1024_verity(h2p, forwardRuntime, inverseRuntime);
        helper = _deploy("test/f1600_zknox.hex");
        falcon1024 = new ZKNOX_falcon1024(helper);
        json = vm.readFile("test/falcon1024_vectors.json");
    }

    struct Vec {
        bytes msg;
        bytes salt;
        uint256[] s2;
        uint256[] ntth;
        uint256 norm;
    }

    function _vec(string memory kind, uint256 k) internal view returns (Vec memory v) {
        string memory p = string.concat(".", kind, "[", vm.toString(k), "]");
        v.msg = vm.parseJsonBytes(json, string.concat(p, ".msg"));
        v.salt = vm.parseJsonBytes(json, string.concat(p, ".salt"));
        v.s2 = vm.parseJsonUintArray(json, string.concat(p, ".s2"));
        v.ntth = vm.parseJsonUintArray(json, string.concat(p, ".ntth"));
        v.norm = vm.parseJsonUint(json, string.concat(p, ".norm"));
    }

    function _random(uint256 seed) internal pure returns (uint256[] memory c) {
        c = new uint256[](64);
        for (uint256 i = 0; i < 64; i++) {
            uint256 w;
            for (uint256 j = 0; j < 16; j++) {
                w |= (uint256(keccak256(abi.encodePacked(seed, i, j))) % Q) << (16 * j);
            }
            c[i] = w;
        }
    }

    function _constant(uint256 even, uint256 odd) internal pure returns (uint256[] memory c) {
        c = new uint256[](64);
        uint256 w;
        for (uint256 j = 0; j < 16; j++) {
            w |= ((j & 1) == 0 ? even : odd) << (16 * j);
        }
        for (uint256 i = 0; i < 64; i++) {
            c[i] = w;
        }
    }

    function _copy(uint256[] memory a) internal pure returns (uint256[] memory c) {
        c = new uint256[](a.length);
        for (uint256 i = 0; i < a.length; i++) {
            c[i] = a[i];
        }
    }

    /// @dev the range flags and the norm that the contract compares, through the same three calls
    function _norm(bytes memory m, bytes memory salt, uint256[] memory s2, uint256[] memory ntth)
        internal
        view
        returns (uint256 flags, uint256 norm)
    {
        (bool ok, bytes memory stream) = h2p.staticcall(abi.encodePacked(salt, m));
        require(ok && stream.length == 2048, "hash-to-point kernel");
        bytes memory fwd;
        (ok, fwd) = verity.forwardKernel().staticcall(abi.encodePacked(s2));
        require(ok && fwd.length == 4160, "forward kernel");
        uint256 n2;
        assembly ("memory-safe") {
            flags := mload(add(fwd, 4128))
            n2 := mload(add(fwd, 4160))
            mstore(fwd, 4096)
        }
        bytes memory out;
        (ok, out) = verity.inverseKernel().staticcall(abi.encodePacked(fwd, ntth, stream));
        require(ok && out.length == 64, "inverse kernel");
        (uint256 keyFlags, uint256 n1) = abi.decode(out, (uint256, uint256));
        flags |= keyFlags;
        // out of range, the two norms are arbitrary words
        unchecked {
            norm = n1 + n2;
        }
    }

    /// @dev the reference returns type(uint256).max when s2 or the key is out of range
    function _checkAgainstReference(bytes memory m, bytes memory salt, uint256[] memory s2, uint256[] memory ntth)
        internal
        view
    {
        uint256 expected = falcon1024_norm(salt, m, helper, s2, ntth);
        (uint256 flags, uint256 norm) = _norm(m, salt, s2, ntth);
        if (expected == type(uint256).max) {
            assertTrue(flags != 0, "range not flagged");
        } else {
            assertEq(flags, 0, "flagged in range");
            assertEq(norm, expected, "norm differs from ZKNOX_falcon1024");
        }
        bool accepted = verity.verify(m, salt, s2, ntth);
        assertEq(accepted, falcon1024.verify(m, salt, s2, ntth), "decision differs from ZKNOX_falcon1024");
        assertEq(accepted, expected <= BOUND);
    }

    // ---- vectors ---------------------------------------------------------------

    function test_verity1024_all_nist_kat() public view {
        for (uint256 k = 0; k < 100; k++) {
            Vec memory v = _vec("kat", k);
            (uint256 flags, uint256 norm) = _norm(v.msg, v.salt, v.s2, v.ntth);
            assertEq(flags, 0);
            assertEq(norm, v.norm, "norm");
            assertTrue(verity.verify(v.msg, v.salt, v.s2, v.ntth), vm.toString(k));
        }
    }

    function test_verity1024_random_norm_matches_model() public view {
        for (uint256 k = 0; k < 12; k++) {
            Vec memory v = _vec("random", k);
            (uint256 flags, uint256 norm) = _norm(v.msg, v.salt, v.s2, v.ntth);
            assertEq(flags, 0);
            assertEq(norm, v.norm, vm.toString(k));
            assertEq(verity.verify(v.msg, v.salt, v.s2, v.ntth), v.norm <= BOUND);
        }
    }

    // ---- against ZKNOX_falcon1024 ----------------------------------------------

    function testFuzz_verity1024_matches_reference(uint256 seed, bytes memory m) public view {
        bytes memory salt = abi.encodePacked(keccak256(abi.encode(seed)), bytes8(uint64(seed)));
        _checkAgainstReference(m, salt, _random(seed), _random(~seed));
    }

    /// every class of the absorption: fresh state with 7 or 13 lanes, last window, one
    /// to three blocks, the delimiter in the same byte as the final bit
    function test_verity1024_message_lengths() public view {
        uint16[22] memory lens =
            [0, 1, 15, 16, 17, 63, 64, 65, 94, 95, 96, 97, 135, 136, 231, 232, 233, 300, 367, 368, 369, 1000];
        Vec memory v = _vec("kat", 1);
        for (uint256 i = 0; i < lens.length; i++) {
            bytes memory m = new bytes(lens[i]);
            for (uint256 j = 0; j < m.length; j++) {
                m[j] = bytes1(uint8(j * 7 + lens[i]));
            }
            bytes memory salt = abi.encodePacked(keccak256(abi.encode(i)), bytes8(uint64(i)));
            _checkAgainstReference(m, salt, v.s2, v.ntth);
        }
    }

    /// the largest and smallest residues in every position, where the recoveries have
    /// the least margin
    function test_verity1024_saturated() public view {
        Vec memory v = _vec("kat", 2);
        uint256[] memory top = _constant(Q - 1, Q - 1);
        uint256[] memory zero = new uint256[](64);
        uint256[] memory mixed = _constant(Q - 1, 0);
        uint256[] memory half = _constant(6144, 6145);
        _checkAgainstReference(v.msg, v.salt, top, top);
        _checkAgainstReference(v.msg, v.salt, top, zero);
        _checkAgainstReference(v.msg, v.salt, zero, top);
        _checkAgainstReference(v.msg, v.salt, zero, zero);
        _checkAgainstReference(v.msg, v.salt, mixed, top);
        _checkAgainstReference(v.msg, v.salt, top, mixed);
        _checkAgainstReference(v.msg, v.salt, half, mixed);
        _checkAgainstReference(v.msg, v.salt, mixed, half);
        _checkAgainstReference(v.msg, v.salt, _constant(1, Q - 1), _constant(Q - 1, 1));
        _checkAgainstReference(v.msg, v.salt, v.s2, top);
        _checkAgainstReference(v.msg, v.salt, top, v.ntth);
    }

    // ---- rejections ------------------------------------------------------------

    function test_verity1024_tampered() public view {
        Vec memory v = _vec("kat", 7);
        assertTrue(verity.verify(v.msg, v.salt, v.s2, v.ntth));
        bytes memory m2 = abi.encodePacked(v.msg);
        m2[0] ^= 0x01;
        assertFalse(verity.verify(m2, v.salt, v.s2, v.ntth));
        bytes memory salt2 = abi.encodePacked(v.salt);
        salt2[39] ^= 0x01;
        assertFalse(verity.verify(v.msg, salt2, v.s2, v.ntth));
        uint256[] memory s2b = _copy(v.s2);
        s2b[40] ^= 1 << 80;
        assertFalse(verity.verify(v.msg, v.salt, s2b, v.ntth));
        uint256[] memory hb = _copy(v.ntth);
        hb[63] ^= 1 << 240;
        assertFalse(verity.verify(v.msg, v.salt, v.s2, hb));
        // another key's valid signature
        Vec memory w = _vec("kat", 8);
        assertFalse(verity.verify(v.msg, v.salt, v.s2, w.ntth));
    }

    /// one bit of one coefficient of s2: the norm moves, in the same way as the reference
    function testFuzz_verity1024_one_bit(uint256 word, uint256 bit) public view {
        Vec memory v = _vec("kat", 5);
        uint256[] memory s2b = _copy(v.s2);
        s2b[word % 64] ^= 1 << (bit % 256);
        _checkAgainstReference(v.msg, v.salt, s2b, v.ntth);
        uint256[] memory hb = _copy(v.ntth);
        hb[word % 64] ^= 1 << (bit % 256);
        _checkAgainstReference(v.msg, v.salt, v.s2, hb);
    }

    /// s2 fields >= q are rejected, even when congruent to a valid signature
    function test_verity1024_s2_out_of_range() public view {
        Vec memory v = _vec("kat", 3);
        uint8[4] memory words = [0, 5, 31, 63];
        uint8[4] memory fields = [0, 2, 9, 15];
        for (uint256 k = 0; k < 4; k++) {
            for (uint256 t = 0; t < 4; t++) {
                uint256[] memory s2b = _copy(v.s2);
                uint256 sh = 16 * uint256(fields[t]);
                uint256 f = (s2b[words[k]] >> sh) & 0xffff;
                // the congruent value when it fits, the extremes otherwise
                uint256 bad = [f + Q, Q, 0x8000, 0xffff][(k + t) % 4];
                s2b[words[k]] = (s2b[words[k]] & ~(uint256(0xffff) << sh)) | (bad << sh);
                assertFalse(verity.verify(v.msg, v.salt, s2b, v.ntth), "s2 field >= q accepted");
                (uint256 flags,) = _norm(v.msg, v.salt, s2b, v.ntth);
                assertTrue(flags != 0);
            }
        }
    }

    /// a key field >= q is rejected (the subring kernel needs the key canonical)
    function test_verity1024_key_out_of_range() public view {
        Vec memory v = _vec("kat", 3);
        assertTrue(verity.verify(v.msg, v.salt, v.s2, v.ntth));
        for (uint256 k = 0; k < 3; k++) {
            uint256[] memory bad = _copy(v.ntth);
            uint256 i0 = [uint256(0), 17, 63][k];
            uint256 f = [uint256(5), 0, 15][k];
            bad[i0] = (bad[i0] & ~(uint256(0xffff) << (16 * f))) | ([uint256(Q), Q + 1, 0xffff][k] << (16 * f));
            assertFalse(verity.verify(v.msg, v.salt, v.s2, bad), "key field >= q accepted");
            (uint256 flags,) = _norm(v.msg, v.salt, v.s2, bad);
            assertTrue(flags != 0);
        }
    }

    function testFuzz_verity1024_out_of_range(uint256 word, uint256 field, uint256 value, bool inKey) public view {
        Vec memory v = _vec("kat", 4);
        value = bound(value, Q, 0xffff);
        uint256 sh = 16 * (field % 16);
        uint256[] memory s2b = _copy(v.s2);
        uint256[] memory hb = _copy(v.ntth);
        if (inKey) {
            hb[word % 64] = (hb[word % 64] & ~(uint256(0xffff) << sh)) | (value << sh);
        } else {
            s2b[word % 64] = (s2b[word % 64] & ~(uint256(0xffff) << sh)) | (value << sh);
        }
        assertFalse(verity.verify(v.msg, v.salt, s2b, hb));
        (uint256 flags,) = _norm(v.msg, v.salt, s2b, hb);
        assertTrue(flags != 0);
    }

    function test_verity1024_length_checks() public {
        Vec memory v = _vec("kat", 0);
        vm.expectRevert(bytes("invalid salt length"));
        verity.verify(v.msg, abi.encodePacked(v.salt, bytes1(0)), v.s2, v.ntth);
        vm.expectRevert(bytes("invalid s2 length"));
        verity.verify(v.msg, v.salt, new uint256[](32), v.ntth);
        vm.expectRevert(bytes("invalid ntth length"));
        verity.verify(v.msg, v.salt, v.s2, new uint256[](63));
    }

    // ---- bindings and sizes ----------------------------------------------------

    function test_verity1024_bindings() public {
        vm.expectRevert(ZKNOX_falcon1024_verity.BadHelper.selector);
        new ZKNOX_falcon1024_verity(address(this), forwardRuntime, inverseRuntime);
        // the Keccak helper of ZKNOX_falcon1024 is not the hash-to-point kernel
        vm.expectRevert(ZKNOX_falcon1024_verity.BadHelper.selector);
        new ZKNOX_falcon1024_verity(helper, forwardRuntime, inverseRuntime);
        assertEq(h2p.codehash, H2P1024_CODEHASH);
        assertEq(h2p.codehash, verity.H2P_CODEHASH_PUBLIC());
        assertEq(verity.h2pKernel(), h2p);
        assertEq(verity.forwardKernel().codehash, FORWARD1024_CODEHASH);
        assertEq(verity.inverseKernel().codehash, INVERSE1024_CODEHASH);
        assertEq(keccak256(forwardRuntime), FORWARD1024_CODEHASH);
        assertEq(keccak256(inverseRuntime), INVERSE1024_CODEHASH);
    }

    /// the constructor only creates the two pinned runtimes
    function test_verity1024_rejects_other_kernels() public {
        vm.expectRevert(ZKNOX_falcon1024_verity.BadKernel.selector);
        new ZKNOX_falcon1024_verity(h2p, inverseRuntime, forwardRuntime);
        bytes memory altered = abi.encodePacked(forwardRuntime);
        altered[altered.length - 1] ^= 0x01;
        vm.expectRevert(ZKNOX_falcon1024_verity.BadKernel.selector);
        new ZKNOX_falcon1024_verity(h2p, altered, inverseRuntime);
        altered = abi.encodePacked(inverseRuntime);
        altered[1000] ^= 0x80;
        vm.expectRevert(ZKNOX_falcon1024_verity.BadKernel.selector);
        new ZKNOX_falcon1024_verity(h2p, forwardRuntime, altered);
        vm.expectRevert(ZKNOX_falcon1024_verity.BadKernel.selector);
        new ZKNOX_falcon1024_verity(h2p, abi.encodePacked(forwardRuntime, bytes1(0)), inverseRuntime);
    }

    /// EIP-170 for the three kernels and the contract, EIP-3860 for its creation
    function test_verity1024_sizes() public view {
        assertEq(h2p.code.length, H2P1024_SIZE);
        assertEq(verity.forwardKernel().code.length, FORWARD1024_SIZE);
        assertEq(verity.inverseKernel().code.length, INVERSE1024_SIZE);
        assertLe(H2P1024_SIZE, 24576);
        assertLe(FORWARD1024_SIZE, 24576);
        assertLe(INVERSE1024_SIZE, 24576);
        assertLe(address(verity).code.length, 24576);
        uint256 creation =
            type(ZKNOX_falcon1024_verity).creationCode.length + abi.encode(h2p, forwardRuntime, inverseRuntime).length;
        assertLe(creation, 49152);
        console.log("ZKNOX_falcon1024_verity runtime bytes:", address(verity).code.length);
        console.log("ZKNOX_falcon1024_verity creation bytes:", creation);
    }

    /// the kernels are stateless: the same input gives the same output in any order
    function test_verity1024_stateless() public view {
        Vec memory a = _vec("kat", 0);
        Vec memory b = _vec("random", 0);
        assertTrue(verity.verify(a.msg, a.salt, a.s2, a.ntth));
        assertEq(verity.verify(b.msg, b.salt, b.s2, b.ntth), b.norm <= BOUND);
        assertTrue(verity.verify(a.msg, a.salt, a.s2, a.ntth));
    }

    // ---- gas -------------------------------------------------------------------

    /// a kernel short of gas reverts the verification: a valid signature is never
    /// reported invalid because the caller capped the gas
    function test_verity1024_gas_limit_never_rejects() public view {
        Vec memory v = _vec("kat", 0);
        uint256 reverted;
        for (uint256 g = 20000; g <= 700000; g += 10000) {
            try verity.verify{gas: g}(v.msg, v.salt, v.s2, v.ntth) returns (bool ok) {
                assertTrue(ok, "valid signature rejected under a gas limit");
            } catch {
                reverted++;
            }
        }
        assertGt(reverted, 0);
    }

    function test_gas_verity1024() public view {
        uint256 total;
        uint256 maxg;
        uint256 totalRef;
        for (uint256 k = 0; k < 10; k++) {
            Vec memory v = _vec("kat", k);
            uint256 g = gasleft();
            bool ok = verity.verify(v.msg, v.salt, v.s2, v.ntth);
            g -= gasleft();
            assertTrue(ok);
            total += g;
            if (g > maxg) maxg = g;
            if (k == 0) console.log("Falcon-1024 Verity verify (KAT 0):", g);
            g = gasleft();
            ok = falcon1024.verify(v.msg, v.salt, v.s2, v.ntth);
            g -= gasleft();
            assertTrue(ok);
            totalRef += g;
        }
        console.log("Falcon-1024 Verity verify (mean KAT 0..9):", total / 10);
        console.log("Falcon-1024 Verity verify (max KAT 0..9):", maxg);
        console.log("ZKNOX_falcon1024 verify (mean KAT 0..9):", totalRef / 10);
    }
}
