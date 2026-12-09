// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import "../src/ZKNOX_falcon_utils.sol";
import "../src/ZKNOX_NTT_falcon.sol";
import "../src/ZKNOX_falcon_core.sol";
import "../src/ZKNOX_falcon_core_evm.sol";
import "../src/ZKNOX_HashToPoint.sol";
import "../src/ZKNOX_ethfalcon.sol";
import "../src/ZKNOX_falcon.sol";

contract FalconCoreEvmTest is Test {
    address coreHelper;
    ZKNOX_ethfalcon ethfalcon;
    ZKNOX_falcon falcon;

    function setUp() public {
        coreHelper = deployFalconCore512();
        ethfalcon = new ZKNOX_ethfalcon();
        falcon = new ZKNOX_falcon();
    }

    function _setCoeff(uint256[] memory a, uint256 word, uint256 lane, uint256 value) internal pure {
        uint256 shift = lane * 16;
        a[word] = (a[word] & ~(uint256(0xffff) << shift)) | (value << shift);
    }

    function _setCoeffFixed(uint256[32] memory a, uint256 word, uint256 lane, uint256 value) internal pure {
        uint256 shift = lane * 16;
        a[word] = (a[word] & ~(uint256(0xffff) << shift)) | (value << shift);
    }

    function _toDyn(uint256[32] memory a) internal pure returns (uint256[] memory b) {
        b = new uint256[](32);
        for (uint256 i = 0; i < 32; i++) {
            b[i] = a[i];
        }
    }

    function _pack32(uint256[32] memory a) internal pure returns (uint256[] memory b) {
        return _toDyn(a);
    }

    function _rawCoreCall(address helper, uint256[] memory s2, uint256[] memory ntth, uint256[32] memory ch)
        internal
        view
        returns (bool ok, bool res, uint256 frameGas)
    {
        uint256 out;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(0x40, add(ptr, 0xc20))
            mstore(ptr, shl(224, 0xce975f03))
            mcopy(add(ptr, 4), add(s2, 32), 1024)
            mcopy(add(ptr, 1028), add(ntth, 32), 1024)
            mcopy(add(ptr, 2052), ch, 1024)
            let g0 := gas()
            ok := staticcall(gas(), helper, ptr, 0xc04, 0, 32)
            frameGas := sub(g0, gas())
            ok := and(ok, eq(returndatasize(), 32))
            out := mload(0)
        }
        res = out != 0;
    }

    function _canonicalPoly(uint256 seed, uint256 tag) internal pure returns (uint256[] memory c) {
        c = new uint256[](32);
        for (uint256 w = 0; w < 32; w++) {
            uint256 r = uint256(keccak256(abi.encode(seed, tag, w)));
            uint256 acc;
            for (uint256 j = 0; j < 16; j++) {
                uint256 coeff = ((r >> (j * 16)) & 0xffff) % q;
                acc |= coeff << (j * 16);
            }
            c[w] = acc;
        }
    }

    function _smallS2(uint256 seed, uint256 amp) internal pure returns (uint256[] memory s2) {
        s2 = new uint256[](32);
        for (uint256 w = 0; w < 32; w++) {
            uint256 r = uint256(keccak256(abi.encode(seed, "s2", w)));
            uint256 acc;
            for (uint256 j = 0; j < 16; j++) {
                uint256 v = (r >> (j * 16)) & 0xffff;
                uint256 mag = v % (amp + 1);
                uint256 coeff = ((v >> 15) & 1) == 1 && mag != 0 ? q - mag : mag;
                acc |= coeff << (j * 16);
            }
            s2[w] = acc;
        }
    }

    function _computeS1(uint256[] memory s2, uint256[] memory ntth) internal pure returns (uint256[] memory) {
        return _ZKNOX_NTTINV_vectorized(
            _ZKNOX_VECMULMOD(_ZKNOX_NTTFW_vectorized(_ZKNOX_NTT_Expand(s2)), _ZKNOX_NTT_Expand(ntth))
        );
    }

    function test_deployedRuntimeSizeAndCodehash() public view {
        assertEq(coreHelper.code.length, 4039, "unexpected FalconCore512 runtime length");
        assertLt(coreHelper.code.length, 24576, "runtime exceeds EIP-170");
        assertEq(coreHelper.codehash, FALCON_CORE_512_CODEHASH, "codehash mismatch");

        address efCore = ethfalcon.falconCoreHelper();
        address fCore = falcon.falconCoreHelper();
        assertEq(efCore.code.length, 4039);
        assertEq(fCore.code.length, 4039);
        assertEq(efCore.codehash, FALCON_CORE_512_CODEHASH);
        assertEq(fCore.codehash, FALCON_CORE_512_CODEHASH);
    }

    function test_tamperedHelperReverts() public {
        uint256[] memory zero = new uint256[](32);
        uint256[32] memory ch;

        vm.expectRevert(BadFalconCoreHelper.selector);
        this.callCoreExternal(address(this), zero, zero, ch);

        vm.expectRevert(BadFalconCoreHelper.selector);
        this.callCoreExternal(address(0xdead), zero, zero, ch);
    }

    function callCoreExternal(address helper, uint256[] memory s2, uint256[] memory ntth, uint256[32] memory ch)
        external
        view
        returns (bool)
    {
        return falcon_core_evm(helper, s2, ntth, ch);
    }

    function test_outOfRangeChReverts() public view {
        uint256[] memory s2 = new uint256[](32);
        uint256[] memory ntth = new uint256[](32);
        uint256[32] memory ch;

        _setCoeffFixed(ch, 0, 0, q);
        (bool ok0,,) = _rawCoreCall(coreHelper, s2, ntth, ch);
        assertFalse(ok0, "ch[0] == q must revert");

        ch[0] = 0;
        _setCoeffFixed(ch, 15, 7, q + 1);
        (bool ok1,,) = _rawCoreCall(coreHelper, s2, ntth, ch);
        assertFalse(ok1, "ch[247] == q+1 must revert");

        ch[15] = 0;
        _setCoeffFixed(ch, 31, 15, 0xffff);
        (bool ok2,,) = _rawCoreCall(coreHelper, s2, ntth, ch);
        assertFalse(ok2, "ch[511] == 0xffff must revert");
    }

    function test_hashToPointCompactParity() public pure {
        bytes memory salt =
            "\xf0\x47\x7d\xe0\x55\xa8\x1a\x9e\xda\x57\xa4\xa2\xcf\xb0\xc8\x39\x29\xd3\x10\x91\x2f\x72\x9e\xc6\xcf\xa3\x6c\x6a\xc6\xa7\x58\x37\x14\x30\x45\xd7\x91\xcc\x85\xef";
        bytes memory msg0 = "Practical security on the chain.";
        bytes memory msg1 = "";

        uint256[] memory expectedEvm0 = _ZKNOX_NTT_Compact(hashToPointEVM(salt, msg0));
        uint256[32] memory compactEvm0 = hashToPointEVMCompact(salt, msg0);
        for (uint256 i = 0; i < 32; i++) {
            assertEq(compactEvm0[i], expectedEvm0[i], "EVM compact mismatch msg0");
        }

        uint256[] memory expectedEvm1 = _ZKNOX_NTT_Compact(hashToPointEVM(salt, msg1));
        uint256[32] memory compactEvm1 = hashToPointEVMCompact(salt, msg1);
        for (uint256 i = 0; i < 32; i++) {
            assertEq(compactEvm1[i], expectedEvm1[i], "EVM compact mismatch msg1");
        }

        uint256[] memory expectedNist0 = _ZKNOX_NTT_Compact(hashToPointNIST(salt, msg0));
        uint256[32] memory compactNist0 = hashToPointNISTCompact(salt, msg0);
        for (uint256 i = 0; i < 32; i++) {
            assertEq(compactNist0[i], expectedNist0[i], "NIST compact mismatch msg0");
        }
    }

    function testFuzz_hashToPointEVMCompactParity(bytes32 saltA, bytes8 saltB, bytes memory msgHash) public pure {
        bytes memory salt = abi.encodePacked(saltA, saltB);
        uint256[] memory expected = _ZKNOX_NTT_Compact(hashToPointEVM(salt, msgHash));
        uint256[32] memory got = hashToPointEVMCompact(salt, msgHash);
        for (uint256 i = 0; i < 32; i++) {
            assertEq(got[i], expected[i]);
        }
    }

    function testFuzz_hashToPointNISTCompactParity(bytes32 saltA, bytes8 saltB, bytes32 digest) public pure {
        bytes memory salt = abi.encodePacked(saltA, saltB);
        bytes memory msgHash = abi.encodePacked(digest);
        uint256[] memory expected = _ZKNOX_NTT_Compact(hashToPointNIST(salt, msgHash));
        uint256[32] memory got = hashToPointNISTCompact(salt, msgHash);
        for (uint256 i = 0; i < 32; i++) {
            assertEq(got[i], expected[i]);
        }
    }

    function test_differentialBoundariesAgainstMainFalconCore() public view {
        uint256[] memory ntthZero = new uint256[](32);
        uint256[] memory s2Bound = new uint256[](32);
        uint256[32] memory chBound;

        // 512 * 182^2 + 4132^2 + 42^2 + 7^2 + 1^2 == 34,034,726 == sigBound
        _setCoeff(s2Bound, 0, 0, 4132);
        _setCoeff(s2Bound, 0, 1, 42);
        _setCoeff(s2Bound, 0, 2, 7);
        _setCoeff(s2Bound, 0, 3, 1);
        for (uint256 w = 0; w < 32; w++) {
            uint256 acc;
            for (uint256 j = 0; j < 16; j++) {
                acc |= uint256(182) << (j * 16);
            }
            chBound[w] = acc;
        }
        uint256[] memory hashedBound = _ZKNOX_NTT_Expand(_toDyn(chBound));
        assertTrue(falcon_core(s2Bound, ntthZero, hashedBound));
        assertTrue(falcon_core_evm(coreHelper, s2Bound, ntthZero, chBound));

        // sigBound + 1 -> false on both
        _setCoeff(s2Bound, 0, 4, 1);
        assertFalse(falcon_core(s2Bound, ntthZero, hashedBound));
        assertFalse(falcon_core_evm(coreHelper, s2Bound, ntthZero, chBound));

        // out-of-range s2 -> false on both (no revert)
        uint256[] memory s2Bad = new uint256[](32);
        _setCoeff(s2Bad, 16, 15, q);
        uint256[32] memory chZero;
        uint256[] memory hashedZero = new uint256[](512);
        assertFalse(falcon_core(s2Bad, ntthZero, hashedZero));
        assertFalse(falcon_core_evm(coreHelper, s2Bad, ntthZero, chZero));

        _setCoeff(s2Bad, 31, 15, 0xffff);
        assertFalse(falcon_core(s2Bad, ntthZero, hashedZero));
        assertFalse(falcon_core_evm(coreHelper, s2Bad, ntthZero, chZero));

        // out-of-range ntth -> false on both (no revert)
        uint256[] memory ntthBad = new uint256[](32);
        _setCoeff(ntthBad, 0, 0, q);
        assertFalse(falcon_core(new uint256[](32), ntthBad, hashedZero));
        assertFalse(falcon_core_evm(coreHelper, new uint256[](32), ntthBad, chZero));

        // wrong dynamic lengths -> false on both
        assertFalse(falcon_core_evm(coreHelper, new uint256[](31), ntthZero, chZero));
        assertFalse(falcon_core_evm(coreHelper, new uint256[](32), new uint256[](31), chZero));
        assertFalse(falcon_core_evm(coreHelper, new uint256[](32), ntthZero, new uint256[](511)));
    }

    function testFuzz_differentialAgainstMainFalconCore(uint256 seed, uint8 mode) public view {
        uint256 m = mode % 5;
        uint256[] memory s2;
        uint256[] memory ntth = _canonicalPoly(seed, 1);
        uint256[32] memory ch;

        if (m == 0) {
            // Genuine accepting / near-accepting signature with small centered s2 and small (ch - s1)
            s2 = _smallS2(seed, 25);
            uint256[] memory s1 = _computeS1(s2, ntth);
            for (uint256 w = 0; w < 32; w++) {
                uint256 r = uint256(keccak256(abi.encode(seed, "delta", w)));
                uint256 acc;
                for (uint256 j = 0; j < 16; j++) {
                    uint256 idx = (w << 4) + j;
                    uint256 d = ((r >> (j * 16)) & 0x1f); // small centered delta
                    uint256 c = (s1[idx] + d + q - 15) % q;
                    acc |= c << (j * 16);
                }
                ch[w] = acc;
            }
        } else if (m == 1) {
            // Arbitrary canonical polynomials (high-norm reject path)
            s2 = _canonicalPoly(seed, 2);
            uint256[] memory chDyn = _canonicalPoly(seed, 3);
            for (uint256 w = 0; w < 32; w++) {
                ch[w] = chDyn[w];
            }
        } else if (m == 2) {
            // Out-of-range s2 lane >= q
            s2 = _smallS2(seed, 15);
            uint256 idx = uint256(keccak256(abi.encode(seed, "badS2"))) % 512;
            uint256 badVal = q + (uint256(keccak256(abi.encode(seed, "badVal"))) % (0x10000 - q));
            _setCoeff(s2, idx >> 4, idx & 15, badVal);
            uint256[] memory chDyn = _canonicalPoly(seed, 4);
            for (uint256 w = 0; w < 32; w++) {
                ch[w] = chDyn[w];
            }
        } else if (m == 3) {
            // Out-of-range ntth lane >= q
            s2 = _smallS2(seed, 15);
            uint256 idx = uint256(keccak256(abi.encode(seed, "badNtth"))) % 512;
            uint256 badVal = q + (uint256(keccak256(abi.encode(seed, "badVal2"))) % (0x10000 - q));
            _setCoeff(ntth, idx >> 4, idx & 15, badVal);
            uint256[] memory chDyn = _canonicalPoly(seed, 5);
            for (uint256 w = 0; w < 32; w++) {
                ch[w] = chDyn[w];
            }
        } else {
            // Boundary around sigBound with s1 = 0 (ntth = 0)
            ntth = new uint256[](32);
            s2 = new uint256[](32);
            _setCoeff(s2, 0, 0, 4132);
            _setCoeff(s2, 0, 1, 42);
            _setCoeff(s2, 0, 2, 7);
            _setCoeff(s2, 0, 3, (seed & 1) == 0 ? 1 : 2);
            for (uint256 w = 0; w < 32; w++) {
                uint256 acc;
                for (uint256 j = 0; j < 16; j++) {
                    acc |= uint256(182) << (j * 16);
                }
                ch[w] = acc;
            }
        }

        uint256[] memory hashed = _ZKNOX_NTT_Expand(_toDyn(ch));
        bool expected = falcon_core(s2, ntth, hashed);
        bool actual = falcon_core_evm(coreHelper, s2, ntth, ch);
        assertEq(actual, expected, "differential mismatch against main falcon_core");
    }

    function test_exactCoreFrameGas() public view {
        uint256[] memory s2 = _smallS2(42, 12);
        uint256[] memory ntth = _canonicalPoly(42, 1);
        uint256[] memory s1 = _computeS1(s2, ntth);
        uint256[32] memory ch;
        for (uint256 w = 0; w < 32; w++) {
            uint256 acc;
            for (uint256 j = 0; j < 16; j++) {
                acc |= s1[(w << 4) + j] << (j * 16);
            }
            ch[w] = acc;
        }
        (bool okCold, bool resCold, uint256 coldGas) = _rawCoreCall(coreHelper, s2, ntth, ch);
        assertTrue(okCold && resCold, "valid cold core call failed");
        (bool okWarm, bool resWarm, uint256 warmGas) = _rawCoreCall(coreHelper, s2, ntth, ch);
        assertTrue(okWarm && resWarm, "valid warm core call failed");
        console.log("FalconCore512 staticcall cold gas:", coldGas);
        console.log("FalconCore512 staticcall warm gas:", warmGas);
    }
}
