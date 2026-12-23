// SPDX-License-Identifier: MIT
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// FILE: ZKNOX_falcon1024_verity.sol
// Falcon-1024 verifier (NIST round 3 conventions: SHAKE256(salt || message),
// 40-byte salt, beta^2 = 70265242) on three stateless kernels. Same interface,
// same key format and same decisions as ZKNOX_falcon1024.
pragma solidity ^0.8.25;

import "./ZKNOX_falcon1024_verity_kernels.sol";

/**
 * @title Falcon-1024 verifier on generated kernels
 * @notice The Solidity part only checks the lengths, lays out one 8,192-byte
 *         frame and compares the norm. The arithmetic runs in three programs
 *         without storage and without external call:
 *
 *         - the hash-to-point kernel (test/h2p1024.hex, pythonref/gen_h2p1024.py):
 *           SHAKE256 of salt || message on the packed Keccak-f[1600] core of
 *           ZKNoxHQ/ETHDILITHIUM (mldsa-verity, V20), rejection sampling of the
 *           1,024 candidates, returned on 16 bits each;
 *         - the forward kernel (verity/generated/forward1024.hex): range and
 *           squared norm of s2, six NTT layers;
 *         - the inverse kernel (verity/generated/inverse1024.hex): range of the
 *           key, seventh layer and products modulo X^8 - zeta, inverse NTT,
 *           squared norm of hashed - s1.
 *
 *         The two arithmetic kernels are emitted by verity/Emit1024.lean, which
 *         bounds every modular recovery before emitting it, and are checked
 *         against the Verity word functions of verity/Words1024.lean
 *         (verity/README.md, DECISIONS.md). The constructor creates them from
 *         the bytes it is given and checks their code hashes; the hash-to-point
 *         kernel is deployed beforehand and bound by its code hash.
 */
contract ZKNOX_falcon1024_verity {
    /// @dev floor(beta^2) for n = 1024 (Falcon round 3, Table 3.3)
    uint256 private constant SIG_BOUND = 70265242;

    /// @notice the bound hash-to-point kernel
    address public immutable h2pKernel;
    /// @notice the kernel created for the forward transform of s2
    address public immutable forwardKernel;
    /// @notice the kernel created for the product, the inverse transform and the norm
    address public immutable inverseKernel;

    error BadHelper();
    error BadKernel();
    error KernelCreationFailed();
    error KernelCallFailed();

    /**
     * @param h2p the deployed hash-to-point kernel (runtime of test/h2p1024.hex)
     * @param forward runtime of the forward kernel (verity/generated/forward1024.hex)
     * @param inverse runtime of the inverse kernel (verity/generated/inverse1024.hex)
     * @dev The two runtimes come as arguments, checked against their pinned hashes:
     *      as literals of this source they would be stored word by word and the
     *      creation code would exceed the 49,152 bytes of EIP-3860.
     */
    constructor(address h2p, bytes memory forward, bytes memory inverse) {
        if (h2p.codehash != H2P1024_CODEHASH) revert BadHelper();
        if (forward.length != FORWARD1024_SIZE || inverse.length != INVERSE1024_SIZE) revert BadKernel();
        h2pKernel = h2p;
        forwardKernel = _create(forward, FORWARD1024_CODEHASH);
        inverseKernel = _create(inverse, INVERSE1024_CODEHASH);
    }

    function H2P_CODEHASH_PUBLIC() external pure returns (bytes32) {
        return H2P1024_CODEHASH;
    }

    /// @dev A ten-byte initializer in the length word returns the runtime that follows:
    /// PUSH2 length, DUP1, PUSH1 10, PUSH0, CODECOPY, PUSH0, RETURN (as _createKernel65 of
    /// ZKNoxHQ/ETHDILITHIUM). The hash of the deployed code is the check of the bytes.
    function _create(bytes memory code, bytes32 expected) private returns (address target) {
        uint256 size = code.length;
        assembly ("memory-safe") {
            mstore(code, or(0x61000080600a5f395ff3, shl(56, size)))
            target := create(0, add(code, 22), add(size, 10))
            mstore(code, size)
        }
        if (target == address(0)) revert KernelCreationFailed();
        if (target.codehash != expected) revert BadKernel();
    }

    /**
     * @notice Accepts iff s2 and the key are in range and
     *         ||s2||^2 + ||hashed - s2 * h||^2 <= 70265242.
     * @dev A kernel call that fails (out of gas under the 63/64 rule is the only
     *      cause: the kernels never revert) reverts here. A valid signature is
     *      never reported invalid for lack of gas.
     * @param h the signed message (hash-to-point input after the salt)
     * @param salt 40-byte signature salt
     * @param s2 compacted s2 mod q, 64 words of sixteen 16-bit coefficients
     * @param ntth public key in the subring form of the seven aligned NTT layers
     *        (falconProduct1024), 64 words
     */
    function verify(bytes calldata h, bytes calldata salt, uint256[] calldata s2, uint256[] calldata ntth)
        external
        view
        returns (bool result)
    {
        // Re-assert the binding by content, as ZKNOX_falcon1024 does for its helper.
        address h2p = h2pKernel;
        if (h2p.codehash != H2P1024_CODEHASH) revert BadHelper();

        if (salt.length != 40) revert("invalid salt length");
        if (s2.length != 64) revert("invalid s2 length");
        if (ntth.length != 64) revert("invalid ntth length");

        address forward = forwardKernel;
        address inverse = inverseKernel;
        uint32 errKernelCallFailed = uint32(KernelCallFailed.selector);
        assembly ("memory-safe") {
            // Frame of the inverse kernel at the free pointer, never allocated:
            //   [0, 4096)     the 128 words of the forward kernel
            //   [4096, 6144)  the key
            //   [6144, 8192)  the hashed point
            // The hashed string is assembled after the frame.
            let frame := mload(0x40)
            let input := add(frame, 8192)
            calldatacopy(input, salt.offset, 40)
            calldatacopy(add(input, 40), h.offset, h.length)
            let ok := staticcall(gas(), h2p, input, add(h.length, 40), add(frame, 6144), 2048)
            ok := and(ok, eq(returndatasize(), 2048))

            // The forward kernel returns its 128 words, then the range flag and the norm of s2.
            calldatacopy(frame, s2.offset, 2048)
            ok := and(staticcall(gas(), forward, frame, 2048, frame, 4160), ok)
            ok := and(ok, eq(returndatasize(), 4160))
            let flags := mload(add(frame, 4096))
            let norm := mload(add(frame, 4128))

            calldatacopy(add(frame, 4096), ntth.offset, 2048)
            ok := and(staticcall(gas(), inverse, frame, 8192, frame, 64), ok)
            ok := and(ok, eq(returndatasize(), 64))
            if iszero(ok) {
                mstore(0, errKernelCallFailed)
                revert(28, 4)
            }
            flags := or(flags, mload(frame))
            norm := add(norm, mload(add(frame, 32)))
            result := and(iszero(flags), iszero(gt(norm, SIG_BOUND)))
        }
    }
}
