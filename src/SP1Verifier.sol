// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ISP1Verifier} from "./ISP1Verifier.sol";

/**
 * @title SP1Verifier
 * @notice Mock implementation of ISP1Verifier for testing purposes.
 * @dev Based on Off-Chain Layer: Mock Verifier for testing on Mantle L2.
 */
contract SP1Verifier is ISP1Verifier {
    bool public shouldVerify = true;

    /**
     * @notice Verifies a zk-proof from SP1.
     * @param proof The zero-knowledge proof bytes.
     * @param publicInputs The public inputs verified by the proof.
     * @return bool True if the proof is valid.
     */
    function verifyProof(
        bytes calldata proof,
        bytes calldata publicInputs
    ) external view override returns (bool) {
        // In a real verifier, this would check specific zk-proof validity.
        // For testing/mocking, we return the configurable state.
        return shouldVerify;
    }

    /**
     * @notice Helper to toggle verification result for testing failure modes.
     * @param _shouldVerify The new verification status.
     */
    function setVerify(bool _shouldVerify) external {
        shouldVerify = _shouldVerify;
    }
}
