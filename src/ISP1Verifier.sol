// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title ISP1Verifier
 * @notice Interface for the Succinct SP1 zkVM verifier.
 * @dev Based on On-Chain Layer: Interface for SP1 Verifier.
 */
interface ISP1Verifier {
    /**
     * @notice Verifies a zk-proof from SP1.
     * @param proof The zero-knowledge proof bytes.
     * @param publicInputs The public inputs verified by the proof.
     * @return bool True if the proof is valid.
     */
    function verifyProof(
        bytes calldata proof,
        bytes calldata publicInputs
    ) external view returns (bool);
}
