// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {
    MessageHashUtils
} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/**
 * @title CredentialVerifier
 * @notice Library for verifying investor credentials (e.g., accredited status).
 * @dev Based on On-Chain Layer: Credential Verification logic using ECDSA.
 */
library CredentialVerifier {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    /**
     * @notice Verifies an ECDSA signature credential.
     * @param proof The signature bytes (r, s, v).
     * @param expectedSigner The address allowed to issue credentials (issuer).
     * @param messageHash The hash of the message that was signed (e.g., hash(investorAddress)).
     * @return bool True if the signature is valid and from the expected signer.
     */
    function verifyCredential(
        bytes calldata proof,
        address expectedSigner,
        bytes32 messageHash
    ) internal pure returns (bool) {
        // Recover signer from the signed message hash (prefixed with Ethereum Signed Message)
        (address recoveredSigner, ECDSA.RecoverError error, ) = messageHash
            .toEthSignedMessageHash()
            .tryRecover(proof);

        if (error != ECDSA.RecoverError.NoError) {
            return false;
        }

        return recoveredSigner == expectedSigner;
    }
}
