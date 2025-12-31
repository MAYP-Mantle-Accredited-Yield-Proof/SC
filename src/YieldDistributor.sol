// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {
    ReentrancyGuard
} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {
    MerkleProof
} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ISP1Verifier} from "./ISP1Verifier.sol";
import {CredentialVerifier} from "./CredentialVerifier.sol";

/**
 * @title YieldDistributor
 * @notice Distributes yield from Real World Assets (RWA) using zk-proofs (SP1) and Merkle Trees.
 * @dev Deployed on Mantle Network. Optimized for low gas.
 *      Based on On-Chain Layer: Function submitYieldProof & claimYield.
 */
contract YieldDistributor is Ownable, ReentrancyGuard {
    // =========================================================================
    // State Variables
    // =========================================================================

    /// @notice Root of the Merkle Tree for the current yield distribution period.
    bytes32 public currentMerkleRoot;

    /// @notice Unique ID for every distribution period to prevent cross-period claims.
    uint256 public currentDistributionId;

    /// @notice Total yield amount allocated for the current period.
    uint256 public totalYield;

    /// @notice Mapping to track used nullifiers to prevent double claims.
    /// @dev Nullifier is keccak256(abi.encodePacked(distributionId, msg.sender)).
    mapping(bytes32 => bool) public usedNullifiers;

    /// @notice Address valid to submit yield proofs (the off-chain issuer).
    address public issuer;

    /// @notice The ERC20 token used for yield distribution (e.g., USDC).
    IERC20 public immutable yieldToken;

    /// @notice The SP1 Verifier contract address.
    ISP1Verifier public immutable verifier;

    /// @notice The verification key for the specific SP1 program (optional, if needed for strict check).
    bytes32 public sp1ProgramVKey;

    // =========================================================================
    // Events
    // =========================================================================

    event YieldSubmitted(
        uint256 indexed distributionId,
        bytes32 merkleRoot,
        uint256 totalYield
    );
    event YieldClaimed(
        address indexed investor,
        uint256 amount,
        uint256 indexed distributionId
    );
    event IssuerUpdated(address indexed oldIssuer, address indexed newIssuer);
    event Sp1ProgramVKeyUpdated(bytes32 oldVKey, bytes32 newVKey);

    // =========================================================================
    // Errors
    // =========================================================================

    error Unauthorized();
    error InvalidProof();
    error AlreadyClaimed();
    error TransferFailed();
    error InvalidDistributionId();

    // =========================================================================
    // Modifiers
    // =========================================================================

    modifier onlyIssuer() {
        if (msg.sender != issuer) revert Unauthorized();
        _;
    }

    // =========================================================================
    // Constructor
    // =========================================================================

    /**
     * @notice Initializes the contract.
     * @param _issuer Address of the yield issuer.
     * @param _yieldToken Address of the ERC20 yield token.
     * @param _verifier Address of the SP1 Verifier contract.
     * @param _sp1ProgramVKey Verification key for the off-chain SP1 program.
     */
    constructor(
        address _issuer,
        address _yieldToken,
        address _verifier,
        bytes32 _sp1ProgramVKey
    ) Ownable(msg.sender) {
        require(_issuer != address(0), "Invalid issuer");
        require(_yieldToken != address(0), "Invalid token");
        require(_verifier != address(0), "Invalid verifier");

        issuer = _issuer;
        yieldToken = IERC20(_yieldToken);
        verifier = ISP1Verifier(_verifier);
        sp1ProgramVKey = _sp1ProgramVKey;
    }

    // =========================================================================
    // Main Functions
    // =========================================================================

    /**
     * @notice Submits a new yield distribution proof from the off-chain zkVM.
     * @dev Verifies that the off-chain computation (Revenue - Expenses) was correct and
     *      resulted in the new Merkle Root and Total Yield.
     * @param sp1Proof The SP1 zk-proof bytes.
     * @param newMerkleRoot The new Merkle Root used for claiming.
     * @param newTotalYield The total amount of yield to be distributed this period.
     * @param publicInputs The public inputs associated with the SP1 proof.
     */
    function submitYieldProof(
        bytes calldata sp1Proof,
        bytes32 newMerkleRoot,
        uint256 newTotalYield,
        bytes calldata publicInputs
    ) external onlyIssuer {
        // 1. Verify zk-proof using ISP1Verifier.
        // We decode publicInputs to confirm they match the proposed values.
        (bytes32 decodedRoot, uint256 decodedTotalYield) = abi.decode(
            publicInputs,
            (bytes32, uint256)
        );

        if (
            decodedRoot != newMerkleRoot || decodedTotalYield != newTotalYield
        ) {
            revert InvalidProof();
        }

        bool valid = verifier.verifyProof(sp1Proof, publicInputs);
        if (!valid) revert InvalidProof();

        // 2. Update state
        currentMerkleRoot = newMerkleRoot;
        totalYield = newTotalYield;
        currentDistributionId++;

        emit YieldSubmitted(
            currentDistributionId,
            newMerkleRoot,
            newTotalYield
        );
    }

    /**
     * @notice Claims yield for a specific distribution period.
     * @param distributionId The ID of the distribution period.
     * @param amount The amount of yield to claim.
     * @param merkleProof The Merkle proof validating the (msg.sender, amount) leaf.
     * @param credentialProof Additional proof for investor credentials (e.g. accredited status).
     * @param nullifier Unique identifier to prevent double spending/claiming.
     */
    function claimYield(
        uint256 distributionId,
        uint256 amount,
        bytes32[] calldata merkleProof,
        bytes calldata credentialProof,
        bytes32 nullifier
    ) external nonReentrant {
        // 1. Check Distribution ID
        if (distributionId != currentDistributionId)
            revert InvalidDistributionId();

        // 2. Verify Nullifier
        bytes32 expectedNullifier = keccak256(
            abi.encodePacked(distributionId, msg.sender)
        );
        if (nullifier != expectedNullifier) revert Unauthorized();
        if (usedNullifiers[nullifier]) revert AlreadyClaimed();

        // 3. Verify Merkle Proof
        bytes32 leaf = keccak256(abi.encodePacked(msg.sender, amount));
        if (!MerkleProof.verify(merkleProof, currentMerkleRoot, leaf)) {
            revert InvalidProof();
        }

        // 4. Verify Credential Proof using the new Library
        // Message to verify: keccak256(abi.encodePacked(msg.sender))
        bytes32 messageHash = keccak256(abi.encodePacked(msg.sender));
        if (
            !CredentialVerifier.verifyCredential(
                credentialProof,
                issuer,
                messageHash
            )
        ) {
            revert Unauthorized();
        }

        // 5. Update State
        usedNullifiers[nullifier] = true;

        // 6. Transfer Yield
        // Check contract balance first to ensure explicit error is thrown
        if (yieldToken.balanceOf(address(this)) < amount)
            revert TransferFailed();
        bool success = yieldToken.transfer(msg.sender, amount);
        if (!success) revert TransferFailed();

        emit YieldClaimed(msg.sender, amount, distributionId);
    }

    // =========================================================================
    // Admin Functions
    // =========================================================================

    /**
     * @notice Updates the valid issuer address.
     * @param newIssuer The new issuer address.
     */
    function updateIssuer(address newIssuer) external onlyOwner {
        require(newIssuer != address(0), "Invalid new issuer");
        address oldIssuer = issuer;
        issuer = newIssuer;
        emit IssuerUpdated(oldIssuer, newIssuer);
    }

    /**
     * @notice Updates the SP1 program verification key.
     * @param newVKey The new verification key.
     */
    function updateSp1ProgramVKey(bytes32 newVKey) external onlyOwner {
        bytes32 oldVKey = sp1ProgramVKey;
        sp1ProgramVKey = newVKey;
        emit Sp1ProgramVKeyUpdated(oldVKey, newVKey);
    }
}
