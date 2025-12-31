// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console, Vm} from "forge-std/Test.sol";
import {
    MerkleProof
} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {
    MessageHashUtils
} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import {YieldDistributor} from "../src/YieldDistributor.sol";
import {ISP1Verifier} from "../src/ISP1Verifier.sol";
import {SP1Verifier} from "../src/SP1Verifier.sol";
import {CredentialVerifier} from "../src/CredentialVerifier.sol";

/**
 * @title MockERC20
 * @dev Simple ERC20 for testing yield token.
 */
contract MockERC20 is ERC20 {
    constructor() ERC20("Mock USDC", "mUSDC") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/**
 * @title MockSP1Verifier
 * @dev Mock verifier that can be toggled to pass or fail proof verification.
 */
contract MockSP1Verifier is ISP1Verifier {
    bool public shouldPass;

    constructor() {
        shouldPass = true;
    }

    function setShouldPass(bool _shouldPass) external {
        shouldPass = _shouldPass;
    }

    function verifyProof(
        bytes calldata /* proof */,
        bytes calldata /* publicInputs */
    ) external view returns (bool) {
        return shouldPass;
    }
}

/**
 * @title YieldDistributorTest
 * @notice Complete test suite for YieldDistributor.
 * @dev Based on Flow: Step 1 Issuer Calculates Monthly Yield -> Step 3 Claim.
 *      Covers Happy/Sad paths, Security Layers (L1 SP1, L2 Merkle, L3 Credential, L4 Nullifier), Edge Cases, and Privacy.
 */
contract YieldDistributorTest is Test {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    YieldDistributor public distributor;
    MockERC20 public yieldToken;
    MockSP1Verifier public mockVerifier;

    address public issuer;
    address public investorAlice;
    address public investorBob;
    address public investorCarol;
    address public otherUser;

    uint256 public issuerPrivateKey;
    bytes32 public sampleMerkleRoot;
    bytes32[] public leaves;

    // Sample distribution data: Total 40K.
    // Alice 20K, Bob 13K, Carol 7K.
    uint256 public constant TOTAL_YIELD = 40_000 * 1e18;
    uint256 public constant ALICE_AMOUNT = 20_000 * 1e18;
    uint256 public constant BOB_AMOUNT = 13_000 * 1e18;
    uint256 public constant CAROL_AMOUNT = 7_000 * 1e18;

    bytes32 public sp1ProgramVKey = keccak256("sp1_vkey");

    // Events to verify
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

    // Errors
    error Unauthorized();
    error InvalidProof();
    error AlreadyClaimed();
    error TransferFailed();
    error InvalidDistributionId();

    function setUp() public {
        console.log("--- Setup Start ---");
        // 1. Setup Accounts
        issuerPrivateKey = 0xA11CE; // deterministic key for signing
        issuer = vm.addr(issuerPrivateKey);

        investorAlice = makeAddr("Alice");
        investorBob = makeAddr("Bob");
        investorCarol = makeAddr("Carol");
        otherUser = makeAddr("Other");

        console.log("Issuer Address:", issuer);
        console.log("Alice Address:", investorAlice);

        // 2. Deploy Mocks
        yieldToken = new MockERC20();
        mockVerifier = new MockSP1Verifier();
        console.log("Mocks Deployed: ERC20, SP1Verifier");

        // 3. Deploy YieldDistributor
        distributor = new YieldDistributor(
            issuer,
            address(yieldToken),
            address(mockVerifier),
            sp1ProgramVKey
        );
        console.log("YieldDistributor Deployed at:", address(distributor));

        // 4. Fund Distributor
        yieldToken.mint(address(distributor), TOTAL_YIELD * 10);
        console.log(
            "Distributor Fund Balance:",
            yieldToken.balanceOf(address(distributor))
        );

        // 5. Build Merkle Tree locally
        // Leaves: keccak256(abi.encodePacked(address, amount))
        leaves = new bytes32[](3);
        leaves[0] = keccak256(abi.encodePacked(investorAlice, ALICE_AMOUNT));
        leaves[1] = keccak256(abi.encodePacked(investorBob, BOB_AMOUNT));
        leaves[2] = keccak256(abi.encodePacked(investorCarol, CAROL_AMOUNT));

        // Simple Tree Construction for Verification (L1=Alice, L2=Bob, L3=Carol)
        // Root = Hash(Hash(L1, L2), L3)
        // Note: For real OZ MerkleProof, we need to be careful with sorting.
        // Here we implement a simple `_hashPair` strategy for consistent testing.
        bytes32 h01 = _hashPair(leaves[0], leaves[1]);
        bytes32 root = _hashPair(h01, leaves[2]);
        sampleMerkleRoot = root;

        console.log("Merkle Tree Built. Root:", vm.toString(sampleMerkleRoot));
        console.log("--- Setup Complete ---");
    }

    // Helper to mimic standard merkle node hashing
    function _hashPair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return
            a < b
                ? keccak256(abi.encodePacked(a, b))
                : keccak256(abi.encodePacked(b, a));
    }

    // =========================================================================
    // Happy Path: Submit Yield
    // =========================================================================

    function test_SubmitYieldProof_Valid() public {
        console.log("\n[TEST] SubmitYieldProof_Valid");
        console.log("Step 1: Preparing Proof and Public Inputs");
        bytes memory proof = hex"1234"; // Dummy proof
        bytes memory publicInputs = abi.encode(sampleMerkleRoot, TOTAL_YIELD);

        console.log("Step 2: Pranking Issuer to submit");
        vm.prank(issuer);

        vm.expectEmit(true, false, false, true);
        emit YieldSubmitted(1, sampleMerkleRoot, TOTAL_YIELD);

        distributor.submitYieldProof(
            proof,
            sampleMerkleRoot,
            TOTAL_YIELD,
            publicInputs
        );
        console.log("Step 3: Submission function executed");

        // Verify state
        assertEq(distributor.currentMerkleRoot(), sampleMerkleRoot);
        assertEq(distributor.totalYield(), TOTAL_YIELD);
        assertEq(distributor.currentDistributionId(), 1);

        console.log(
            "Assert: State updated correctly (Root, TotalYield, DistID=1)"
        );
        console.log("[PASS] SubmitYieldProof_Valid");
    }

    // =========================================================================
    // Sad Path: Submit Yield
    // =========================================================================

    function test_SubmitYieldProof_InvalidProof_Reverts() public {
        console.log("\n[TEST] SubmitYieldProof_InvalidProof_Reverts");
        console.log("Step 1: Setting MockVerifier to fail");
        mockVerifier.setShouldPass(false);

        bytes memory proof = hex"dead";
        bytes memory publicInputs = abi.encode(sampleMerkleRoot, TOTAL_YIELD);

        console.log("Step 2: Expecting Revert (InvalidProof)");
        vm.prank(issuer);
        vm.expectRevert(InvalidProof.selector);
        distributor.submitYieldProof(
            proof,
            sampleMerkleRoot,
            TOTAL_YIELD,
            publicInputs
        );

        console.log("[PASS] Reverted as expected");
    }

    function test_SubmitYieldProof_Unauthorized_Reverts() public {
        console.log("\n[TEST] SubmitYieldProof_Unauthorized_Reverts");
        bytes memory proof = hex"1234";
        bytes memory publicInputs = abi.encode(sampleMerkleRoot, TOTAL_YIELD);

        console.log("Step 1: Pranking non-issuer (OtherUser)");
        vm.prank(otherUser);

        console.log("Step 2: Expecting Revert (Unauthorized)");
        vm.expectRevert(Unauthorized.selector);
        distributor.submitYieldProof(
            proof,
            sampleMerkleRoot,
            TOTAL_YIELD,
            publicInputs
        );

        console.log("[PASS] Reverted as expected");
    }

    // =========================================================================
    // Happy Path: Claim Yield
    // =========================================================================

    function test_ClaimYield_Valid() public {
        console.log("\n[TEST] ClaimYield_Valid");
        // 1. Submit first
        _submitYield();
        uint256 distId = 1;

        console.log(
            "Step 1: Distribution #1 Active. Alice Balance Before:",
            yieldToken.balanceOf(investorAlice)
        );

        // 2. Prepare Valid Merkle Proof for Alice (L0)
        // Path: [L1 (Bob), L2 (Carol)] needed to compute Root
        bytes32[] memory proof = new bytes32[](2);
        proof[0] = leaves[1]; // Bob
        proof[1] = leaves[2]; // Carol

        // 3. Prepare Credential Proof
        console.log("Step 2: Generating Credential Proof (Signed by Issuer)");
        bytes32 msgHash = keccak256(abi.encodePacked(investorAlice));
        bytes32 ethSignedMsgHash = msgHash.toEthSignedMessageHash();
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(
            issuerPrivateKey,
            ethSignedMsgHash
        );
        bytes memory credentialProof = abi.encodePacked(r, s, v);

        // 4. Prepare Nullifier
        bytes32 nullifier = keccak256(abi.encodePacked(distId, investorAlice));

        // 5. Execute Claim
        console.log("Step 3: Alice claiming 20K...");
        uint256 preBalance = yieldToken.balanceOf(investorAlice);

        vm.prank(investorAlice);
        vm.expectEmit(true, false, false, true);
        emit YieldClaimed(investorAlice, ALICE_AMOUNT, distId);

        distributor.claimYield(
            distId,
            ALICE_AMOUNT,
            proof,
            credentialProof,
            nullifier
        );

        // 6. Verify Post-Claim State
        uint256 postBalance = yieldToken.balanceOf(investorAlice);
        console.log("Alice Balance After:", postBalance);

        assertEq(postBalance - preBalance, ALICE_AMOUNT);
        assertTrue(distributor.usedNullifiers(nullifier));
        console.log("Assert: Balance increased by 20K, Nullifier marked used");
        console.log("[PASS] ClaimYield_Valid");
    }

    // =========================================================================
    // Sad Path: Claim Yield
    // =========================================================================

    function test_ClaimYield_InvalidMerkleProof_Reverts() public {
        console.log("\n[TEST] ClaimYield_InvalidMerkleProof_Reverts");
        _submitYield();
        uint256 distId = 1;

        console.log("Step 1: Providing Bad Merkle Proof (Empty)");
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = bytes32(0);

        bytes memory credentialProof = _getValidCredential(investorAlice);
        bytes32 nullifier = keccak256(abi.encodePacked(distId, investorAlice));

        vm.prank(investorAlice);
        vm.expectRevert(InvalidProof.selector);
        distributor.claimYield(
            distId,
            ALICE_AMOUNT,
            proof,
            credentialProof,
            nullifier
        );
        console.log("[PASS] Reverted as expected (InvalidProof)");
    }

    function test_ClaimYield_InvalidCredential_Reverts() public {
        console.log("\n[TEST] ClaimYield_InvalidCredential_Reverts");
        _submitYield();
        uint256 distId = 1;
        bytes32[] memory proof = _getMerkleProofForAlice();

        console.log(
            "Step 1: Signing Credential with Wrong Key (Bob's fake key)"
        );
        uint256 wrongKey = 0xB0B;
        bytes32 msgHash = keccak256(abi.encodePacked(investorAlice));
        bytes32 ethSignedMsgHash = msgHash.toEthSignedMessageHash();
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(wrongKey, ethSignedMsgHash);
        bytes memory invalidCredential = abi.encodePacked(r, s, v);

        bytes32 nullifier = keccak256(abi.encodePacked(distId, investorAlice));

        vm.prank(investorAlice);
        vm.expectRevert(Unauthorized.selector);
        distributor.claimYield(
            distId,
            ALICE_AMOUNT,
            proof,
            invalidCredential,
            nullifier
        );
        console.log(
            "[PASS] Reverted as expected (Unauthorized - Invalid Credential)"
        );
    }

    function test_ClaimYield_DoubleClaim_Reverts() public {
        console.log("\n[TEST] ClaimYield_DoubleClaim_Reverts");
        _submitYield();

        console.log("Step 1: Alice Claims Once");
        _claimAlice(1);

        console.log("Step 2: Alice Tries to Claim Again");
        bytes32[] memory proof = _getMerkleProofForAlice();
        bytes memory credential = _getValidCredential(investorAlice);
        bytes32 nullifier = keccak256(
            abi.encodePacked(uint256(1), investorAlice)
        );

        vm.prank(investorAlice);
        vm.expectRevert(AlreadyClaimed.selector);
        distributor.claimYield(1, ALICE_AMOUNT, proof, credential, nullifier);
        console.log("[PASS] Reverted as expected (AlreadyClaimed)");
    }

    function test_ClaimYield_WrongDistributionId_Reverts() public {
        console.log("\n[TEST] ClaimYield_WrongDistributionId_Reverts");
        _submitYield();
        uint256 oldDistId = 0;

        console.log("Step 1: Try claiming for Dist ID 0 (Current is 1)");
        vm.prank(investorAlice);
        vm.expectRevert(InvalidDistributionId.selector);
        distributor.claimYield(
            oldDistId,
            ALICE_AMOUNT,
            new bytes32[](0),
            "",
            bytes32(0)
        );
        console.log("[PASS] Reverted as expected (InvalidDistributionId)");
    }

    // =========================================================================
    // Multi-Distribution Tests
    // =========================================================================

    function test_MultipleDistributions() public {
        console.log("\n[TEST] MultipleDistributions");
        // Dist #1
        _submitYield();
        console.log("Step 1: Submitted Dist #1. Alice claiming...");
        _claimAlice(1);

        // Dist #2
        console.log("Step 2: Submitting Dist #2");
        bytes memory proof = hex"5678";
        bytes memory publicInputs = abi.encode(sampleMerkleRoot, TOTAL_YIELD);
        vm.prank(issuer);
        distributor.submitYieldProof(
            proof,
            sampleMerkleRoot,
            TOTAL_YIELD,
            publicInputs
        );

        assertEq(distributor.currentDistributionId(), 2);
        console.log("Dist ID updated to 2");

        // Alice claims again for Dist #2
        console.log("Step 3: Alice claiming Dist #2 (New Nullifier needed)");
        bytes32[] memory merkleProof = _getMerkleProofForAlice();
        bytes memory credential = _getValidCredential(investorAlice);
        bytes32 nullifier = keccak256(
            abi.encodePacked(uint256(2), investorAlice)
        );

        uint256 balanceBefore = yieldToken.balanceOf(investorAlice);
        vm.prank(investorAlice);
        distributor.claimYield(
            2,
            ALICE_AMOUNT,
            merkleProof,
            credential,
            nullifier
        );
        console.log(
            "Alice Balance After 2nd Claim:",
            yieldToken.balanceOf(investorAlice)
        );
        assertEq(
            yieldToken.balanceOf(investorAlice) - balanceBefore,
            ALICE_AMOUNT
        );

        // Attempt to claim old ID 1
        console.log(
            "Step 4: Alice tries to claim old Dist #1 again (Should fail)"
        );
        vm.prank(investorAlice);
        vm.expectRevert(InvalidDistributionId.selector);
        distributor.claimYield(
            1,
            ALICE_AMOUNT,
            merkleProof,
            credential,
            nullifier
        ); // Using whatever args, fails at ID check

        console.log("[PASS] MultipleDistributions");
    }

    // =========================================================================
    // Edge Cases
    // =========================================================================

    function test_ZeroYield() public {
        console.log("\n[TEST] ZeroYield");
        bytes memory proof = hex"00";
        bytes32 zeroRoot = bytes32(0);
        bytes memory publicInputs = abi.encode(zeroRoot, 0);

        console.log("Step 1: Submitting 0 yield");
        vm.prank(issuer);
        distributor.submitYieldProof(proof, zeroRoot, 0, publicInputs);

        assertEq(distributor.totalYield(), 0);
        console.log("State Total Yield is 0");
        console.log("[PASS] ZeroYield");
    }

    function test_InsufficientBalance_Reverts() public {
        console.log("\n[TEST] InsufficientBalance_Reverts");

        console.log("Step 1: Deploying Poor Distributor (0 balance)");
        YieldDistributor poorDistributor = new YieldDistributor(
            issuer,
            address(yieldToken),
            address(mockVerifier),
            sp1ProgramVKey
        );

        console.log("Step 2: Submitting Yield locally to PoorDistributor");
        vm.prank(issuer);
        bytes memory proof = hex"1234";
        bytes memory pInputs = abi.encode(sampleMerkleRoot, TOTAL_YIELD);
        poorDistributor.submitYieldProof(
            proof,
            sampleMerkleRoot,
            TOTAL_YIELD,
            pInputs
        );

        console.log("Step 3: Alice attempts Claim");
        bytes32[] memory mProof = _getMerkleProofForAlice();
        bytes memory cred = _getValidCredential(investorAlice);
        bytes32 nullifier = keccak256(
            abi.encodePacked(uint256(1), investorAlice)
        );

        vm.prank(investorAlice);
        vm.expectRevert(TransferFailed.selector);
        poorDistributor.claimYield(1, ALICE_AMOUNT, mProof, cred, nullifier);
        console.log("[PASS] Reverted as expected (TransferFailed)");
    }

    function test_UpdateIssuer() public {
        console.log("\n[TEST] UpdateIssuer");
        address newIssuer = makeAddr("NewIssuer");

        console.log("Current Issuer:", distributor.issuer());
        console.log("Step 1: Updating Issuer to", newIssuer);

        // Sender must be owner. In Setup, deployer was 'this' (YieldDistributorTest).
        // YieldDistributorTest is the owner. So we do not need to prank.

        distributor.updateIssuer(newIssuer);

        assertEq(distributor.issuer(), newIssuer);
        console.log("New Issuer Set:", distributor.issuer());
        console.log("[PASS] UpdateIssuer");
    }

    function test_UpdateIssuer_NonOwner_Reverts() public {
        console.log("\n[TEST] UpdateIssuer_NonOwner_Reverts");
        address newIssuer = makeAddr("NewIssuer");

        console.log("Step 1: Alice tries to update issuer");
        vm.prank(investorAlice);

        // Selector for OwnableUnauthorizedAccount(address)
        vm.expectRevert(
            abi.encodeWithSelector(
                Ownable.OwnableUnauthorizedAccount.selector,
                investorAlice
            )
        );
        distributor.updateIssuer(newIssuer);
        console.log("[PASS] Reverted as expected (OwnableUnauthorizedAccount)");
    }

    // =========================================================================
    // Gas & Optimization
    // =========================================================================

    function test_ClaimGasUsage() public {
        console.log("\n[TEST] ClaimGasUsage");
        _submitYield();

        uint256 distId = 1;
        bytes32[] memory proof = _getMerkleProofForAlice();
        bytes memory credential = _getValidCredential(investorAlice);
        bytes32 nullifier = keccak256(abi.encodePacked(distId, investorAlice));

        vm.prank(investorAlice);
        uint256 startGas = gasleft();
        distributor.claimYield(
            distId,
            ALICE_AMOUNT,
            proof,
            credential,
            nullifier
        );
        uint256 gasUsed = startGas - gasleft();

        console.log("Gas Used for Claim:", gasUsed);
        assertLt(gasUsed, 150_000, "Gas usage too high");
        console.log("[PASS] ClaimGasUsage < 150k");
    }

    // =========================================================================
    // Privacy / Events
    // =========================================================================

    function test_Privacy_NoSensitiveDataInEvents() public {
        console.log("\n[TEST] Privacy_NoSensitiveDataInEvents");
        console.log("Step 1: Recording logs during submission");
        vm.recordLogs();
        _submitYield();
        Vm.Log[] memory entries = vm.getRecordedLogs();

        // Verify only one event
        assertEq(entries.length, 1);
        assertEq(
            entries[0].topics[0],
            keccak256("YieldSubmitted(uint256,bytes32,uint256)")
        );

        // Decode data
        (bytes32 root, uint256 dummyTotal) = abi.decode(
            entries[0].data,
            (bytes32, uint256)
        );
        console.log("Emitted Root:", vm.toString(root));
        console.log("Emitted Total:", dummyTotal);
        console.log("Assert: No individual user data in YieldSubmitted");

        console.log("[PASS] Privacy check passed");
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    function _submitYield() internal {
        console.log("-> Helper: Submitting Valid Yield Proof...");
        bytes memory proof = hex"1234";
        bytes memory publicInputs = abi.encode(sampleMerkleRoot, TOTAL_YIELD);
        vm.prank(issuer);
        distributor.submitYieldProof(
            proof,
            sampleMerkleRoot,
            TOTAL_YIELD,
            publicInputs
        );
    }

    function _getValidCredential(
        address investor
    ) internal view returns (bytes memory) {
        bytes32 msgHash = keccak256(abi.encodePacked(investor));
        bytes32 ethSignedMsgHash = msgHash.toEthSignedMessageHash();
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(
            issuerPrivateKey,
            ethSignedMsgHash
        );
        return abi.encodePacked(r, s, v);
    }

    function _getMerkleProofForAlice()
        internal
        view
        returns (bytes32[] memory)
    {
        bytes32[] memory proof = new bytes32[](2);
        proof[0] = leaves[1]; // Bob
        proof[1] = leaves[2]; // Carol
        return proof;
    }

    function _claimAlice(uint256 distId) internal {
        console.log("-> Helper: Claiming for Alice...");
        bytes32[] memory proof = _getMerkleProofForAlice();
        bytes memory credential = _getValidCredential(investorAlice);
        bytes32 nullifier = keccak256(abi.encodePacked(distId, investorAlice));

        vm.prank(investorAlice);
        distributor.claimYield(
            distId,
            ALICE_AMOUNT,
            proof,
            credential,
            nullifier
        );
    }
}
