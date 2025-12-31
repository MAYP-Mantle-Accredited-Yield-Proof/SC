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
 * @dev Mock "USDC" for yield payments.
 */
contract MockERC20 is ERC20 {
    constructor() ERC20("USD Coin", "USDC") {}
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
    function decimals() public view virtual override returns (uint8) {
        return 18;
    }
}

/**
 * @title MockSP1Verifier
 */
contract MockSP1Verifier is ISP1Verifier {
    function verifyProof(
        bytes calldata,
        bytes calldata
    ) external pure returns (bool) {
        return true;
    }
}

/**
 * @title YieldDistributorFlowTest
 * @notice Test suite strictly following the "Yield Distribution Flow" diagrams.
 *         Scenario:
 *         - Revenue $500k, Expense $300k, Net $200k.
 *         - Holder 1 (0x1234...): 5000 RET -> $1000 Claim.
 *         - Holder 2 (0x5678...): 3000 RET -> $600 Claim.
 */
contract YieldDistributorFlowTest is Test {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    YieldDistributor public distributor;
    MockERC20 public usdcToken; // "USDC"
    MockSP1Verifier public verifier;

    address public issuer;
    uint256 public issuerPrivateKey;

    // Actors from Diagram
    address public holder1_0x1234; // Owns 5,000 RET
    address public holder2_0x5678; // Owns 3,000 RET

    // Scenario Constants
    uint256 public constant GROSS_REVENUE = 500_000 * 1e18;
    uint256 public constant OP_EXPENSES = 300_000 * 1e18;
    uint256 public constant NET_YIELD = 200_000 * 1e18; // $200,000

    uint256 public constant RET_TOTAL_SUPPLY = 1_000_000 * 1e18;
    uint256 public constant HOLDER1_RET_BALANCE = 5_000 * 1e18;
    // Yield per token = 200,000 / 1,000,000 = 0.20
    // Holder 1 Alloc = 5,000 * 0.20 = 1,000
    uint256 public constant HOLDER1_CLAIM_AMOUNT = 1_000 * 1e18;

    bytes32 public merkleRoot;
    bytes32[] public leaves;
    bytes32 public sp1ProgramVKey = keccak256("yield_distribution_vkey");

    function setUp() public {
        console.log("\n[SETUP] Initializing Scenario Environment...");

        // 1. Setup Issuer
        issuerPrivateKey = 0xA11CE; // Using deterministic key 0xA11CE for consistency
        issuer = vm.addr(issuerPrivateKey);
        console.log("Issuer Address:", issuer);

        // 2. Setup Holders
        holder1_0x1234 = vm.addr(0x1234);
        holder2_0x5678 = vm.addr(0x5678);
        console.log("Holder 1 (0x1234...):", holder1_0x1234);
        console.log("Holder 2 (0x5678...):", holder2_0x5678);

        // 3. Deploy Infrastructure
        usdcToken = new MockERC20();
        verifier = new MockSP1Verifier();

        distributor = new YieldDistributor(
            issuer,
            address(usdcToken),
            address(verifier),
            sp1ProgramVKey
        );
        console.log(
            "YieldDistributor Contract Deployed at:",
            address(distributor)
        );

        // 4. Fund Distributor with Net Yield ($200,000)
        usdcToken.mint(address(distributor), NET_YIELD);
        console.log("Distributor Funded with Net Yield: $200,000 USDC");
        console.log("--------------------------------------------------\n");
    }

    function test_FullYieldFlow_Scenario() public {
        // =========================================================================
        // PART 1: ISSUER CALCULATES MONTHLY YIELD (Off-chain)
        // =========================================================================
        console.log("=== PART 1: ISSUER PROCESS (Off-chain) ===");

        console.log("Step 1: Collect Operational Data");
        console.log("  Gross Revenue:     $500,000");
        console.log("  Operating Expenses:$300,000");
        console.log("  Net Yield:         $200,000 (To be distributed)");

        // Validation check
        assertEq(GROSS_REVENUE - OP_EXPENSES, NET_YIELD);

        console.log("\nStep 2: Snapshot Token Holders (On-chain Read)");
        console.log("  Total Supply: 1,000,000 RET");
        console.log("  Holder 1 (0x1234...): 5,000 RET (0.5%)");
        console.log("  Holder 2 (0x5678...): 3,000 RET (0.3%)");

        console.log("\nStep 3: Calculate Individual Allocations");
        console.log("  Yield per token = $200,000 / 1,000,000 = $0.20 per RET");
        console.log("  - 0x1234... gets 5,000 * $0.20 = $1,000");
        console.log("  - 0x5678... gets 3,000 * $0.20 = $600");

        // =========================================================================
        // PART 2: MERKLE TREE & SP1 PROOF (Off-chain)
        // =========================================================================
        console.log("\nStep 4: Build Merkle Tree (Off-chain, Local)");
        // Construct Tree
        leaves = new bytes32[](2);
        // Leaf = keccak256(abi.encodePacked(address, amount))
        leaves[0] = keccak256(
            abi.encodePacked(holder1_0x1234, HOLDER1_CLAIM_AMOUNT)
        );
        leaves[1] = keccak256(
            abi.encodePacked(holder2_0x5678, uint256(600 * 1e18))
        ); // $600

        // Simple hash pair for root (sorted logic for consistency)
        merkleRoot = _hashPair(leaves[0], leaves[1]);

        console.log("  Leaf 1 (Holder1):", vm.toString(leaves[0]));
        console.log("  Leaf 2 (Holder2):", vm.toString(leaves[1]));
        console.log("  Merkle Root:", vm.toString(merkleRoot));

        console.log("\nStep 5: Generate SP1 Proof (Off-chain)");
        console.log(
            "  Input to SP1: { revenue: 500k, expenses: 300k, root: ... }"
        );
        console.log(
            "  SP1 Process: Verifying calculation (500k-300k=200k) matches root..."
        );
        console.log(
            "  Proof Output: { proof: 0x9f8e7d..., total_yield: 200,000 }"
        );

        bytes memory sp1Proof = hex"9f8e7d";
        bytes memory publicInputs = abi.encode(merkleRoot, NET_YIELD);

        // =========================================================================
        // PART 3: SUBMIT TO BLOCKCHAIN (On-chain)
        // =========================================================================
        console.log("\nStep 6: Submit to Blockchain (On-chain Transaction)");
        console.log("  Issuer calls: YieldDistributor.submitYieldProof()");

        vm.prank(issuer);
        distributor.submitYieldProof(
            sp1Proof,
            merkleRoot,
            NET_YIELD,
            publicInputs
        );

        console.log("  [SUCCESS] Yield Submitted.");
        console.log(
            "  Current Distribution ID:",
            distributor.currentDistributionId()
        );
        console.log("  $200,000 USDC is now locked for claims!");

        // =========================================================================
        // PART 4: INVESTOR CLAIMS (Frontend & On-chain)
        // =========================================================================
        console.log("\n=== PART 2: INVESTOR FLOW (Holder 1: 0x1234...) ===");

        console.log("\nStep 1: Investor Checks Balance (Frontend Query)");
        console.log(
            "  Frontend reads: Token Balance 5,000 RET -> Allocation $1,000 USDC"
        );
        console.log("  Display: 'You can claim $1,000 USDC'");

        console.log("\nStep 2: Check Compliance Status (Frontend)");
        console.log("  Investor has credential stored locally.");
        console.log(
            "  Claims: { accredited: true, kyc_level: 2, jurisdiction: 'US' }"
        );
        console.log("  Frontend shows: [x] Accredited Investor: Verified");

        console.log("\nStep 3: Generate Merkle Proof (Frontend, Instant)");
        // Proof for Leaf 0 (Holder 1) is simply Leaf 1 (Holder 2) since it's a 2-node tree
        bytes32[] memory merkleProof = new bytes32[](1);
        merkleProof[0] = leaves[1];
        console.log(
            "  My leaf: hash(0x1234..., 1000) = ",
            vm.toString(leaves[0])
        );
        console.log("  Merkle path: [Sibling: Leaf 2]");

        console.log(
            "\nStep 4: Generate Credential Proof (Frontend, ~5 seconds)"
        );
        // Sign credential as issuer to simulate valid credential
        bytes32 msgHash = keccak256(abi.encodePacked(holder1_0x1234));
        bytes32 ethSignedMsgHash = msgHash.toEthSignedMessageHash();
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(
            issuerPrivateKey,
            ethSignedMsgHash
        );
        bytes memory credentialProof = abi.encodePacked(r, s, v);
        console.log("  Output: credentialProof (signature bytes)");

        console.log("\nStep 5: Submit Claim Transaction (On-chain)");
        console.log("  Investor calls: YieldDistributor.claimYield()");
        console.log(
            "  Params: { distId: 1, amount: 1000, proof: [...], nullifier: ... }"
        );

        bytes32 nullifier = keccak256(
            abi.encodePacked(
                distributor.currentDistributionId(),
                holder1_0x1234
            )
        );

        uint256 balanceBefore = usdcToken.balanceOf(holder1_0x1234);
        console.log("  Balance Before Claim: $", balanceBefore / 1e18);

        vm.prank(holder1_0x1234);
        distributor.claimYield(
            1,
            HOLDER1_CLAIM_AMOUNT,
            merkleProof,
            credentialProof,
            nullifier
        );

        uint256 balanceAfter = usdcToken.balanceOf(holder1_0x1234);
        console.log("  [SUCCESS] Transaction Confirmed.");
        console.log("  Balance After Claim:  $", balanceAfter / 1e18);

        assertEq(balanceAfter, HOLDER1_CLAIM_AMOUNT);
        console.log("\n=== FLOW COMPLETE: Investor received $1,000 USDC ===");
    }

    function _hashPair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return
            a < b
                ? keccak256(abi.encodePacked(a, b))
                : keccak256(abi.encodePacked(b, a));
    }
}
