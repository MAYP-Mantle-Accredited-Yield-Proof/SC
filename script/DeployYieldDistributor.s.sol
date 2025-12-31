// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {YieldDistributor} from "../src/YieldDistributor.sol";
import {SP1Verifier} from "../src/SP1Verifier.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

// Simple MockERC20 for Deployment if needed
contract MockUSDC is ERC20 {
    constructor() ERC20("Mock USDC", "mUSDC") {
        _mint(msg.sender, 1_000_000 * 1e18); // Mint 1M to deployer
    }
}

contract DeployYieldDistributor is Script {
    function run() external {
        // 1. Setup Deployment Env
        // vm.startBroadcast() automatically uses the key provided via --private-key or mnemonic
        vm.startBroadcast();

        address deployer = msg.sender;
        console.log("Deploying with address:", deployer);

        // 2. Deploy Dependencies
        // a. Mock USDC (or use existing address if provided via env, but here we deploy fresh for standard dev)
        MockUSDC usdc = new MockUSDC();
        console.log("MockUSDC deployed at:", address(usdc));

        // b. SP1 Verifier (Use the mock/real one in src)
        SP1Verifier verifier = new SP1Verifier();
        console.log("SP1Verifier deployed at:", address(verifier));

        // 3. Deploy YieldDistributor
        // Params: issuer, yieldToken, verifier, vkey
        bytes32 vKey = keccak256("yield_vkey_production");

        YieldDistributor distributor = new YieldDistributor(
            deployer, // Issuer = Deployer initially
            address(usdc),
            address(verifier),
            vKey
        );
        console.log("YieldDistributor deployed at:", address(distributor));

        vm.stopBroadcast();
    }
}
    