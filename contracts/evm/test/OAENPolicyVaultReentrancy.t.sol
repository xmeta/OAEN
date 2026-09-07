// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {OAENPolicyVault} from "../src/OAENPolicyVault.sol";

interface IVmReentrancy {
    function deal(address who, uint256 newBalance) external;
}

contract ReentrantRecipient {
    OAENPolicyVault public immutable VAULT;

    bool public reentryBlocked;
    bool public reentrySucceeded;

    constructor(OAENPolicyVault vault_) {
        VAULT = vault_;
    }

    receive() external payable {
        if (!reentryBlocked && !reentrySucceeded) {
            try VAULT.withdrawClaim() {
                reentrySucceeded = true;
            } catch {
                reentryBlocked = true;
            }
        }
    }

    function start(uint256 amount) external {
        VAULT.sessionCreateClaim(address(this), amount);
        VAULT.withdrawClaim();
    }
}

contract OAENPolicyVaultReentrancyTest {
    IVmReentrancy internal constant VM = IVmReentrancy(address(uint160(uint256(keccak256("hevm cheat code")))));

    address internal constant GUARDIAN = address(0xBEEF);

    OAENPolicyVault internal vault;
    ReentrantRecipient internal attacker;

    receive() external payable {}

    function setUp() public {
        VM.deal(address(this), 100 ether);

        vault = new OAENPolicyVault{value: 10 ether}(address(this), GUARDIAN, 2 ether, 2 ether, 5 ether);
        attacker = new ReentrantRecipient(vault);

        vault.setRecipient(address(attacker), true);
        vault.setSession(address(attacker), uint48(block.timestamp + 1 days), 1 ether, 3 ether, true);
    }

    function testReentrantWithdrawalSeesZeroClaim() public {
        attacker.start(0.5 ether);

        require(attacker.reentryBlocked(), "reentrant withdrawal was not blocked");
        require(!attacker.reentrySucceeded(), "reentrant withdrawal succeeded");
        require(address(attacker).balance == 0.5 ether, "outer withdrawal failed");
        require(vault.claimable(address(attacker)) == 0, "claim was not cleared");
        require(vault.totalClaimable() == 0, "total claim was not cleared");
    }
}
