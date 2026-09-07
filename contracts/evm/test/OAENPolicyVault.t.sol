// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {OAENPolicyVault} from "../src/OAENPolicyVault.sol";

interface IVm {
    function deal(address who, uint256 newBalance) external;
    function expectRevert(bytes4 revertData) external;
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
}

contract OAENPolicyVaultTest {
    IVm internal constant VM = IVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address internal constant GUARDIAN = address(0xBEEF);
    address internal constant SESSION = address(0xA11CE);
    address internal constant RECIPIENT = address(0xCAFE);
    address internal constant RECIPIENT_TWO = address(0xF00D);
    address internal constant OTHER = address(0xD00D);

    OAENPolicyVault internal vault;
    uint48 internal expiry;

    receive() external payable {}

    function setUp() public {
        VM.deal(address(this), 100 ether);
        expiry = uint48(block.timestamp + 7 days);

        vault = new OAENPolicyVault{value: 10 ether}(address(this), GUARDIAN, 2 ether, 2 ether, 5 ether);

        vault.setRecipient(RECIPIENT, true);
        vault.setRecipient(RECIPIENT_TWO, true);
        vault.setSession(SESSION, expiry, 1 ether, 3 ether, true);
    }

    function testSessionClaimWithinBoundsAndWithdrawal() public {
        uint256 beforeBalance = RECIPIENT.balance;

        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 ether);

        require(vault.claimable(RECIPIENT) == 1 ether, "claim mismatch");
        require(vault.totalClaimable() == 1 ether, "total claim mismatch");
        require(address(vault).balance == 10 ether, "claim moved funds too early");

        VM.prank(RECIPIENT);
        vault.withdrawClaim();

        require(RECIPIENT.balance == beforeBalance + 1 ether, "withdrawal balance mismatch");
        require(vault.claimable(RECIPIENT) == 0, "claim not cleared");
        require(vault.totalClaimable() == 0, "total claim not cleared");
        require(address(vault).balance == 9 ether, "vault balance mismatch");
    }

    function testTotalClaimableTracksMultipleRecipients() public {
        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 ether);

        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT_TWO, 0.5 ether);

        require(vault.claimable(RECIPIENT) == 1 ether, "recipient one claim mismatch");
        require(vault.claimable(RECIPIENT_TWO) == 0.5 ether, "recipient two claim mismatch");
        require(vault.totalClaimable() == 1.5 ether, "aggregate claim mismatch");

        VM.prank(RECIPIENT);
        vault.withdrawClaim();

        require(vault.claimable(RECIPIENT) == 0, "recipient one claim not cleared");
        require(vault.claimable(RECIPIENT_TWO) == 0.5 ether, "recipient two claim changed");
        require(vault.totalClaimable() == 0.5 ether, "aggregate claim not decremented");
    }

    function testUnknownSessionCannotCreateClaim() public {
        VM.expectRevert(OAENPolicyVault.SessionInactive.selector);
        VM.prank(OTHER);
        vault.sessionCreateClaim(RECIPIENT, 1 ether);
    }

    function testExpiredSessionCannotCreateClaim() public {
        VM.warp(expiry);

        VM.expectRevert(OAENPolicyVault.SessionExpired.selector);
        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 ether);
    }

    function testRevokedSessionCannotCreateClaim() public {
        vault.setSession(SESSION, 0, 0, 0, false);

        VM.expectRevert(OAENPolicyVault.SessionInactive.selector);
        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 ether);
    }

    function testDisallowedRecipientCannotReceiveNewClaim() public {
        VM.expectRevert(OAENPolicyVault.RecipientNotAllowed.selector);
        VM.prank(SESSION);
        vault.sessionCreateClaim(OTHER, 1 ether);
    }

    function testPerActionCapIsEnforced() public {
        VM.expectRevert(OAENPolicyVault.PerActionLimit.selector);
        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 ether + 1 wei);
    }

    function testDailyCapAndDayReset() public {
        for (uint256 i = 0; i < 3; i++) {
            VM.prank(SESSION);
            vault.sessionCreateClaim(RECIPIENT, 1 ether);
        }

        VM.expectRevert(OAENPolicyVault.DailyLimit.selector);
        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 wei);

        VM.warp(block.timestamp + 1 days);

        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 ether);
    }

    function testLivenessReserveIncludesOutstandingClaims() public {
        OAENPolicyVault tightVault =
            new OAENPolicyVault{value: 3 ether}(address(this), GUARDIAN, 2 ether, 2 ether, 2 ether);

        tightVault.setRecipient(RECIPIENT, true);
        tightVault.setSession(SESSION, uint48(block.timestamp + 1 days), 2 ether, 2 ether, true);

        VM.prank(SESSION);
        tightVault.sessionCreateClaim(RECIPIENT, 1 ether);

        VM.expectRevert(OAENPolicyVault.ReserveViolation.selector);
        VM.prank(SESSION);
        tightVault.sessionCreateClaim(RECIPIENT, 1 wei);
    }

    function testGuardianCanOnlyReduceGlobalCaps() public {
        VM.prank(GUARDIAN);
        vault.restrictGlobalCaps(0.5 ether, 1 ether, true);

        require(vault.globalPerActionCap() == 0.5 ether, "per action not reduced");
        require(vault.globalDailyCap() == 1 ether, "daily not reduced");
        require(vault.emergencyPaused(), "pause not set");

        VM.expectRevert(OAENPolicyVault.AuthorityExpansion.selector);
        VM.prank(GUARDIAN);
        vault.restrictGlobalCaps(1 ether, 1 ether, false);
    }

    function testNonGuardianCannotRestrictCaps() public {
        VM.expectRevert(OAENPolicyVault.NotGuardian.selector);
        vault.restrictGlobalCaps(1 ether, 2 ether, true);
    }

    function testEmergencyPauseBlocksNewClaims() public {
        VM.prank(GUARDIAN);
        vault.restrictGlobalCaps(1 ether, 3 ether, true);

        VM.expectRevert(OAENPolicyVault.EmergencyPaused.selector);
        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 ether);
    }

    function testExistingClaimCanWithdrawDuringPause() public {
        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 ether);

        VM.prank(GUARDIAN);
        vault.restrictGlobalCaps(1 ether, 3 ether, true);

        uint256 beforeBalance = RECIPIENT.balance;
        VM.prank(RECIPIENT);
        vault.withdrawClaim();

        require(RECIPIENT.balance == beforeBalance + 1 ether, "claim frozen by pause");
    }

    function testRecipientDisableDoesNotEraseExistingClaim() public {
        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 ether);

        vault.setRecipient(RECIPIENT, false);

        VM.prank(RECIPIENT);
        vault.withdrawClaim();

        require(vault.claimable(RECIPIENT) == 0, "existing liability not settled");
    }

    function testEmergencyPauseIsOneWayWithinContract() public {
        VM.prank(GUARDIAN);
        vault.restrictGlobalCaps(0.5 ether, 1 ether, true);

        VM.prank(GUARDIAN);
        vault.restrictGlobalCaps(0.25 ether, 0.5 ether, false);

        require(vault.emergencyPaused(), "pause was cleared");
        require(vault.globalPerActionCap() == 0.25 ether, "cap did not remain restricted");

        VM.expectRevert(OAENPolicyVault.EmergencyPaused.selector);
        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, 1 wei);
    }

    function testRootCannotConfigureSessionAboveRestrictedCaps() public {
        VM.prank(GUARDIAN);
        vault.restrictGlobalCaps(0.5 ether, 1 ether, false);

        VM.expectRevert(OAENPolicyVault.InvalidCaps.selector);
        vault.setSession(OTHER, uint48(block.timestamp + 1 days), 1 ether, 1 ether, true);
    }

    function testNonRootCannotConfigureRecipient() public {
        VM.expectRevert(OAENPolicyVault.NotRootOwner.selector);
        VM.prank(OTHER);
        vault.setRecipient(OTHER, true);
    }

    function testNonRootCannotConfigureSession() public {
        VM.expectRevert(OAENPolicyVault.NotRootOwner.selector);
        VM.prank(OTHER);
        vault.setSession(OTHER, uint48(block.timestamp + 1 days), 1 ether, 1 ether, true);
    }

    function testWithdrawWithoutClaimReverts() public {
        VM.expectRevert(OAENPolicyVault.NoClaim.selector);
        VM.prank(RECIPIENT);
        vault.withdrawClaim();
    }

    function testFuzzReserveProperty(uint96 rawAmount) public {
        OAENPolicyVault tightVault =
            new OAENPolicyVault{value: 3 ether}(address(this), GUARDIAN, 2 ether, 2 ether, 2 ether);

        tightVault.setRecipient(RECIPIENT, true);
        tightVault.setSession(SESSION, uint48(block.timestamp + 1 days), 2 ether, 2 ether, true);

        uint256 amount = (uint256(rawAmount) % (2 ether)) + 1;

        VM.prank(SESSION);
        (bool ok,) = address(tightVault).call(abi.encodeCall(tightVault.sessionCreateClaim, (RECIPIENT, amount)));

        bool shouldSucceed = amount <= 1 ether;
        require(ok == shouldSucceed, "reserve boundary violated");

        if (ok) {
            require(
                address(tightVault).balance >= tightVault.LIVENESS_RESERVE_MINIMUM() + tightVault.totalClaimable(),
                "reserve plus liabilities breached"
            );
        }
    }

    function testFuzzAmountAbovePerActionAlwaysReverts(uint96 rawDelta) public {
        uint256 amount = 1 ether + 1 + uint256(rawDelta);

        VM.expectRevert(OAENPolicyVault.PerActionLimit.selector);
        VM.prank(SESSION);
        vault.sessionCreateClaim(RECIPIENT, amount);
    }
}
