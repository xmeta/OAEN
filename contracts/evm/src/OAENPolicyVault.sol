// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title OAENPolicyVault
/// @notice Minimal ETH-only Core Pilot vault with bounded session authority.
/// @dev This is intentionally not an ERC-4337 account and is not upgradeable.
///      Guardian restrictions are one-way; restoring authority requires migration.
///      Session payments use a pull-claim model to isolate external-call risk.
contract OAENPolicyVault {
    error AuthorityExpansion();
    error DailyLimit();
    error EmergencyPaused();
    error InvalidAmount();
    error InvalidCaps();
    error InvalidExpiry();
    error NoClaim();
    error NotGuardian();
    error NotRootOwner();
    error PerActionLimit();
    error RecipientNotAllowed();
    error ReserveViolation();
    error SessionInactive();
    error SessionExpired();
    error TransferFailed();
    error ZeroAddress();

    struct SessionPolicy {
        uint48 expiresAt;
        uint96 maxPerAction;
        uint96 maxPerDay;
        bool active;
    }

    address public immutable ROOT_OWNER;
    address public immutable GUARDIAN;
    uint256 public immutable LIVENESS_RESERVE_MINIMUM;

    uint96 public globalPerActionCap;
    uint96 public globalDailyCap;
    bool public emergencyPaused;
    uint256 public totalClaimable;

    mapping(address session => SessionPolicy policy) public sessions;
    mapping(address recipient => bool allowed) public recipientAllowed;
    mapping(address recipient => uint256 amount) public claimable;
    mapping(address session => mapping(uint256 day => uint256 spent)) public spentByDay;

    event ClaimWithdrawn(address indexed recipient, uint256 amount);
    event Deposit(address indexed sender, uint256 amount);
    event EmergencyRestricted(uint96 globalPerActionCap, uint96 globalDailyCap, bool paused);
    event PaymentClaimCreated(
        address indexed session,
        address indexed recipient,
        uint256 amount,
        uint256 day,
        uint256 daySpent,
        uint256 totalClaimable
    );
    event RecipientPolicyChanged(address indexed recipient, bool allowed);
    event SessionPolicyChanged(
        address indexed session, uint48 expiresAt, uint96 maxPerAction, uint96 maxPerDay, bool active
    );

    modifier onlyRootOwner() {
        _onlyRootOwner();
        _;
    }

    modifier onlyGuardian() {
        _onlyGuardian();
        _;
    }

    constructor(
        address rootOwner_,
        address guardian_,
        uint256 livenessReserveMinimum_,
        uint96 globalPerActionCap_,
        uint96 globalDailyCap_
    ) payable {
        if (rootOwner_ == address(0) || guardian_ == address(0)) {
            revert ZeroAddress();
        }
        if (globalPerActionCap_ == 0 || globalDailyCap_ == 0 || globalPerActionCap_ > globalDailyCap_) {
            revert InvalidCaps();
        }
        if (msg.value < livenessReserveMinimum_) {
            revert ReserveViolation();
        }

        ROOT_OWNER = rootOwner_;
        GUARDIAN = guardian_;
        LIVENESS_RESERVE_MINIMUM = livenessReserveMinimum_;
        globalPerActionCap = globalPerActionCap_;
        globalDailyCap = globalDailyCap_;
    }

    receive() external payable {
        emit Deposit(msg.sender, msg.value);
    }

    /// @notice Root policy may change eligibility for future claims.
    /// @dev Existing claims remain payable even if the recipient is later disabled.
    function setRecipient(address recipient, bool allowed) external onlyRootOwner {
        if (recipient == address(0)) revert ZeroAddress();
        recipientAllowed[recipient] = allowed;
        emit RecipientPolicyChanged(recipient, allowed);
    }

    /// @notice Root policy configures or revokes a session.
    /// @dev Active sessions can never exceed the current global caps.
    function setSession(address session, uint48 expiresAt, uint96 maxPerAction, uint96 maxPerDay, bool active)
        external
        onlyRootOwner
    {
        if (session == address(0)) revert ZeroAddress();

        if (active) {
            if (expiresAt <= block.timestamp) {
                revert InvalidExpiry();
            }
            if (
                maxPerAction == 0 || maxPerDay == 0 || maxPerAction > maxPerDay || maxPerAction > globalPerActionCap
                    || maxPerDay > globalDailyCap
            ) {
                revert InvalidCaps();
            }
        }

        sessions[session] =
            SessionPolicy({expiresAt: expiresAt, maxPerAction: maxPerAction, maxPerDay: maxPerDay, active: active});

        emit SessionPolicyChanged(session, expiresAt, maxPerAction, maxPerDay, active);
    }

    /// @notice Guardian may only reduce global authority and optionally pause.
    /// @dev There is deliberately no guardian or root function to increase
    ///      these caps after deployment.
    function restrictGlobalCaps(uint96 newPerActionCap, uint96 newDailyCap, bool pause) external onlyGuardian {
        if (newPerActionCap > globalPerActionCap || newDailyCap > globalDailyCap || newPerActionCap > newDailyCap) {
            revert AuthorityExpansion();
        }

        globalPerActionCap = newPerActionCap;
        globalDailyCap = newDailyCap;

        if (pause) {
            emergencyPaused = true;
        }

        emit EmergencyRestricted(newPerActionCap, newDailyCap, emergencyPaused);
    }

    /// @notice Creates an ETH payment claim under session and global policy.
    /// @dev No external call occurs here. Claim liabilities are reserved immediately.
    function sessionCreateClaim(address recipient, uint256 amount) external {
        if (emergencyPaused) revert EmergencyPaused();
        if (amount == 0) revert InvalidAmount();
        if (!recipientAllowed[recipient]) {
            revert RecipientNotAllowed();
        }

        SessionPolicy memory policy = sessions[msg.sender];
        if (!policy.active) revert SessionInactive();
        if (block.timestamp >= policy.expiresAt) {
            revert SessionExpired();
        }

        if (amount > policy.maxPerAction || amount > globalPerActionCap) {
            revert PerActionLimit();
        }

        uint256 day = block.timestamp / 1 days;
        uint256 alreadySpent = spentByDay[msg.sender][day];
        uint256 effectiveDailyCap = policy.maxPerDay;
        if (globalDailyCap < effectiveDailyCap) {
            effectiveDailyCap = globalDailyCap;
        }

        uint256 nextSpent = alreadySpent + amount;
        if (nextSpent > effectiveDailyCap) {
            revert DailyLimit();
        }

        uint256 nextTotalClaimable = totalClaimable + amount;
        if (address(this).balance < LIVENESS_RESERVE_MINIMUM + nextTotalClaimable) {
            revert ReserveViolation();
        }

        spentByDay[msg.sender][day] = nextSpent;
        claimable[recipient] += amount;
        totalClaimable = nextTotalClaimable;

        emit PaymentClaimCreated(msg.sender, recipient, amount, day, nextSpent, nextTotalClaimable);
    }

    /// @notice Withdraws the caller's already-authorized claim.
    /// @dev Existing liabilities remain withdrawable during emergency pause.
    function withdrawClaim() external {
        uint256 amount = claimable[msg.sender];
        if (amount == 0) revert NoClaim();

        claimable[msg.sender] = 0;
        totalClaimable -= amount;

        emit ClaimWithdrawn(msg.sender, amount);

        // Destination is the claim owner (msg.sender), and all claim state is
        // cleared before interaction. Reentrancy can only observe zero claim.
        // forge-lint: disable-next-line(arbitrary-send-eth)
        (bool success,) = payable(msg.sender).call{value: amount}("");
        if (!success) revert TransferFailed();
    }

    function _onlyRootOwner() internal view {
        if (msg.sender != ROOT_OWNER) revert NotRootOwner();
    }

    function _onlyGuardian() internal view {
        if (msg.sender != GUARDIAN) revert NotGuardian();
    }
}
