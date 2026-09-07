use oaen_core_pilot::{
    Authority, EmergencyLifecycle, EmergencyRestriction, GovernanceState, PolicyPath,
    advance_governance, authorize_transition,
};

#[test]
fn normal_governance_must_follow_each_state_in_order() {
    use GovernanceState::*;

    let path = [
        (Proposed, Review),
        (Review, Simulated),
        (Simulated, Timelocked),
        (Timelocked, ThresholdApproved),
        (ThresholdApproved, Active),
    ];

    for (from, to) in path {
        assert_eq!(advance_governance(from, to, 100, 100), Ok(()));
    }
}

#[test]
fn normal_governance_rejects_state_skips_and_backtracking() {
    use GovernanceState::*;

    for (from, to) in [
        (Proposed, Active),
        (Review, Timelocked),
        (Simulated, Active),
        (ThresholdApproved, Review),
        (Active, Proposed),
    ] {
        assert!(advance_governance(from, to, 1_000, 0).is_err());
    }
}

#[test]
fn timelock_cannot_be_bypassed() {
    use GovernanceState::*;

    assert!(advance_governance(Timelocked, ThresholdApproved, 99, 100).is_err());

    assert_eq!(
        advance_governance(Timelocked, ThresholdApproved, 100, 100),
        Ok(())
    );
}

#[test]
fn emergency_governance_is_restrict_only() {
    let current = Authority::new(100, ["pay", "compute", "checkpoint"]);

    let restricted = Authority::new(20, ["compute"]);
    assert_eq!(
        authorize_transition(&current, &restricted, PolicyPath::EmergencyRestrict),
        Ok(())
    );

    let expanded_spend = Authority::new(101, ["compute"]);
    assert!(
        authorize_transition(&current, &expanded_spend, PolicyPath::EmergencyRestrict).is_err()
    );

    let expanded_scope = Authority::new(20, ["compute", "root-admin"]);
    assert!(
        authorize_transition(&current, &expanded_scope, PolicyPath::EmergencyRestrict).is_err()
    );
}

#[test]
fn emergency_expiry_requires_postmortem_to_close() {
    let emergency = EmergencyRestriction {
        expires_at_epoch: 100,
        ratified: false,
        postmortem_recorded: false,
    };
    assert_eq!(emergency.lifecycle(99), EmergencyLifecycle::Active);
    assert_eq!(
        emergency.lifecycle(100),
        EmergencyLifecycle::ExpiredAwaitingPostmortem
    );

    let closed = EmergencyRestriction {
        postmortem_recorded: true,
        ..emergency
    };
    assert_eq!(closed.lifecycle(100), EmergencyLifecycle::Closed);
}

#[test]
fn emergency_ratification_still_requires_postmortem() {
    let emergency = EmergencyRestriction {
        expires_at_epoch: 1_000,
        ratified: true,
        postmortem_recorded: false,
    };
    assert_eq!(
        emergency.lifecycle(10),
        EmergencyLifecycle::RatifiedAwaitingPostmortem
    );

    let closed = EmergencyRestriction {
        postmortem_recorded: true,
        ..emergency
    };
    assert_eq!(closed.lifecycle(10), EmergencyLifecycle::Closed);
}
