use oaen_core_pilot::{
    Authority, CapitalInput, PolicyPath, SettlementState, authorize_transition, bounded_spend_cap,
};

#[test]
fn planner_may_reduce_but_not_expand_root_authority() {
    let root = Authority::new(100, ["pay", "compute", "checkpoint"]);

    let reduced = Authority::new(50, ["compute", "checkpoint"]);
    assert_eq!(
        authorize_transition(&root, &reduced, PolicyPath::Planner),
        Ok(())
    );

    let raised_spend = Authority::new(101, ["compute"]);
    assert!(authorize_transition(&root, &raised_spend, PolicyPath::Planner).is_err());

    let extra_capability = Authority::new(10, ["compute", "admin"]);
    assert!(authorize_transition(&root, &extra_capability, PolicyPath::Planner).is_err());
}

#[test]
fn unfinalized_capital_cannot_expand_spend_authority() {
    for requested in [0, 1, 100, 10_000, u32::MAX as u64] {
        for settlement in [SettlementState::Pending, SettlementState::Reverted] {
            let cap = bounded_spend_cap(
                requested,
                CapitalInput {
                    gross_amount: u32::MAX as u64,
                    settlement,
                    risk_haircut_bps: 0,
                    protected_liabilities: 0,
                },
            );
            assert_eq!(cap, 0);
        }
    }
}

#[test]
fn finalized_cap_is_bounded_by_both_request_and_eligible_capital() {
    let capital = CapitalInput {
        gross_amount: 1_000,
        settlement: SettlementState::Finalized,
        risk_haircut_bps: 2_000,
        protected_liabilities: 100,
    };
    assert_eq!(capital.eligible_capital(), 700);
    assert_eq!(bounded_spend_cap(500, capital), 500);
    assert_eq!(bounded_spend_cap(5_000, capital), 700);
}

#[test]
fn emergency_path_is_restrict_only() {
    let current = Authority::new(1_000, ["pay", "compute", "checkpoint"]);

    for spend_cap in [0, 1, 500, 1_000] {
        let proposed = Authority::new(spend_cap, ["compute"]);
        assert_eq!(
            authorize_transition(&current, &proposed, PolicyPath::EmergencyRestrict),
            Ok(())
        );
    }

    let expanded_cap = Authority::new(1_001, ["compute"]);
    assert!(authorize_transition(&current, &expanded_cap, PolicyPath::EmergencyRestrict).is_err());

    let expanded_scope = Authority::new(1, ["compute", "root-admin"]);
    assert!(
        authorize_transition(&current, &expanded_scope, PolicyPath::EmergencyRestrict).is_err()
    );
}

#[test]
fn exhaustive_spend_cap_monotonicity_property() {
    let root = Authority::new(64, ["a", "b", "c"]);
    for candidate in 0..=128 {
        let proposed = Authority::new(candidate, ["a"]);
        let allowed = authorize_transition(&root, &proposed, PolicyPath::Planner).is_ok();
        assert_eq!(allowed, candidate <= root.spend_cap);
    }
}
