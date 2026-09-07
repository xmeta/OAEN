use oaen_core_pilot::{Authority, PolicyPath, authorize_transition};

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
