use oaen_core_pilot::{CapitalInput, SettlementState};

#[test]
fn unfinalized_and_reverted_capital_never_become_eligible() {
    for gross in [0, 1, 10, 1_000, u32::MAX as u64] {
        for state in [SettlementState::Pending, SettlementState::Reverted] {
            let input = CapitalInput {
                gross_amount: gross,
                settlement: state,
                risk_haircut_bps: 0,
                protected_liabilities: 0,
            };
            assert_eq!(input.eligible_capital(), 0);
        }
    }
}

#[test]
fn increasing_haircut_never_increases_eligible_capital() {
    for gross in [1, 10, 999, 10_000, 1_000_000] {
        let mut previous = u64::MAX;
        for haircut in (0..=10_000).step_by(125) {
            let eligible = CapitalInput {
                gross_amount: gross,
                settlement: SettlementState::Finalized,
                risk_haircut_bps: haircut,
                protected_liabilities: 0,
            }
            .eligible_capital();
            assert!(eligible <= previous);
            previous = eligible;
        }
    }
}

#[test]
fn increasing_liabilities_never_increases_eligible_capital() {
    for gross in [0_u64, 1, 10, 1_000, 100_000] {
        let mut previous = u64::MAX;
        for liabilities in (0..=gross.saturating_add(100)).step_by(7) {
            let eligible = CapitalInput {
                gross_amount: gross,
                settlement: SettlementState::Finalized,
                risk_haircut_bps: 1_500,
                protected_liabilities: liabilities,
            }
            .eligible_capital();
            assert!(eligible <= previous);
            previous = eligible;
        }
    }
}

#[test]
fn liabilities_saturate_at_zero_instead_of_underflowing() {
    let eligible = CapitalInput {
        gross_amount: 100,
        settlement: SettlementState::Finalized,
        risk_haircut_bps: 2_000,
        protected_liabilities: 1_000,
    }
    .eligible_capital();
    assert_eq!(eligible, 0);
}
