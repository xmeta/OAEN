use oaen_core_pilot::{CapitalInput, SettlementState};

#[test]
fn eligible_capital_preserves_large_finalized_balances() {
    for haircut in [0_u16, 1, 5000, 9999, 10000] {
        let capital = CapitalInput {
            gross_amount: u64::MAX,
            settlement: SettlementState::Finalized,
            risk_haircut_bps: haircut,
            protected_liabilities: 42,
        };
        let expected = (u128::from(u64::MAX) * u128::from(10000 - haircut) / 10000) as u64;
        assert_eq!(capital.eligible_capital(), expected.saturating_sub(42));
    }
}
