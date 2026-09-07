use oaen_core_pilot::{CapitalInput, SettlementState};

fn state_name(state: SettlementState) -> &'static str {
    match state {
        SettlementState::Pending => "pending",
        SettlementState::Finalized => "finalized",
        SettlementState::Reverted => "reverted",
    }
}

fn main() {
    let vectors = [
        CapitalInput {
            gross_amount: 1_000,
            settlement: SettlementState::Pending,
            risk_haircut_bps: 0,
            protected_liabilities: 0,
        },
        CapitalInput {
            gross_amount: 1_000,
            settlement: SettlementState::Finalized,
            risk_haircut_bps: 1_500,
            protected_liabilities: 100,
        },
        CapitalInput {
            gross_amount: 1_000,
            settlement: SettlementState::Reverted,
            risk_haircut_bps: 0,
            protected_liabilities: 0,
        },
        CapitalInput {
            gross_amount: 1_000,
            settlement: SettlementState::Finalized,
            risk_haircut_bps: 10_000,
            protected_liabilities: 0,
        },
    ];

    println!("{{\"schema\":\"oaen-c1-evidence/1\",\"vectors\":[");
    for (i, v) in vectors.iter().enumerate() {
        let comma = if i + 1 == vectors.len() { "" } else { "," };
        println!(
            "{{\"gross_amount\":{},\"settlement\":\"{}\",\"risk_haircut_bps\":{},\"protected_liabilities\":{},\"eligible_capital\":{}}}{}",
            v.gross_amount,
            state_name(v.settlement),
            v.risk_haircut_bps,
            v.protected_liabilities,
            v.eligible_capital(),
            comma
        );
    }
    println!("]}}");
}
