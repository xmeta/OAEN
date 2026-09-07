#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub const BPS_DENOMINATOR: u64 = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettlementState {
    Pending,
    Finalized,
    Reverted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapitalInput {
    pub gross_amount: u64,
    pub settlement: SettlementState,
    pub risk_haircut_bps: u16,
    pub protected_liabilities: u64,
}

impl CapitalInput {
    pub fn eligible_capital(self) -> u64 {
        if self.settlement != SettlementState::Finalized {
            return 0;
        }

        let haircut_bps = u64::from(self.risk_haircut_bps.min(BPS_DENOMINATOR as u16));
        let retained_bps = BPS_DENOMINATOR - haircut_bps;
        let risk_adjusted = self.gross_amount.saturating_mul(retained_bps) / BPS_DENOMINATOR;

        risk_adjusted.saturating_sub(self.protected_liabilities)
    }
}

pub fn bounded_spend_cap(requested_cap: u64, capital: CapitalInput) -> u64 {
    requested_cap.min(capital.eligible_capital())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authority {
    pub spend_cap: u64,
    pub capabilities: BTreeSet<String>,
}

impl Authority {
    pub fn new(spend_cap: u64, capabilities: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            spend_cap,
            capabilities: capabilities.into_iter().map(Into::into).collect(),
        }
    }

    pub fn is_no_more_permissive_than(&self, root: &Self) -> bool {
        self.spend_cap <= root.spend_cap && self.capabilities.is_subset(&root.capabilities)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyPath {
    Planner,
    EmergencyRestrict,
}

pub fn authorize_transition(
    current: &Authority,
    proposed: &Authority,
    path: PolicyPath,
) -> Result<(), &'static str> {
    if !proposed.is_no_more_permissive_than(current) {
        return Err(match path {
            PolicyPath::Planner => "planner proposal expands root authority",
            PolicyPath::EmergencyRestrict => "emergency path may only reduce authority or exposure",
        });
    }
    Ok(())
}
