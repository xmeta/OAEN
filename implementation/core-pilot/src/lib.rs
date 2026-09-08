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
        // Widen the intermediate product; the final value cannot exceed gross_amount.
        let risk_adjusted = (u128::from(self.gross_amount) * u128::from(retained_bps)
            / u128::from(BPS_DENOMINATOR)) as u64;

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GovernanceState {
    Proposed,
    Review,
    Simulated,
    Timelocked,
    ThresholdApproved,
    Active,
}

pub fn advance_governance(
    current: GovernanceState,
    next: GovernanceState,
    now_epoch: u64,
    timelock_not_before_epoch: u64,
) -> Result<(), &'static str> {
    let valid = matches!(
        (current, next),
        (GovernanceState::Proposed, GovernanceState::Review)
            | (GovernanceState::Review, GovernanceState::Simulated)
            | (GovernanceState::Simulated, GovernanceState::Timelocked)
            | (
                GovernanceState::Timelocked,
                GovernanceState::ThresholdApproved
            )
            | (GovernanceState::ThresholdApproved, GovernanceState::Active)
    );

    if !valid {
        return Err("invalid governance state transition");
    }

    if current == GovernanceState::Timelocked && now_epoch < timelock_not_before_epoch {
        return Err("governance timelock has not elapsed");
    }

    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EmergencyLifecycle {
    Active,
    ExpiredAwaitingPostmortem,
    RatifiedAwaitingPostmortem,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmergencyRestriction {
    pub expires_at_epoch: u64,
    pub ratified: bool,
    pub postmortem_recorded: bool,
}

impl EmergencyRestriction {
    pub fn lifecycle(self, now_epoch: u64) -> EmergencyLifecycle {
        if self.postmortem_recorded && (self.ratified || now_epoch >= self.expires_at_epoch) {
            return EmergencyLifecycle::Closed;
        }
        if self.ratified {
            return EmergencyLifecycle::RatifiedAwaitingPostmortem;
        }
        if now_epoch >= self.expires_at_epoch {
            return EmergencyLifecycle::ExpiredAwaitingPostmortem;
        }
        EmergencyLifecycle::Active
    }
}
