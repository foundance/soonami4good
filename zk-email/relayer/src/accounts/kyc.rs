//! KYC placement only. KYC is not a v1 feature and no provider is integrated.
//!
//! This is the relay side of the hook: `pledge_gate` runs before every pledge, so a later KYC step can
//! require a checked profile (academic, think tank or public) before vote units are pledged, which is
//! where fake identities would otherwise buy extra votes. It sees the account and the panel only. It
//! never sees a seat, a panel leaf, an identity commitment or a nullifier, and it changes none of
//! them: uniqueness on-chain still comes from the nullifier, unlinkability from the voter secret.
//! The app has the matching hook (zk-email/client/src/kyc-hook.js) where the proofs are handled, and
//! the coordinator's enrolment has `kycGate` (zk-email/circuits/scripts/panel.js). Design:
//! zk-email/docs/11_ACCOUNTS_PLEDGES_AND_PRIVACY.md section 6.

/// What the gate decided. v1 has one answer. A later variant (say `Required`) makes every caller's
/// `match` fail to compile until it handles the new case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KycDecision {
    /// v1: no KYC is required for any role.
    NotRequired,
}

/// Called before a pledge. v1: always `NotRequired` (no provider, manifest `kyc_policy.required` is
/// false and the validator refuses anything else).
pub fn pledge_gate(_profile_id: &str, _panel_id: &str) -> KycDecision {
    KycDecision::NotRequired
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_requires_no_kyc() {
        assert_eq!(pledge_gate("p", "ai-2026-q4"), KycDecision::NotRequired);
    }
}
