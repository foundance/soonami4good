/**
 * KYC placement only. KYC is not a v1 feature and no provider is integrated.
 *
 * The app calls kycCheckpoint() where the ZK proof and the email proof are handled: after the proof gate
 * accepts a proof (stage "proof") and again right before a vote unit is pledged (stage "pledge"). A later KYC
 * step can require there that the signed-in profile (academic, think tank or public) has been checked before
 * vote units are pledged, which is where fake identities would otherwise buy extra votes.
 *
 * What it may see: the panel's kyc_policy and the account's invited role. What it never sees or changes: the
 * seat, the panel leaf, the identity commitment, the voter secret, the nullifier and the ballot. Nothing it
 * returns goes into the sealed ballot, so the leaf and the nullifier stay exactly as they are and an anonymous
 * ballot stays unlinkable. Matching hooks: kycGate (zk-email/circuits/scripts/panel.js, enrolment) and
 * kyc::pledge_gate (zk-email/relayer/src/accounts/kyc.rs, pledges). Design: zk-email/docs/11 section 6.
 */

export const KYC_STATUS = Object.freeze({ NOT_REQUIRED: "not_required" });
export const KYC_STAGES = Object.freeze(["proof", "pledge"]);

/**
 * v1: always { status: "not_required" }. Throws if the policy asks for KYC (no provider exists, and a ballot
 * must never look checked when it was not); the manifest validator refuses such a policy anyway.
 */
export function kycCheckpoint({ kycPolicy, role = null, stage }) {
  if (!KYC_STAGES.includes(stage)) throw new Error(`unknown KYC stage ${stage}`);
  if (!kycPolicy || kycPolicy.required !== false || kycPolicy.provider !== null) {
    throw new Error("KYC is not available in v1: kyc_policy must be { required: false, provider: null }");
  }
  return Object.freeze({ status: KYC_STATUS.NOT_REQUIRED, provider: null, checked_at: null, role, stage });
}
