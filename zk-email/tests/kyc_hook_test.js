// KYC placement only (client/src/kyc-hook.js): a visible no-op in v1 that never touches the seat, leaf,
// commitment or nullifier. Run: node tests/kyc_hook_test.js   (part of `npm test`)
import { test } from "node:test";
import assert from "node:assert/strict";
import { kycCheckpoint, KYC_STATUS } from "../client/src/kyc-hook.js";

test("v1: the checkpoint answers not_required at the proof and the pledge, and refuses a KYC policy", () => {
  const policy = { required: false, provider: null };
  for (const stage of ["proof", "pledge"]) {
    const r = kycCheckpoint({ kycPolicy: policy, role: "academic", stage });
    assert.deepEqual({ ...r }, { status: KYC_STATUS.NOT_REQUIRED, provider: null, checked_at: null, role: "academic", stage });
    assert.ok(Object.isFrozen(r));
    for (const k of Object.keys(r)) assert.doesNotMatch(k, /seat|leaf|commitment|nullifier|secret/, "nothing about the ballot identity");
  }
  assert.throws(() => kycCheckpoint({ kycPolicy: { required: true, provider: "vendor" }, stage: "pledge" }), /not available in v1/);
  assert.throws(() => kycCheckpoint({ kycPolicy: null, stage: "proof" }), /not available in v1/);
  assert.throws(() => kycCheckpoint({ kycPolicy: policy, stage: "ballot" }), /unknown KYC stage/);
});
