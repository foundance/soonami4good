//! Checks a cast before it is queued for the DAO vault or published on the ballot board.
//!
//! The relay holds no verification key, so it cannot check the Groth16 proof; the vault submitter
//! simulates every call before it pays (zk-email/docs/14_GAS_POLICY_VAULT_AND_RESULTS.md). Everything
//! else PanelRegistry.claimAndCastBallot checks without the proof is checked here, so a malformed or
//! foreign cast is refused at once:
//! * 12 public inputs, each a canonical decimal below the BN254 scalar field modulus;
//! * chain id, contract and election epoch of this panel's PanelRegistry (and the panel root, once set);
//! * lane flag 0 or 1, seat number at most 511, seat 0 exactly when the ballot is anonymous;
//! * the voter key is a P-256 point whose four 128-bit limbs are public inputs 3 to 6;
//! * the ballot hash is SHA-256 of the canonical JSON of the ballot payload (the app's canonicalJson),
//!   and the payload names this panel, lane, seat, key and domain;
//! * r and s are in range with low s, and the P-256 signature verifies over the 213 domain-separated
//!   bytes, exactly as the contract rebuilds them.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const N_PUBLIC_INPUTS: usize = 12;
pub const MAX_SEAT_ID: u64 = 511;
/// keccak256("PanelRegistry.BallotVote.v1"), as BALLOT_DOMAIN_PREFIX in PanelRegistry.sol.
pub const BALLOT_DOMAIN_PREFIX: [u8; 32] = hex_literal("d4c7c32fc6edca770a9141c64dc162cefcb8257c9fdfd7f1f6a45bf64a374849");
/// BN254 scalar field modulus r (public inputs must be below it).
const BN254_R: [u8; 32] = hex_literal("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001");
/// P-256 group order n and n / 2 (low-s bound), as P256_N and P256_HALF_N in PanelRegistry.sol.
const P256_N: [u8; 32] = hex_literal("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
const P256_HALF_N: [u8; 32] = hex_literal("7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8");

const fn hex_literal(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex literal"),
    }
}

/// Indices of the public inputs, as PublicSignals in contracts/IGroth16Verifier.sol.
pub mod signal {
    pub const NULLIFIER: usize = 0;
    pub const PANEL_MERKLE_ROOT: usize = 1;
    pub const VOTER_PK_X_HI: usize = 3;
    pub const PUBLIC_SEAT_ID: usize = 7;
    pub const COI_FLAG: usize = 8;
    pub const ELECTION_EPOCH: usize = 9;
    pub const CHAIN_ID: usize = 10;
    pub const VERIFYING_CONTRACT: usize = 11;
}

/// Who pays a cast's gas: the DAO vault (queued, submitted in a batch) or the voter (already sent
/// from the voter's wallet; reported with its transaction hash).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gas {
    Sponsored,
    SelfPaid,
}

impl Gas {
    pub fn as_str(self) -> &'static str {
        match self {
            Gas::Sponsored => "sponsored",
            Gas::SelfPaid => "self_paid",
        }
    }
}

/// POST /api/v1/casts/{panel_id} body. No field for an account, session, email address or time.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CastRequest {
    pub gas: Gas,
    #[serde(default)]
    pub tx_hash: Option<String>,
    pub ballot_hash: String,
    pub ballot_payload: Value,
    pub calldata: Calldata,
}

/// The arguments of PanelRegistry.claimAndCastBallot, as in the sealed bundle's onchain_calldata.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Calldata {
    pub public_inputs: Vec<String>,
    pub proof: SolidityProof,
    pub voter_pubkey: String,
    pub ballot_sig_r: String,
    pub ballot_sig_s: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SolidityProof {
    pub a: [String; 2],
    pub b: [[String; 2]; 2],
    pub c: [String; 2],
}

/// What the queue needs to know about a panel, from its manifest.
#[derive(Debug, Clone)]
pub struct PanelRules {
    pub panel_id: String,
    pub chain_id: u64,
    pub registry: [u8; 20],
    pub election_epoch: u64,
    pub panel_merkle_root: Option<[u8; 32]>,
    /// Whether the DAO vault sponsors casts in lane 0 (scientific) and lane 1 (stakeholder).
    pub sponsored: [bool; 2],
}

/// A cast that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidCast {
    /// 0x + 64 lower-case hex of public input 0.
    pub nullifier: String,
    pub coi_flag: u8,
    pub gas: Gas,
    pub tx_hash: Option<String>,
    /// What the board stores and publishes once the ballot is on-chain.
    pub stored_json: String,
}

/// Published form of a cast (the stored JSON).
#[derive(Debug, Serialize, Deserialize)]
pub struct StoredCast {
    pub ballot_hash: String,
    pub ballot_payload: Value,
    pub calldata: Calldata,
}

// ---------------------------------------------------------------------------------------
// Small helpers on 256-bit big-endian values
// ---------------------------------------------------------------------------------------

/// Canonical decimal (no sign, no leading zeros) to 32 big-endian bytes; None if it overflows 256 bits.
pub fn decimal_to_be32(s: &str) -> Option<[u8; 32]> {
    if s.is_empty() || s.len() > 78 || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    let mut out = [0u8; 32];
    for d in s.bytes() {
        let mut carry = u32::from(d - b'0');
        for byte in out.iter_mut().rev() {
            let v = u32::from(*byte) * 10 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(out)
}

/// 0x + exactly `2 * N` hex digits (either case) to N bytes.
pub fn hex_bytes<const N: usize>(s: &str) -> Option<[u8; N]> {
    let h = s.strip_prefix("0x")?;
    if h.len() != 2 * N {
        return None;
    }
    let v = hex::decode(h).ok()?;
    v.try_into().ok()
}

fn be32_from_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

fn is_zero(v: &[u8]) -> bool {
    v.iter().all(|b| *b == 0)
}

fn small(v: &[u8; 32]) -> Option<u64> {
    is_zero(&v[..24]).then(|| u64::from_be_bytes(v[24..].try_into().unwrap()))
}

/// The panel root as written in a manifest: 0x hex (up to 64 digits) or decimal.
pub fn parse_field(s: &str) -> Option<[u8; 32]> {
    if let Some(h) = s.strip_prefix("0x") {
        if h.is_empty() || h.len() > 64 {
            return None;
        }
        let padded = format!("{h:0>64}");
        let v = hex::decode(padded).ok()?;
        return v.try_into().ok();
    }
    decimal_to_be32(s)
}

/// The app's canonicalJson (Scientific_Vote_App.html): object keys sorted, no whitespace, strings and
/// numbers as JSON.stringify writes them. Payload numbers must be integers (JSON.stringify and
/// serde_json agree on those); anything else is refused.
pub fn canonical_json(v: &Value) -> Result<String, &'static str> {
    Ok(match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                n.to_string()
            } else {
                return Err("ballot payload numbers must be integers");
            }
        }
        Value::String(s) => serde_json::to_string(s).map_err(|_| "unencodable string")?,
        Value::Array(items) => {
            let parts = items.iter().map(canonical_json).collect::<Result<Vec<_>, _>>()?;
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            // JavaScript sorts keys by UTF-16 code units; for keys outside the BMP that differs from
            // byte order, so refuse them rather than guess.
            if keys.iter().any(|k| k.chars().any(|c| c as u32 > 0xFFFF)) {
                return Err("ballot payload keys must be in the Basic Multilingual Plane");
            }
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let mut parts = Vec::with_capacity(keys.len());
            for k in keys {
                parts.push(format!("{}:{}", serde_json::to_string(k).map_err(|_| "unencodable key")?, canonical_json(&map[k])?));
            }
            format!("{{{}}}", parts.join(","))
        }
    })
}

/// The 213 bytes PanelRegistry hashes with SHA-256 and the voter key signs (SV-11, SV-15).
pub fn domain_separated_bytes(chain_id: u64, registry: &[u8; 20], epoch: u64, nullifier: &[u8; 32], seat: u64, coi: u8, ballot_hash: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(213);
    out.extend_from_slice(&BALLOT_DOMAIN_PREFIX);
    out.extend_from_slice(&be32_from_u64(chain_id));
    out.extend_from_slice(registry);
    out.extend_from_slice(&be32_from_u64(epoch));
    out.extend_from_slice(nullifier);
    out.extend_from_slice(&be32_from_u64(seat));
    out.push(coi);
    out.extend_from_slice(ballot_hash);
    out
}

fn payload_str<'a>(p: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(p, |v, k| v.get(*k)).and_then(Value::as_str)
}

fn payload_u64(p: &Value, path: &[&str]) -> Option<u64> {
    path.iter().try_fold(p, |v, k| v.get(*k)).and_then(Value::as_u64)
}

/// Runs every check. Error messages are fixed descriptions and never echo the request.
pub fn validate(req: CastRequest, rules: &PanelRules) -> Result<ValidCast, &'static str> {
    let CastRequest { gas, tx_hash, ballot_hash, ballot_payload, calldata } = req;
    let c = &calldata;

    // Public inputs.
    if c.public_inputs.len() != N_PUBLIC_INPUTS {
        return Err("expected 12 public inputs");
    }
    let mut inputs = [[0u8; 32]; N_PUBLIC_INPUTS];
    for (i, s) in c.public_inputs.iter().enumerate() {
        let v = decimal_to_be32(s).ok_or("public inputs must be canonical decimal strings")?;
        if v >= BN254_R {
            return Err("a public input is not below the BN254 scalar field modulus");
        }
        inputs[i] = v;
    }
    if small(&inputs[signal::CHAIN_ID]) != Some(rules.chain_id) {
        return Err("chain id does not match this panel's PanelRegistry");
    }
    let contract = &inputs[signal::VERIFYING_CONTRACT];
    if !is_zero(&contract[..12]) || contract[12..] != rules.registry {
        return Err("verifying contract does not match this panel's PanelRegistry");
    }
    if small(&inputs[signal::ELECTION_EPOCH]) != Some(rules.election_epoch) {
        return Err("election epoch does not match this panel");
    }
    if let Some(root) = rules.panel_merkle_root {
        if inputs[signal::PANEL_MERKLE_ROOT] != root {
            return Err("panel Merkle root does not match this panel");
        }
    }
    let coi = match small(&inputs[signal::COI_FLAG]) {
        Some(0) => 0u8,
        Some(1) => 1u8,
        _ => return Err("lane flag must be 0 or 1"),
    };
    let seat = small(&inputs[signal::PUBLIC_SEAT_ID]).filter(|s| *s <= MAX_SEAT_ID).ok_or("seat number out of range")?;
    let nullifier = inputs[signal::NULLIFIER];

    // Voter key and its limbs.
    let pubkey = hex_bytes::<65>(&c.voter_pubkey).ok_or("voter key must be a 65-byte uncompressed P-256 point")?;
    let key = VerifyingKey::from_sec1_bytes(&pubkey).map_err(|_| "voter key is not a P-256 point")?;
    if pubkey[0] != 0x04 {
        return Err("voter key must be uncompressed");
    }
    for (k, chunk) in pubkey[1..].chunks(16).enumerate() {
        let limb = &inputs[signal::VOTER_PK_X_HI + k];
        if !is_zero(&limb[..16]) || limb[16..] != *chunk {
            return Err("voter key does not match the public inputs");
        }
    }

    // Signature range (SV-10, SV-16).
    let r = hex_bytes::<32>(&c.ballot_sig_r).ok_or("signature r must be 32 bytes")?;
    let s = hex_bytes::<32>(&c.ballot_sig_s).ok_or("signature s must be 32 bytes")?;
    if is_zero(&r) || r >= P256_N || is_zero(&s) || s > P256_HALF_N {
        return Err("signature out of range or not low-s");
    }

    // Proof format (the values are checked by the verifier when the vault simulates the call).
    let words = c.proof.a.iter().chain(c.proof.b.iter().flatten()).chain(c.proof.c.iter());
    for w in words {
        hex_bytes::<32>(w).ok_or("proof values must be 0x and 64 hex digits")?;
    }

    // Ballot hash and payload.
    let hash = hex_bytes::<32>(&ballot_hash).ok_or("ballot hash must be 0x and 64 hex digits")?;
    let canonical = canonical_json(&ballot_payload)?;
    let computed: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
    if computed != hash {
        return Err("ballot hash is not SHA-256 of the canonical ballot payload");
    }
    let p = &ballot_payload;
    let lane = payload_str(p, &["lane"]).ok_or("ballot payload has no lane")?;
    let expected_lane = if coi == 0 { "sci" } else { "stk" };
    let registry_hex = format!("0x{}", hex::encode(rules.registry));
    let checks = [
        (payload_str(p, &["panel_id"]) == Some(rules.panel_id.as_str()), "ballot payload names another panel"),
        (lane == expected_lane, "ballot payload lane does not match the lane flag"),
        (payload_u64(p, &["public_seat_id"]) == Some(seat), "ballot payload seat does not match the public inputs"),
        (p.get("is_anonymous").and_then(Value::as_bool) == Some(seat == 0), "an anonymous ballot has seat 0, a named ballot its seat"),
        (payload_str(p, &["voter_ephemeral_pubkey"]).map(str::to_ascii_lowercase) == Some(c.voter_pubkey.to_ascii_lowercase()), "ballot payload voter key differs"),
        (payload_u64(p, &["domain", "chainId"]) == Some(rules.chain_id), "ballot payload chain id differs"),
        (payload_str(p, &["domain", "verifyingContract"]).map(str::to_ascii_lowercase) == Some(registry_hex), "ballot payload contract differs"),
        (payload_u64(p, &["domain", "electionEpoch"]) == Some(rules.election_epoch), "ballot payload election epoch differs"),
    ];
    if let Some((_, why)) = checks.iter().find(|(ok, _)| !ok) {
        return Err(why);
    }

    // The P-256 signature over the domain-separated bytes.
    let msg = domain_separated_bytes(rules.chain_id, &rules.registry, rules.election_epoch, &nullifier, seat, coi, &hash);
    let mut rs = [0u8; 64];
    rs[..32].copy_from_slice(&r);
    rs[32..].copy_from_slice(&s);
    let sig = Signature::from_slice(&rs).map_err(|_| "malformed signature")?;
    key.verify(&msg, &sig).map_err(|_| "the ballot signature does not verify")?;

    // Who pays.
    let tx_hash = match gas {
        Gas::Sponsored => {
            if !rules.sponsored[usize::from(coi)] {
                return Err("the DAO vault does not sponsor this lane: its voters pay their own gas");
            }
            if tx_hash.is_some() {
                return Err("a sponsored cast has no transaction hash yet");
            }
            None
        }
        Gas::SelfPaid => {
            let t = tx_hash.ok_or("a self-paid cast needs the transaction hash")?;
            hex_bytes::<32>(&t).ok_or("transaction hash must be 0x and 64 hex digits")?;
            Some(t.to_ascii_lowercase())
        }
    };

    let stored = StoredCast { ballot_hash: format!("0x{}", hex::encode(hash)), ballot_payload, calldata };
    Ok(ValidCast {
        nullifier: format!("0x{}", hex::encode(nullifier)),
        coi_flag: coi,
        gas,
        tx_hash,
        stored_json: serde_json::to_string(&stored).map_err(|_| "unencodable cast")?,
    })
}

#[cfg(test)]
pub(crate) mod testkit {
    //! Builds valid casts the way the app seals a ballot, with a software P-256 key.
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use rand::rngs::OsRng;
    use serde_json::json;

    pub const CHAIN_ID: u64 = 31337;
    pub const REGISTRY: &str = "0x00000000000000000000000000000000000c0de1";
    pub const EPOCH: u64 = 202610;

    pub fn rules(panel_id: &str) -> PanelRules {
        PanelRules {
            panel_id: panel_id.into(),
            chain_id: CHAIN_ID,
            registry: hex_bytes::<20>(REGISTRY).unwrap(),
            election_epoch: EPOCH,
            panel_merkle_root: None,
            sponsored: [true, true],
        }
    }

    fn to_decimal(be: &[u8]) -> String {
        // Repeated division by 10 of a big-endian byte string.
        let mut n = be.to_vec();
        let mut digits = Vec::new();
        while n.iter().any(|b| *b != 0) {
            let mut rem = 0u32;
            for b in n.iter_mut() {
                let v = (rem << 8) | u32::from(*b);
                *b = (v / 10) as u8;
                rem = v % 10;
            }
            digits.push(b'0' + rem as u8);
        }
        if digits.is_empty() {
            return "0".into();
        }
        digits.reverse();
        String::from_utf8(digits).unwrap()
    }

    /// A sealed cast for `panel_id` in lane `coi` with seat `seat` (0: anonymous) and a random nullifier.
    pub fn cast(panel_id: &str, coi: u8, seat: u64, gas: Gas) -> Value {
        let key = SigningKey::random(&mut OsRng);
        let point = key.verifying_key().to_encoded_point(false);
        let pubkey = point.as_bytes().to_vec();
        let pubkey_hex = format!("0x{}", hex::encode(&pubkey));
        let mut nullifier = crate::accounts::sessions::random_bytes::<32>();
        nullifier[0] &= 0x0f; // below the field modulus
        let payload = json!({
            "domain": { "name": "PanelRegistry.BallotVote.v1", "chainId": CHAIN_ID, "verifyingContract": REGISTRY, "electionEpoch": EPOCH, "merkleRoot": null },
            "panel_id": panel_id,
            "manifest_revision": 1,
            "manifest_sha256": "00".repeat(32),
            "lane": if coi == 0 { "sci" } else { "stk" },
            "is_anonymous": seat == 0,
            "public_seat_id": seat,
            "stakeholder_disclosure": null,
            "voter_ephemeral_pubkey": pubkey_hex,
            "votes": [ { "statement_id": "ai-01", "statement_text": "Statement \"one\".", "position": 7, "strength_weight": "con", "rationale": "Why: ü." } ],
        });
        let hash: [u8; 32] = Sha256::digest(canonical_json(&payload).unwrap().as_bytes()).into();
        let registry = hex_bytes::<20>(REGISTRY).unwrap();
        let msg = domain_separated_bytes(CHAIN_ID, &registry, EPOCH, &nullifier, seat, coi, &hash);
        let sig: Signature = key.sign(&msg);
        let sig = sig.normalize_s().unwrap_or(sig);
        let bytes = sig.to_bytes();
        let mut inputs = vec![to_decimal(&nullifier), "0".into(), "12345".into()];
        for chunk in pubkey[1..].chunks(16) {
            inputs.push(to_decimal(chunk));
        }
        let mut contract = [0u8; 32];
        contract[12..].copy_from_slice(&registry);
        inputs.extend([seat.to_string(), coi.to_string(), EPOCH.to_string(), CHAIN_ID.to_string(), to_decimal(&contract)]);
        let word = |i: u8| format!("0x{}", hex::encode([i; 32]));
        let mut body = json!({
            "gas": gas.as_str(),
            "ballot_hash": format!("0x{}", hex::encode(hash)),
            "ballot_payload": payload,
            "calldata": {
                "public_inputs": inputs,
                "proof": { "a": [word(1), word(2)], "b": [[word(3), word(4)], [word(5), word(6)]], "c": [word(7), word(8)] },
                "voter_pubkey": pubkey_hex,
                "ballot_sig_r": format!("0x{}", hex::encode(&bytes[..32])),
                "ballot_sig_s": format!("0x{}", hex::encode(&bytes[32..])),
            }
        });
        if gas == Gas::SelfPaid {
            body["tx_hash"] = json!(format!("0x{}", "ab".repeat(32)));
        }
        body
    }

    pub fn request(v: &Value) -> CastRequest {
        serde_json::from_value(v.clone()).unwrap()
    }
}


#[cfg(test)]
#[path = "validate_tests.rs"]
mod tests;
