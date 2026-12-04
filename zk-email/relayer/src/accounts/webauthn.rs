//! Passkey (WebAuthn Level 2) checks for the relay. ES256 (P-256) credentials only.
//!
//! Attestation: the relay asks for `attestation: "none"` and does NOT verify the attestation
//! statement of whatever format the browser returns (for format "none" the statement must be
//! empty). The relay does not want to learn the authenticator model, and it does not restrict
//! which authenticators may be used, so the credential public key is accepted as in the "none"
//! conveyance (WebAuthn section 7.1). Freshness and binding come from the single-use challenge,
//! the exact origin and the RP id hash.
//!
//! Signatures: ES256 over `authenticatorData || SHA-256(clientDataJSON)`, DER encoded. High-S
//! signatures are accepted (authenticators produce them half of the time).

use super::cbor::{self, Value};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt;

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_AT: u8 = 0x40;
pub const FLAG_ED: u8 = 0x80;
/// COSE algorithm identifier of ES256.
pub const COSE_ALG_ES256: i128 = -7;
/// WebAuthn caps credential ids at 1023 bytes.
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

#[derive(Debug, Clone)]
pub struct RelyingParty {
    /// RP id: the app's registrable domain (not the relay's).
    pub id: String,
    pub name: String,
    /// Exact app origins accepted in clientDataJSON.
    pub origins: Vec<String>,
    /// Require the UV flag (biometric or PIN), not only user presence.
    pub require_uv: bool,
}

impl RelyingParty {
    pub fn id_hash(&self) -> [u8; 32] {
        Sha256::digest(self.id.as_bytes()).into()
    }

    pub fn user_verification(&self) -> &'static str {
        if self.require_uv {
            "required"
        } else {
            "preferred"
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebauthnError {
    Encoding,
    ClientData,
    WrongType,
    ChallengeMismatch,
    OriginNotAllowed,
    CrossOrigin,
    AttestationObject,
    AuthData,
    RpIdMismatch,
    UserNotPresent,
    UserNotVerified,
    CredentialIdMismatch,
    UnsupportedKey,
    BadSignature,
    SignCountRegression,
}

impl fmt::Display for WebauthnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            WebauthnError::Encoding => "malformed base64url field",
            WebauthnError::ClientData => "malformed clientDataJSON",
            WebauthnError::WrongType => "wrong clientData type",
            WebauthnError::ChallengeMismatch => "challenge mismatch",
            WebauthnError::OriginNotAllowed => "origin not allowed",
            WebauthnError::CrossOrigin => "cross-origin ceremonies are not accepted",
            WebauthnError::AttestationObject => "malformed attestation object",
            WebauthnError::AuthData => "malformed authenticator data",
            WebauthnError::RpIdMismatch => "RP id hash mismatch",
            WebauthnError::UserNotPresent => "user presence flag not set",
            WebauthnError::UserNotVerified => "user verification required",
            WebauthnError::CredentialIdMismatch => "credential id mismatch",
            WebauthnError::UnsupportedKey => "unsupported credential key (ES256 P-256 only)",
            WebauthnError::BadSignature => "invalid signature",
            WebauthnError::SignCountRegression => "signature counter did not increase",
        };
        f.write_str(s)
    }
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// base64url without padding (a trailing '=' padding is tolerated and stripped).
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, WebauthnError> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).map_err(|_| WebauthnError::Encoding)
}

/// Constant-time comparison for equal-length inputs (a length mismatch returns false at once).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

fn check_client_data(rp: &RelyingParty, kind: &str, challenge: &[u8], client_data_json: &[u8]) -> Result<(), WebauthnError> {
    let cd: ClientData = serde_json::from_slice(client_data_json).map_err(|_| WebauthnError::ClientData)?;
    if cd.kind != kind {
        return Err(WebauthnError::WrongType);
    }
    let presented = b64url_decode(&cd.challenge).map_err(|_| WebauthnError::ChallengeMismatch)?;
    if !ct_eq(&presented, challenge) {
        return Err(WebauthnError::ChallengeMismatch);
    }
    if !rp.origins.contains(&cd.origin) {
        return Err(WebauthnError::OriginNotAllowed);
    }
    if cd.cross_origin == Some(true) {
        return Err(WebauthnError::CrossOrigin);
    }
    Ok(())
}

pub struct AuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    /// (credential id, SEC1 uncompressed public key) when attested credential data is present.
    pub credential: Option<(Vec<u8>, Vec<u8>)>,
}

/// Parses authenticator data. `attested` says whether attested credential data must be present
/// (registration) or absent (assertion). Extensions, if flagged, must be one CBOR map. No bytes
/// may follow.
pub fn parse_auth_data(data: &[u8], attested: bool) -> Result<AuthData, WebauthnError> {
    use WebauthnError::AuthData as E;
    if data.len() < 37 {
        return Err(E);
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&data[..32]);
    let flags = data[32];
    let sign_count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    let mut pos = 37;

    if (flags & FLAG_AT != 0) != attested {
        return Err(E);
    }
    let mut credential = None;
    if attested {
        // aaguid (16 bytes, ignored: attestation is not used), then the credential id length.
        let len_bytes = data.get(pos + 16..pos + 18).ok_or(E)?;
        let id_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
        pos += 18;
        if id_len == 0 || id_len > MAX_CREDENTIAL_ID_LEN {
            return Err(E);
        }
        let id = data.get(pos..pos + id_len).ok_or(E)?.to_vec();
        pos += id_len;
        let (key, used) = cbor::decode_prefix(data.get(pos..).ok_or(E)?).map_err(|_| WebauthnError::UnsupportedKey)?;
        pos += used;
        credential = Some((id, cose_es256_to_sec1(&key)?));
    }
    if flags & FLAG_ED != 0 {
        let (ext, used) = cbor::decode_prefix(data.get(pos..).ok_or(E)?).map_err(|_| E)?;
        if ext.as_map().is_none() {
            return Err(E);
        }
        pos += used;
    }
    if pos != data.len() {
        return Err(E);
    }
    Ok(AuthData { rp_id_hash, flags, sign_count, credential })
}

/// COSE_Key (RFC 9053) for ES256: kty 2 (EC2), alg -7, crv 1 (P-256), 32-byte x and y on the curve.
fn cose_es256_to_sec1(key: &Value) -> Result<Vec<u8>, WebauthnError> {
    use WebauthnError::UnsupportedKey as E;
    if key.get_int_key(1).and_then(Value::as_int) != Some(2) {
        return Err(E);
    }
    if key.get_int_key(3).and_then(Value::as_int) != Some(COSE_ALG_ES256) {
        return Err(E);
    }
    if key.get_int_key(-1).and_then(Value::as_int) != Some(1) {
        return Err(E);
    }
    let coord = |label: i128| key.get_int_key(label).and_then(Value::as_bytes).filter(|b| b.len() == 32).ok_or(E);
    let (x, y) = (coord(-2)?, coord(-3)?);
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(x);
    sec1.extend_from_slice(y);
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| E)?;
    Ok(sec1)
}

fn check_rp_and_flags(rp: &RelyingParty, ad: &AuthData) -> Result<(), WebauthnError> {
    if !ct_eq(&ad.rp_id_hash, &rp.id_hash()) {
        return Err(WebauthnError::RpIdMismatch);
    }
    if ad.flags & FLAG_UP == 0 {
        return Err(WebauthnError::UserNotPresent);
    }
    if rp.require_uv && ad.flags & FLAG_UV == 0 {
        return Err(WebauthnError::UserNotVerified);
    }
    Ok(())
}

#[derive(Debug)]
pub struct NewCredential {
    pub credential_id: Vec<u8>,
    /// SEC1 uncompressed P-256 point (65 bytes).
    pub public_key: Vec<u8>,
    pub sign_count: u32,
}

/// Registration ceremony (navigator.credentials.create) checks.
pub fn verify_registration(
    rp: &RelyingParty,
    challenge: &[u8],
    client_data_json: &[u8],
    attestation_object: &[u8],
    raw_id: &[u8],
) -> Result<NewCredential, WebauthnError> {
    check_client_data(rp, "webauthn.create", challenge, client_data_json)?;
    let att = cbor::decode_exact(attestation_object).map_err(|_| WebauthnError::AttestationObject)?;
    let fmt = att.get_text_key("fmt").and_then(Value::as_text).ok_or(WebauthnError::AttestationObject)?;
    let stmt = att.get_text_key("attStmt").and_then(Value::as_map).ok_or(WebauthnError::AttestationObject)?;
    if fmt == "none" && !stmt.is_empty() {
        return Err(WebauthnError::AttestationObject);
    }
    let auth_data = att.get_text_key("authData").and_then(Value::as_bytes).ok_or(WebauthnError::AttestationObject)?;
    let ad = parse_auth_data(auth_data, true)?;
    check_rp_and_flags(rp, &ad)?;
    let (credential_id, public_key) = ad.credential.ok_or(WebauthnError::AuthData)?;
    if !ct_eq(&credential_id, raw_id) {
        return Err(WebauthnError::CredentialIdMismatch);
    }
    Ok(NewCredential { credential_id, public_key, sign_count: ad.sign_count })
}

/// Authentication ceremony (navigator.credentials.get) checks. Returns the new signature counter.
pub fn verify_assertion(
    rp: &RelyingParty,
    challenge: &[u8],
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature_der: &[u8],
    public_key_sec1: &[u8],
) -> Result<u32, WebauthnError> {
    check_client_data(rp, "webauthn.get", challenge, client_data_json)?;
    let ad = parse_auth_data(authenticator_data, false)?;
    check_rp_and_flags(rp, &ad)?;
    let key = VerifyingKey::from_sec1_bytes(public_key_sec1).map_err(|_| WebauthnError::UnsupportedKey)?;
    let sig = Signature::from_der(signature_der).map_err(|_| WebauthnError::BadSignature)?;
    let mut msg = Vec::with_capacity(authenticator_data.len() + 32);
    msg.extend_from_slice(authenticator_data);
    msg.extend_from_slice(&Sha256::digest(client_data_json));
    key.verify(&msg, &sig).map_err(|_| WebauthnError::BadSignature)?;
    Ok(ad.sign_count)
}

/// Signature counter rule: authenticators without a counter always report 0, and that is
/// accepted while the stored value is also 0. Otherwise the counter must strictly increase, which
/// flags a cloned authenticator.
pub fn check_sign_count(stored: u32, presented: u32) -> Result<(), WebauthnError> {
    if (stored == 0 && presented == 0) || presented > stored {
        Ok(())
    } else {
        Err(WebauthnError::SignCountRegression)
    }
}

#[cfg(test)]
pub(crate) mod testkit {
    //! Software authenticator and a tiny CBOR encoder, shared by the account tests.
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use rand::rngs::OsRng;
    use rand::RngCore;

    pub fn head(major: u8, n: u64) -> Vec<u8> {
        let m = major << 5;
        if n < 24 {
            vec![m | n as u8]
        } else if n <= 0xff {
            vec![m | 24, n as u8]
        } else if n <= 0xffff {
            let mut v = vec![m | 25];
            v.extend_from_slice(&(n as u16).to_be_bytes());
            v
        } else if n <= 0xffff_ffff {
            let mut v = vec![m | 26];
            v.extend_from_slice(&(n as u32).to_be_bytes());
            v
        } else {
            let mut v = vec![m | 27];
            v.extend_from_slice(&n.to_be_bytes());
            v
        }
    }

    pub fn int(i: i64) -> Vec<u8> {
        if i >= 0 {
            head(0, i as u64)
        } else {
            head(1, (-1 - i) as u64)
        }
    }

    pub fn bytes(b: &[u8]) -> Vec<u8> {
        let mut v = head(2, b.len() as u64);
        v.extend_from_slice(b);
        v
    }

    pub fn text(s: &str) -> Vec<u8> {
        let mut v = head(3, s.len() as u64);
        v.extend_from_slice(s.as_bytes());
        v
    }

    pub fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut v = head(5, entries.len() as u64);
        for (k, val) in entries {
            v.extend_from_slice(k);
            v.extend_from_slice(val);
        }
        v
    }

    pub struct SoftAuthenticator {
        pub key: SigningKey,
        pub credential_id: Vec<u8>,
        pub sign_count: u32,
        pub user_handle: Vec<u8>,
    }

    impl SoftAuthenticator {
        pub fn new() -> Self {
            let mut id = vec![0u8; 16];
            OsRng.fill_bytes(&mut id);
            Self { key: SigningKey::random(&mut OsRng), credential_id: id, sign_count: 0, user_handle: Vec::new() }
        }

        pub fn cose_key_with_alg(&self, alg: i64) -> Vec<u8> {
            let p = self.key.verifying_key().to_encoded_point(false);
            map(&[
                (int(1), int(2)),
                (int(3), int(alg)),
                (int(-1), int(1)),
                (int(-2), bytes(p.x().unwrap())),
                (int(-3), bytes(p.y().unwrap())),
            ])
        }

        pub fn auth_data(&self, rp_id: &str, flags: u8, cose_key: Option<&[u8]>) -> Vec<u8> {
            let mut d = Sha256::digest(rp_id.as_bytes()).to_vec();
            d.push(flags);
            d.extend_from_slice(&self.sign_count.to_be_bytes());
            if let Some(cose) = cose_key {
                d.extend_from_slice(&[0u8; 16]);
                d.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
                d.extend_from_slice(&self.credential_id);
                d.extend_from_slice(cose);
            }
            d
        }

        pub fn attestation_object(&self, auth_data: &[u8]) -> Vec<u8> {
            map(&[(text("fmt"), text("none")), (text("attStmt"), map(&[])), (text("authData"), bytes(auth_data))])
        }

        /// DER ES256 signature over authenticatorData || SHA-256(clientDataJSON).
        pub fn sign(&self, auth_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
            let mut msg = auth_data.to_vec();
            msg.extend_from_slice(&Sha256::digest(client_data_json));
            let sig: Signature = self.key.sign(&msg);
            sig.to_der().as_bytes().to_vec()
        }
    }

    pub fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "type": kind, "challenge": b64url_encode(challenge), "origin": origin, "crossOrigin": false
        }))
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;
    use p256::elliptic_curve::ops::Reduce;
    use p256::{FieldBytes, Scalar};

    const ORIGIN: &str = "https://app.example";

    fn rp(require_uv: bool) -> RelyingParty {
        RelyingParty { id: "app.example".into(), name: "Scientific Vote".into(), origins: vec![ORIGIN.into()], require_uv }
    }

    const CHALLENGE: [u8; 32] = [7u8; 32];
    const ALL_FLAGS: u8 = FLAG_UP | FLAG_UV;

    fn registration(a: &SoftAuthenticator, rp_id: &str, flags: u8, kind: &str, origin: &str) -> (Vec<u8>, Vec<u8>) {
        let ad = a.auth_data(rp_id, flags | FLAG_AT, Some(&a.cose_key_with_alg(-7)));
        (client_data(kind, &CHALLENGE, origin), a.attestation_object(&ad))
    }

    #[test]
    fn registration_accepts_a_valid_credential() {
        let a = SoftAuthenticator::new();
        let (cdj, att) = registration(&a, "app.example", ALL_FLAGS, "webauthn.create", ORIGIN);
        let c = verify_registration(&rp(true), &CHALLENGE, &cdj, &att, &a.credential_id).unwrap();
        assert_eq!(c.credential_id, a.credential_id);
        assert_eq!(c.public_key, a.key.verifying_key().to_encoded_point(false).as_bytes());
    }

    #[test]
    fn registration_rejections() {
        let a = SoftAuthenticator::new();
        let r = rp(true);
        let check = |cdj: &[u8], att: &[u8], raw: &[u8]| verify_registration(&r, &CHALLENGE, cdj, att, raw).unwrap_err();

        let (cdj, att) = registration(&a, "app.example", ALL_FLAGS, "webauthn.create", "https://evil.example");
        assert_eq!(check(&cdj, &att, &a.credential_id), WebauthnError::OriginNotAllowed);
        let (cdj, att) = registration(&a, "app.example", ALL_FLAGS, "webauthn.get", ORIGIN);
        assert_eq!(check(&cdj, &att, &a.credential_id), WebauthnError::WrongType);
        let (_, att) = registration(&a, "app.example", ALL_FLAGS, "webauthn.create", ORIGIN);
        let other = client_data("webauthn.create", &[8u8; 32], ORIGIN);
        assert_eq!(check(&other, &att, &a.credential_id), WebauthnError::ChallengeMismatch);
        let (cdj, att) = registration(&a, "evil.example", ALL_FLAGS, "webauthn.create", ORIGIN);
        assert_eq!(check(&cdj, &att, &a.credential_id), WebauthnError::RpIdMismatch);
        let (cdj, att) = registration(&a, "app.example", FLAG_UV, "webauthn.create", ORIGIN);
        assert_eq!(check(&cdj, &att, &a.credential_id), WebauthnError::UserNotPresent);
        let (cdj, att) = registration(&a, "app.example", FLAG_UP, "webauthn.create", ORIGIN);
        assert_eq!(check(&cdj, &att, &a.credential_id), WebauthnError::UserNotVerified);
        assert!(verify_registration(&rp(false), &CHALLENGE, &cdj, &att, &a.credential_id).is_ok(), "UV optional when preferred");
        let (cdj, att) = registration(&a, "app.example", ALL_FLAGS, "webauthn.create", ORIGIN);
        assert_eq!(check(&cdj, &att, b"another-id"), WebauthnError::CredentialIdMismatch);

        let cross = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.create", "challenge": b64url_encode(&CHALLENGE), "origin": ORIGIN, "crossOrigin": true
        }))
        .unwrap();
        assert_eq!(check(&cross, &att, &a.credential_id), WebauthnError::CrossOrigin);

        // RS256 (-257) and other algorithms are refused.
        let ad = a.auth_data("app.example", ALL_FLAGS | FLAG_AT, Some(&a.cose_key_with_alg(-257)));
        assert_eq!(check(&cdj, &a.attestation_object(&ad), &a.credential_id), WebauthnError::UnsupportedKey);
        // A key that is not on the curve is refused.
        let bad_key = map(&[(int(1), int(2)), (int(3), int(-7)), (int(-1), int(1)), (int(-2), bytes(&[1u8; 32])), (int(-3), bytes(&[2u8; 32]))]);
        let ad = a.auth_data("app.example", ALL_FLAGS | FLAG_AT, Some(&bad_key));
        assert_eq!(check(&cdj, &a.attestation_object(&ad), &a.credential_id), WebauthnError::UnsupportedKey);
        // Trailing bytes after the credential key, and "none" with a non-empty statement.
        let mut ad = a.auth_data("app.example", ALL_FLAGS | FLAG_AT, Some(&a.cose_key_with_alg(-7)));
        ad.push(0);
        assert_eq!(check(&cdj, &a.attestation_object(&ad), &a.credential_id), WebauthnError::AuthData);
        let ad = a.auth_data("app.example", ALL_FLAGS | FLAG_AT, Some(&a.cose_key_with_alg(-7)));
        let att = map(&[(text("fmt"), text("none")), (text("attStmt"), map(&[(text("sig"), bytes(&[1]))])), (text("authData"), bytes(&ad))]);
        assert_eq!(check(&cdj, &att, &a.credential_id), WebauthnError::AttestationObject);
        // Attested credential data missing.
        let ad = a.auth_data("app.example", ALL_FLAGS, None);
        assert_eq!(check(&cdj, &a.attestation_object(&ad), &a.credential_id), WebauthnError::AuthData);
        assert_eq!(check(b"not json", &a.attestation_object(&ad), &a.credential_id), WebauthnError::ClientData);
    }

    #[test]
    fn assertion_checks_signature_flags_and_counter() {
        let mut a = SoftAuthenticator::new();
        let pk = a.key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let r = rp(true);
        a.sign_count = 5;
        let ad = a.auth_data("app.example", ALL_FLAGS, None);
        let cdj = client_data("webauthn.get", &CHALLENGE, ORIGIN);
        let sig = a.sign(&ad, &cdj);
        assert_eq!(verify_assertion(&r, &CHALLENGE, &cdj, &ad, &sig, &pk), Ok(5));

        let mut tampered = ad.clone();
        tampered[36] ^= 1; // the signed counter
        assert_eq!(verify_assertion(&r, &CHALLENGE, &cdj, &tampered, &sig, &pk), Err(WebauthnError::BadSignature));
        let other = SoftAuthenticator::new();
        let other_pk = other.key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        assert_eq!(verify_assertion(&r, &CHALLENGE, &cdj, &ad, &sig, &other_pk), Err(WebauthnError::BadSignature));
        assert_eq!(verify_assertion(&r, &[1u8; 32], &cdj, &ad, &sig, &pk), Err(WebauthnError::ChallengeMismatch));
        let ad_up_only = a.auth_data("app.example", FLAG_UP, None);
        let sig_up_only = a.sign(&ad_up_only, &cdj);
        assert_eq!(verify_assertion(&r, &CHALLENGE, &cdj, &ad_up_only, &sig_up_only, &pk), Err(WebauthnError::UserNotVerified));
        // Attested data is not allowed in an assertion.
        let ad_at = a.auth_data("app.example", ALL_FLAGS | FLAG_AT, Some(&a.cose_key_with_alg(-7)));
        assert_eq!(verify_assertion(&r, &CHALLENGE, &cdj, &ad_at, &a.sign(&ad_at, &cdj), &pk), Err(WebauthnError::AuthData));

        assert!(check_sign_count(0, 0).is_ok());
        assert!(check_sign_count(5, 6).is_ok());
        assert!(check_sign_count(0, 1).is_ok());
        assert_eq!(check_sign_count(5, 5), Err(WebauthnError::SignCountRegression));
        assert_eq!(check_sign_count(5, 0), Err(WebauthnError::SignCountRegression));
        assert_eq!(check_sign_count(5, 3), Err(WebauthnError::SignCountRegression));
    }

    #[test]
    fn high_s_signatures_are_accepted() {
        let a = SoftAuthenticator::new();
        let pk = a.key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let r = rp(true);
        let ad = a.auth_data("app.example", ALL_FLAGS, None);
        let cdj = client_data("webauthn.get", &CHALLENGE, ORIGIN);
        let sig = Signature::from_der(&a.sign(&ad, &cdj)).unwrap();
        let (r_bytes, s_bytes) = sig.split_bytes();
        let s = <Scalar as Reduce<p256::U256>>::reduce_bytes(&s_bytes);
        let flipped = Signature::from_scalars(r_bytes, FieldBytes::from(-s)).unwrap();
        // Exactly one of the pair is high-S; both must verify.
        assert!(sig.normalize_s().is_some() != flipped.normalize_s().is_some());
        for candidate in [sig, flipped] {
            let der = candidate.to_der().as_bytes().to_vec();
            assert_eq!(verify_assertion(&r, &CHALLENGE, &cdj, &ad, &der, &pk), Ok(0));
        }
    }

    #[test]
    fn extensions_are_parsed_and_must_be_a_map() {
        let a = SoftAuthenticator::new();
        let mut ad = a.auth_data("app.example", ALL_FLAGS | FLAG_ED, None);
        ad.extend_from_slice(&map(&[(text("credProtect"), int(1))]));
        assert!(parse_auth_data(&ad, false).is_ok());
        let mut ad = a.auth_data("app.example", ALL_FLAGS | FLAG_ED, None);
        ad.extend_from_slice(&int(1));
        assert!(parse_auth_data(&ad, false).is_err());
        assert!(parse_auth_data(&[0u8; 36], false).is_err());
    }
}
