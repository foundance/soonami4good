use super::testkit::*;
use super::*;
use serde_json::json;

/// Decimal string of a 0x value, to compare the stored nullifier with public input 0.
fn decimal_of(hex0x: &str) -> String {
    let mut n = hex::decode(&hex0x[2..]).unwrap();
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
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

#[test]
fn canonical_json_matches_the_app() {
    // Hash computed with the app's canonicalJson in node for the same value.
    let v: Value = serde_json::from_str(
        r#"{"z":1,"a":[null,true,false,-5,10],"m":{"y":"quote \" back \\ slash","x":"line\nnext\ttab\u0001ctl\u001f\b\f\r","e":"émoji 😀 ü \u2028 sep \u007f"},"B":"upper first","_":""}"#,
    )
    .unwrap();
    let s = canonical_json(&v).unwrap();
    assert!(s.starts_with(r#"{"B":"upper first","_":"","a":[null,true,false,-5,10],"m":{"e":"#), "{s}");
    assert_eq!(hex::encode(Sha256::digest(s.as_bytes())), "05e906db40b9c94efd85f6c0aefcb95dec8edbc595ddd1559623257f4e782fd7");
    assert!(canonical_json(&json!({ "x": 1.5 })).is_err(), "only integers");
}

#[test]
fn decimals_and_hex() {
    assert_eq!(decimal_to_be32("0"), Some([0u8; 32]));
    assert_eq!(small(&decimal_to_be32("202610").unwrap()), Some(202610));
    let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    assert_eq!(decimal_to_be32(max), Some([0xff; 32]));
    for bad in ["", "-1", "01", "1.0", "1e3", "115792089237316195423570985008687907853269984665640564039457584007913129639936"] {
        assert_eq!(decimal_to_be32(bad), None, "{bad}");
    }
    assert_eq!(parse_field("0x01"), decimal_to_be32("1"));
    assert_eq!(hex_bytes::<2>("0xABcd"), Some([0xab, 0xcd]));
    assert_eq!(hex_bytes::<2>("abcd"), None);
    assert_eq!(domain_separated_bytes(1, &[0u8; 20], 2, &[0u8; 32], 3, 1, &[0u8; 32]).len(), 213);
}

#[test]
fn a_sealed_cast_passes_and_names_its_nullifier() {
    let body = cast("ai-2026-q4", 0, 0, Gas::Sponsored);
    let v = validate(request(&body), &rules("ai-2026-q4")).unwrap();
    assert_eq!((v.coi_flag, v.gas, v.tx_hash.clone()), (0, Gas::Sponsored, None));
    assert_eq!(v.nullifier.len(), 66);
    assert_eq!(decimal_of(&v.nullifier), body["calldata"]["public_inputs"][0].as_str().unwrap());
    let stored: StoredCast = serde_json::from_str(&v.stored_json).unwrap();
    assert_eq!(stored.ballot_payload["lane"], "sci");

    let named = cast("ai-2026-q4", 1, 450, Gas::SelfPaid);
    let v = validate(request(&named), &rules("ai-2026-q4")).unwrap();
    assert_eq!((v.coi_flag, v.gas), (1, Gas::SelfPaid));
    assert_eq!(v.tx_hash, Some(format!("0x{}", "ab".repeat(32))));
}

#[test]
fn every_binding_is_checked() {
    let r = rules("ai-2026-q4");
    let base = cast("ai-2026-q4", 0, 7, Gas::Sponsored);
    let r_mod = "21888242871839275222246405745257275088548364400416034343698204186575808495617";
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        ("chain id does not match this panel's PanelRegistry", Box::new(|b| b["calldata"]["public_inputs"][10] = json!("1"))),
        ("verifying contract does not match this panel's PanelRegistry", Box::new(|b| b["calldata"]["public_inputs"][11] = json!("1"))),
        ("election epoch does not match this panel", Box::new(|b| b["calldata"]["public_inputs"][9] = json!("1"))),
        ("lane flag must be 0 or 1", Box::new(|b| b["calldata"]["public_inputs"][8] = json!("2"))),
        ("seat number out of range", Box::new(|b| b["calldata"]["public_inputs"][7] = json!("512"))),
        ("a public input is not below the BN254 scalar field modulus", Box::new(move |b| b["calldata"]["public_inputs"][2] = json!(r_mod))),
        ("public inputs must be canonical decimal strings", Box::new(|b| b["calldata"]["public_inputs"][2] = json!("012"))),
        ("expected 12 public inputs", Box::new(|b| {
            b["calldata"]["public_inputs"].as_array_mut().unwrap().pop();
        })),
        ("voter key does not match the public inputs", Box::new(|b| b["calldata"]["public_inputs"][3] = json!("1"))),
        ("ballot hash is not SHA-256 of the canonical ballot payload", Box::new(|b| b["ballot_payload"]["votes"][0]["position"] = json!(8))),
        ("ballot hash is not SHA-256 of the canonical ballot payload", Box::new(|b| b["ballot_hash"] = json!(format!("0x{}", "00".repeat(32))))),
        ("signature out of range or not low-s", Box::new(|b| b["calldata"]["ballot_sig_s"] = json!(format!("0x{}", "ff".repeat(32))))),
        ("the ballot signature does not verify", Box::new(|b| b["calldata"]["ballot_sig_r"] = json!(format!("0x{}", "01".repeat(32))))),
        ("proof values must be 0x and 64 hex digits", Box::new(|b| b["calldata"]["proof"]["a"][0] = json!("0x12"))),
        ("a sponsored cast has no transaction hash yet", Box::new(|b| b["tx_hash"] = json!(format!("0x{}", "ab".repeat(32))))),
    ];
    for (want, f) in cases {
        let mut b = base.clone();
        f(&mut b);
        assert_eq!(validate(request(&b), &r).unwrap_err(), want);
    }
    // A consistent cast for another panel fails on the panel check.
    let other = cast("other-panel", 0, 7, Gas::Sponsored);
    assert_eq!(validate(request(&other), &r).unwrap_err(), "ballot payload names another panel");
    // Unknown fields anywhere in the request are refused at parse time.
    let mut extra = base.clone();
    extra["account"] = json!("p1");
    assert!(serde_json::from_value::<CastRequest>(extra).is_err());
    let mut extra = base.clone();
    extra["calldata"]["email"] = json!("ada@uni.example");
    assert!(serde_json::from_value::<CastRequest>(extra).is_err());
}

#[test]
fn the_gas_policy_decides_who_may_ask_the_vault() {
    let mut r = rules("ai-2026-q4");
    r.sponsored = [true, false]; // think tanks switched to self-paid
    assert!(validate(request(&cast("ai-2026-q4", 0, 0, Gas::Sponsored)), &r).is_ok());
    assert_eq!(
        validate(request(&cast("ai-2026-q4", 1, 0, Gas::Sponsored)), &r).unwrap_err(),
        "the DAO vault does not sponsor this lane: its voters pay their own gas"
    );
    assert!(validate(request(&cast("ai-2026-q4", 1, 0, Gas::SelfPaid)), &r).is_ok(), "a self-paid report is fine in any lane");
    let mut no_tx = cast("ai-2026-q4", 1, 0, Gas::SelfPaid);
    no_tx.as_object_mut().unwrap().remove("tx_hash");
    assert_eq!(validate(request(&no_tx), &r).unwrap_err(), "a self-paid cast needs the transaction hash");
}
