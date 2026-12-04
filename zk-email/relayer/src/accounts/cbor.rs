//! Minimal, strict CBOR (RFC 8949) decoder for the two WebAuthn structures the relay reads:
//! the attestation object and the COSE_Key inside authenticator data.
//!
//! Accepted: unsigned and negative integers, byte strings, text strings (valid UTF-8), arrays,
//! maps and the simple values false, true and null, all with definite lengths.
//! Rejected: floats, tags, `undefined` and other simple values, indefinite lengths, the break
//! code, reserved additional-information values, duplicate map keys, nesting deeper than
//! `MAX_DEPTH`, length claims larger than the remaining input, and (for `decode_exact`) trailing
//! bytes. Minimal ("preferred") encoding of arguments is not required.

use std::fmt;

/// Maximum nesting of arrays and maps. WebAuthn structures nest at most 3 levels.
pub const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Major types 0 and 1 (range -2^64 ..= 2^64 - 1).
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Entries in encoded order; keys are unique.
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    pub fn as_int(&self) -> Option<i128> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    /// Looks up `key` in a map. Returns None for non-maps and missing keys.
    pub fn get(&self, key: &Value) -> Option<&Value> {
        self.as_map()?.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn get_int_key(&self, key: i128) -> Option<&Value> {
        self.get(&Value::Int(key))
    }

    pub fn get_text_key(&self, key: &str) -> Option<&Value> {
        self.get(&Value::Text(key.to_owned()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CborError {
    Truncated,
    Unsupported(&'static str),
    Reserved,
    InvalidUtf8,
    DuplicateKey,
    TooDeep,
    TrailingBytes,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CborError::Truncated => write!(f, "truncated CBOR"),
            CborError::Unsupported(what) => write!(f, "unsupported CBOR item: {what}"),
            CborError::Reserved => write!(f, "reserved CBOR additional information"),
            CborError::InvalidUtf8 => write!(f, "CBOR text string is not valid UTF-8"),
            CborError::DuplicateKey => write!(f, "duplicate CBOR map key"),
            CborError::TooDeep => write!(f, "CBOR nesting too deep"),
            CborError::TrailingBytes => write!(f, "trailing bytes after CBOR item"),
        }
    }
}

/// Decodes one item from the start of `buf`. Returns the item and the number of bytes it used,
/// so a caller can continue after it (authenticator data puts the COSE key before extensions).
pub fn decode_prefix(buf: &[u8]) -> Result<(Value, usize), CborError> {
    let mut d = Decoder { buf, pos: 0 };
    let v = d.value(0)?;
    Ok((v, d.pos))
}

/// Decodes exactly one item that must span all of `buf`.
pub fn decode_exact(buf: &[u8]) -> Result<Value, CborError> {
    let (v, used) = decode_prefix(buf)?;
    if used != buf.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(v)
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn byte(&mut self) -> Result<u8, CborError> {
        let b = *self.buf.get(self.pos).ok_or(CborError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(CborError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], CborError> {
        let s = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    fn argument(&mut self, info: u8) -> Result<u64, CborError> {
        match info {
            0..=23 => Ok(u64::from(info)),
            24 => Ok(u64::from(self.byte()?)),
            25 => Ok(u64::from(u16::from_be_bytes(self.take_array::<2>()?))),
            26 => Ok(u64::from(u32::from_be_bytes(self.take_array::<4>()?))),
            27 => Ok(u64::from_be_bytes(self.take_array::<8>()?)),
            28..=30 => Err(CborError::Reserved),
            _ => Err(CborError::Unsupported("indefinite length")),
        }
    }

    /// A length or element count. Every byte, element or map entry needs at least one input byte,
    /// so a claim larger than the remaining input is refused before anything is allocated.
    fn length(&mut self, info: u8) -> Result<usize, CborError> {
        let n = self.argument(info)?;
        let n = usize::try_from(n).map_err(|_| CborError::Truncated)?;
        if n > self.remaining() {
            return Err(CborError::Truncated);
        }
        Ok(n)
    }

    fn value(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let initial = self.byte()?;
        let major = initial >> 5;
        let info = initial & 0x1f;
        match major {
            0 => Ok(Value::Int(i128::from(self.argument(info)?))),
            1 => Ok(Value::Int(-1 - i128::from(self.argument(info)?))),
            2 => {
                let n = self.length(info)?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = self.length(info)?;
                let s = self.take(n)?;
                let text = std::str::from_utf8(s).map_err(|_| CborError::InvalidUtf8)?;
                Ok(Value::Text(text.to_owned()))
            }
            4 => {
                let n = self.length(info)?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let n = self.length(info)?;
                let mut entries: Vec<(Value, Value)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let k = self.value(depth + 1)?;
                    let v = self.value(depth + 1)?;
                    if entries.iter().any(|(existing, _)| *existing == k) {
                        return Err(CborError::DuplicateKey);
                    }
                    entries.push((k, v));
                }
                Ok(Value::Map(entries))
            }
            6 => Err(CborError::Unsupported("tag")),
            _ => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                23 => Err(CborError::Unsupported("undefined")),
                25..=27 => Err(CborError::Unsupported("float")),
                28..=30 => Err(CborError::Reserved),
                31 => Err(CborError::Unsupported("break")),
                _ => Err(CborError::Unsupported("simple value")),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(hex_str: &str) -> Vec<u8> {
        hex::decode(hex_str).unwrap()
    }

    fn ok(hex_str: &str) -> Value {
        decode_exact(&h(hex_str)).unwrap_or_else(|e| panic!("{hex_str}: {e}"))
    }

    fn err(hex_str: &str) -> CborError {
        decode_exact(&h(hex_str)).expect_err(hex_str)
    }

    #[test]
    fn rfc8949_appendix_a_integers_and_strings() {
        assert_eq!(ok("00"), Value::Int(0));
        assert_eq!(ok("17"), Value::Int(23));
        assert_eq!(ok("1818"), Value::Int(24));
        assert_eq!(ok("1903e8"), Value::Int(1000));
        assert_eq!(ok("1a000f4240"), Value::Int(1_000_000));
        assert_eq!(ok("1bffffffffffffffff"), Value::Int(18_446_744_073_709_551_615));
        assert_eq!(ok("20"), Value::Int(-1));
        assert_eq!(ok("3863"), Value::Int(-100));
        assert_eq!(ok("3bffffffffffffffff"), Value::Int(-18_446_744_073_709_551_616));
        assert_eq!(ok("40"), Value::Bytes(vec![]));
        assert_eq!(ok("4401020304"), Value::Bytes(vec![1, 2, 3, 4]));
        assert_eq!(ok("60"), Value::Text(String::new()));
        assert_eq!(ok("6449455446"), Value::Text("IETF".into()));
        assert_eq!(ok("62c3bc"), Value::Text("\u{fc}".into()));
    }

    #[test]
    fn rfc8949_appendix_a_containers_and_simple_values() {
        assert_eq!(ok("80"), Value::Array(vec![]));
        assert_eq!(ok("83010203"), Value::Array(vec![Value::Int(1), Value::Int(2), Value::Int(3)]));
        assert_eq!(ok("a0"), Value::Map(vec![]));
        let m = ok("a201020304");
        assert_eq!(m.get_int_key(1), Some(&Value::Int(2)));
        assert_eq!(m.get_int_key(3), Some(&Value::Int(4)));
        let m = ok("a26161016162820203");
        assert_eq!(m.get_text_key("a"), Some(&Value::Int(1)));
        assert_eq!(m.get_text_key("b"), Some(&Value::Array(vec![Value::Int(2), Value::Int(3)])));
        assert_eq!(ok("f4"), Value::Bool(false));
        assert_eq!(ok("f5"), Value::Bool(true));
        assert_eq!(ok("f6"), Value::Null);
    }

    #[test]
    fn rejects_unsupported_items() {
        assert_eq!(err("f7"), CborError::Unsupported("undefined"));
        assert_eq!(err("f0"), CborError::Unsupported("simple value"));
        assert_eq!(err("f818"), CborError::Unsupported("simple value"));
        assert_eq!(err("f93c00"), CborError::Unsupported("float"));
        assert_eq!(err("fa47c35000"), CborError::Unsupported("float"));
        assert_eq!(err("fb3ff199999999999a"), CborError::Unsupported("float"));
        assert_eq!(err("c11a514b67b0"), CborError::Unsupported("tag"));
        assert_eq!(err("ff"), CborError::Unsupported("break"));
        assert_eq!(err("1c"), CborError::Reserved);
        assert_eq!(err("fc"), CborError::Reserved);
    }

    #[test]
    fn rejects_indefinite_lengths() {
        assert_eq!(err("5f42010243030405ff"), CborError::Unsupported("indefinite length"));
        assert_eq!(err("7f657374726561646d696e67ff"), CborError::Unsupported("indefinite length"));
        assert_eq!(err("9f018202039f0405ffff"), CborError::Unsupported("indefinite length"));
        assert_eq!(err("bf61610161629f0203ffff"), CborError::Unsupported("indefinite length"));
    }

    #[test]
    fn rejects_malformed_input() {
        assert_eq!(err(""), CborError::Truncated);
        assert_eq!(err("1903"), CborError::Truncated);
        assert_eq!(err("44010203"), CborError::Truncated);
        assert_eq!(err("830102"), CborError::Truncated);
        // A huge length claim is refused without allocating it.
        assert_eq!(err("5bffffffffffffffff"), CborError::Truncated);
        assert_eq!(err("9bffffffffffffffff"), CborError::Truncated);
        assert_eq!(err("62c328"), CborError::InvalidUtf8);
        assert_eq!(err("a201020103"), CborError::DuplicateKey);
        assert_eq!(err("0000"), CborError::TrailingBytes);
    }

    #[test]
    fn depth_limit() {
        let mut nested = "81".repeat(MAX_DEPTH);
        nested.push_str("00");
        assert!(decode_exact(&h(&nested)).is_ok(), "MAX_DEPTH levels are accepted");
        let mut too_deep = "81".repeat(MAX_DEPTH + 1);
        too_deep.push_str("00");
        assert_eq!(err(&too_deep), CborError::TooDeep);
    }

    #[test]
    fn prefix_reports_consumed_length() {
        let (v, used) = decode_prefix(&h("a10102ffee")).unwrap();
        assert_eq!(v.get_int_key(1), Some(&Value::Int(2)));
        assert_eq!(used, 3);
    }
}
