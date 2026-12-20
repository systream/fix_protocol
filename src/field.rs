use std::borrow::Cow;
use std::fmt;

use time::OffsetDateTime;

use crate::wire::{
    SOH, format_fix_timestamp_21, format_i64_buf, format_u64_buf, is_fix_float,
    is_valid_utc_timestamp, push_u32,
};

// ASCII Start of Header (SOH, 0x01) — the standard FIX wire delimiter.
pub(crate) const SEPARATOR: char = '\x01';

const INLINE_CAP: usize = 23;

/// Compact inline UTF-8 string (up to 23 bytes) stored directly on the stack with zero heap allocation.
#[derive(Clone, Copy, Eq)]
pub(crate) struct InlineStr {
    len: u8,
    buf: [u8; INLINE_CAP],
}

impl InlineStr {
    #[inline]
    pub(crate) fn try_from_str(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.len() > INLINE_CAP {
            return None;
        }
        let mut buf = [0u8; INLINE_CAP];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            len: bytes.len() as u8,
            buf,
        })
    }

    #[inline]
    pub(crate) fn from_ascii_slice(bytes: &[u8]) -> Self {
        debug_assert!(bytes.len() <= INLINE_CAP && bytes.is_ascii());
        let mut buf = [0u8; INLINE_CAP];
        buf[..bytes.len()].copy_from_slice(bytes);
        Self {
            len: bytes.len() as u8,
            buf,
        }
    }

    #[inline]
    pub(crate) fn from_char(c: char) -> Self {
        let mut buf = [0u8; INLINE_CAP];
        let s = c.encode_utf8(&mut buf);
        let len = s.len() as u8;
        Self { len, buf }
    }

    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).expect("InlineStr contains valid UTF-8")
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len as usize
    }
}

impl PartialEq for InlineStr {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl fmt::Debug for InlineStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

struct InlineFmtWriter {
    len: usize,
    buf: [u8; INLINE_CAP],
}

impl InlineFmtWriter {
    #[inline]
    fn new() -> Self {
        Self {
            len: 0,
            buf: [0u8; INLINE_CAP],
        }
    }

    #[inline]
    fn finish(self) -> InlineStr {
        InlineStr {
            len: self.len as u8,
            buf: self.buf,
        }
    }
}

impl fmt::Write for InlineFmtWriter {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let b = s.as_bytes();
        if self.len + b.len() > INLINE_CAP {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
        Ok(())
    }
}

#[derive(Clone, Eq)]
enum SmallText {
    Inline(InlineStr),
    Owned(String),
}

impl SmallText {
    #[inline]
    fn from_str(s: &str) -> Self {
        match InlineStr::try_from_str(s) {
            Some(inline) => Self::Inline(inline),
            None => Self::Owned(s.to_string()),
        }
    }

    #[inline]
    fn from_display(v: impl fmt::Display) -> Self {
        use std::fmt::Write;
        let mut w = InlineFmtWriter::new();
        if write!(w, "{v}").is_ok() {
            return Self::Inline(w.finish());
        }
        Self::Owned(v.to_string())
    }

    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Inline(s) => s.as_str(),
            Self::Owned(s) => s.as_str(),
        }
    }

    #[inline]
    fn into_string(self) -> String {
        match self {
            Self::Inline(s) => s.as_str().to_string(),
            Self::Owned(s) => s,
        }
    }

    #[inline]
    fn into_field_value(self) -> FieldValue {
        match self {
            Self::Inline(s) => FieldValue(ValueRepr::Inline(s)),
            Self::Owned(s) => FieldValue(ValueRepr::Text(s)),
        }
    }
}

impl PartialEq for SmallText {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl fmt::Debug for SmallText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

#[derive(Debug, Clone, Eq)]
pub struct Field {
    pub(crate) tag: u32,
    pub(crate) is_data: bool,
    pub(crate) value: FieldValue,
}

impl PartialEq for Field {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.tag == other.tag && self.value == other.value
    }
}

impl Field {
    #[inline]
    pub fn new(tag: u32, value: impl Into<FieldValue>) -> Self {
        Self {
            tag,
            is_data: false,
            value: value.into(),
        }
    }

    /// Creates a FIX `DATA` field whose value is allowed to contain embedded SOH (`\x01`) bytes.
    #[inline]
    pub fn new_data(tag: u32, value: impl Into<FieldValue>) -> Self {
        Self {
            tag,
            is_data: true,
            value: value.into(),
        }
    }

    #[inline]
    pub fn tag(&self) -> u32 {
        self.tag
    }

    #[inline]
    pub fn is_data(&self) -> bool {
        self.is_data
    }

    #[inline]
    pub fn value(&self) -> &FieldValue {
        &self.value
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}{}", self.tag, self.value, SEPARATOR)
    }
}

#[derive(Clone)]
enum ValueRepr {
    Text(String),
    Static(&'static str),
    Inline(InlineStr),
    Number(u32),
}

/// Owned FIX field value with compact stack-inline storage for short strings and integers.
#[derive(Clone)]
pub struct FieldValue(ValueRepr);

impl Eq for FieldValue {}

impl fmt::Debug for FieldValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            ValueRepr::Text(s) => fmt::Debug::fmt(s, f),
            ValueRepr::Static(s) => fmt::Debug::fmt(s, f),
            ValueRepr::Inline(s) => fmt::Debug::fmt(s, f),
            ValueRepr::Number(n) => fmt::Debug::fmt(n, f),
        }
    }
}

impl PartialEq for FieldValue {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (ValueRepr::Number(a), ValueRepr::Number(b)) => a == b,
            (ValueRepr::Number(n), _) => {
                let mut buf = [0u8; 20];
                other
                    .as_str()
                    .is_some_and(|s| s.as_bytes() == format_u64_buf(*n as u64, &mut buf))
            }
            (_, ValueRepr::Number(n)) => {
                let mut buf = [0u8; 20];
                self.as_str()
                    .is_some_and(|s| s.as_bytes() == format_u64_buf(*n as u64, &mut buf))
            }
            _ => self.as_str() == other.as_str(),
        }
    }
}

impl fmt::Display for FieldValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            ValueRepr::Text(s) => f.write_str(s),
            ValueRepr::Static(s) => f.write_str(s),
            ValueRepr::Inline(s) => f.write_str(s.as_str()),
            ValueRepr::Number(n) => write!(f, "{n}"),
        }
    }
}

impl From<u32> for FieldValue {
    #[inline]
    fn from(value: u32) -> Self {
        Self(ValueRepr::Number(value))
    }
}

impl From<i32> for FieldValue {
    #[inline]
    fn from(value: i32) -> Self {
        match u32::try_from(value) {
            Ok(v) => Self(ValueRepr::Number(v)),
            Err(_) => {
                let mut buf = [0u8; 21];
                Self(ValueRepr::Inline(InlineStr::from_ascii_slice(format_i64_buf(
                    value as i64,
                    &mut buf,
                ))))
            }
        }
    }
}

impl From<u64> for FieldValue {
    #[inline]
    fn from(value: u64) -> Self {
        match u32::try_from(value) {
            Ok(v) => Self(ValueRepr::Number(v)),
            Err(_) => {
                let mut buf = [0u8; 20];
                Self(ValueRepr::Inline(InlineStr::from_ascii_slice(
                    format_u64_buf(value, &mut buf),
                )))
            }
        }
    }
}

impl From<i64> for FieldValue {
    #[inline]
    fn from(value: i64) -> Self {
        match u32::try_from(value) {
            Ok(v) => Self(ValueRepr::Number(v)),
            Err(_) => {
                let mut buf = [0u8; 21];
                Self(ValueRepr::Inline(InlineStr::from_ascii_slice(
                    format_i64_buf(value, &mut buf),
                )))
            }
        }
    }
}

impl From<char> for FieldValue {
    #[inline]
    fn from(c: char) -> Self {
        Self(ValueRepr::Inline(InlineStr::from_char(c)))
    }
}

impl From<&str> for FieldValue {
    #[inline]
    fn from(s: &str) -> Self {
        match InlineStr::try_from_str(s) {
            Some(inline) => Self(ValueRepr::Inline(inline)),
            None => Self(ValueRepr::Text(s.to_string())),
        }
    }
}

impl From<String> for FieldValue {
    #[inline]
    fn from(s: String) -> Self {
        Self(ValueRepr::Text(s))
    }
}

impl From<Cow<'static, str>> for FieldValue {
    #[inline]
    fn from(s: Cow<'static, str>) -> Self {
        match s {
            Cow::Borrowed(s) => Self(ValueRepr::Static(s)),
            Cow::Owned(s) => Self(ValueRepr::Text(s)),
        }
    }
}

impl FieldValue {
    #[inline]
    pub(crate) const fn from_static(s: &'static str) -> Self {
        Self(ValueRepr::Static(s))
    }

    #[inline]
    pub(crate) const fn from_inline(s: InlineStr) -> Self {
        Self(ValueRepr::Inline(s))
    }

    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match &self.0 {
            ValueRepr::Text(s) => Some(s.as_str()),
            ValueRepr::Static(s) => Some(s),
            ValueRepr::Inline(s) => Some(s.as_str()),
            ValueRepr::Number(_) => None,
        }
    }

    #[inline]
    pub fn as_u64(&self) -> Option<u64> {
        match &self.0 {
            ValueRepr::Number(n) => Some(*n as u64),
            _ => {
                let s = self.as_str()?;
                if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                    s.parse().ok()
                } else {
                    None
                }
            }
        }
    }

    #[inline]
    pub fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }

    #[inline]
    pub fn as_bool_yn(&self) -> Option<bool> {
        match self.as_str() {
            Some("Y") => Some(true),
            Some("N") => Some(false),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn byte_len(&self) -> usize {
        match &self.0 {
            ValueRepr::Text(s) => s.len(),
            ValueRepr::Static(s) => s.len(),
            ValueRepr::Inline(s) => s.len(),
            ValueRepr::Number(n) => {
                let mut buf = [0u8; 20];
                format_u64_buf(*n as u64, &mut buf).len()
            }
        }
    }

    #[inline]
    pub(crate) fn contains_soh(&self) -> bool {
        match &self.0 {
            ValueRepr::Text(s) => s.as_bytes().contains(&SOH),
            ValueRepr::Static(s) => s.as_bytes().contains(&SOH),
            ValueRepr::Inline(s) => s.as_bytes().contains(&SOH),
            ValueRepr::Number(_) => false,
        }
    }

    #[inline]
    pub(crate) fn write_bytes(&self, out: &mut Vec<u8>) {
        match &self.0 {
            ValueRepr::Text(s) => out.extend_from_slice(s.as_bytes()),
            ValueRepr::Static(s) => out.extend_from_slice(s.as_bytes()),
            ValueRepr::Inline(s) => out.extend_from_slice(s.as_bytes()),
            ValueRepr::Number(n) => push_u32(out, *n),
        }
    }
}

/// String wrapper for typed FIX string fields that stores short strings (≤23 bytes) inline without heap allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixStr(SmallText);

impl FixStr {
    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[inline]
    pub fn into_string(self) -> String {
        self.0.into_string()
    }
}

impl fmt::Display for FixStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

impl From<&str> for FixStr {
    #[inline]
    fn from(s: &str) -> Self {
        Self(SmallText::from_str(s))
    }
}

impl From<String> for FixStr {
    #[inline]
    fn from(s: String) -> Self {
        Self(SmallText::Owned(s))
    }
}

impl From<&String> for FixStr {
    #[inline]
    fn from(s: &String) -> Self {
        Self(SmallText::from_str(s.as_str()))
    }
}

impl From<Box<str>> for FixStr {
    #[inline]
    fn from(s: Box<str>) -> Self {
        Self(SmallText::Owned(s.into_string()))
    }
}

impl<'a> From<Cow<'a, str>> for FixStr {
    #[inline]
    fn from(s: Cow<'a, str>) -> Self {
        match s {
            Cow::Borrowed(s) => Self(SmallText::from_str(s)),
            Cow::Owned(s) => Self(SmallText::Owned(s)),
        }
    }
}

impl From<FixStr> for FieldValue {
    #[inline]
    fn from(v: FixStr) -> Self {
        v.0.into_field_value()
    }
}

/// Decimal/floating-point wrapper for FIX `FLOAT`, `PRICE`, `QTY`, `AMT`, `PERCENTAGE`, and `PRICEOFFSET` fields.
///
/// Accepts numeric literals (`f64`, `f32`, integers) as well as exact decimal strings (`&str`, `String`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixFloat(SmallText);

impl FixFloat {
    /// Fallibly constructs a [`FixFloat`] from an `f64`, rejecting `NaN` and infinities.
    #[inline]
    pub fn try_from_f64(v: f64) -> Option<Self> {
        if !v.is_finite() {
            return None;
        }
        let normalized = if v == 0.0 { 0.0 } else { v };
        Some(Self(SmallText::from_display(normalized)))
    }

    /// Fallibly constructs a [`FixFloat`] from an `f32`, rejecting `NaN` and infinities.
    #[inline]
    pub fn try_from_f32(v: f32) -> Option<Self> {
        if !v.is_finite() {
            return None;
        }
        let normalized = if v == 0.0 { 0.0 } else { v };
        Some(Self(SmallText::from_display(normalized)))
    }

    /// Fallibly constructs a [`FixFloat`] from a decimal string, validating FIX float syntax.
    #[inline]
    pub fn try_from_str(s: &str) -> Option<Self> {
        is_fix_float(s.as_bytes()).then(|| Self(SmallText::from_str(s)))
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[inline]
    pub fn into_string(self) -> String {
        self.0.into_string()
    }
}

impl fmt::Display for FixFloat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

impl From<f64> for FixFloat {
    #[inline]
    fn from(v: f64) -> Self {
        Self::try_from_f64(v).unwrap_or_else(|| panic!("FixFloat requires a finite number, got {v}"))
    }
}

impl From<f32> for FixFloat {
    #[inline]
    fn from(v: f32) -> Self {
        Self::try_from_f32(v).unwrap_or_else(|| panic!("FixFloat requires a finite number, got {v}"))
    }
}

impl From<i64> for FixFloat {
    #[inline]
    fn from(v: i64) -> Self {
        let mut buf = [0u8; 21];
        Self(SmallText::Inline(InlineStr::from_ascii_slice(
            format_i64_buf(v, &mut buf),
        )))
    }
}

impl From<i32> for FixFloat {
    #[inline]
    fn from(v: i32) -> Self {
        Self::from(v as i64)
    }
}

impl From<u64> for FixFloat {
    #[inline]
    fn from(v: u64) -> Self {
        let mut buf = [0u8; 20];
        Self(SmallText::Inline(InlineStr::from_ascii_slice(
            format_u64_buf(v, &mut buf),
        )))
    }
}

impl From<u32> for FixFloat {
    #[inline]
    fn from(v: u32) -> Self {
        Self::from(v as u64)
    }
}

impl From<&str> for FixFloat {
    #[inline]
    fn from(s: &str) -> Self {
        Self(SmallText::from_str(s))
    }
}

impl From<String> for FixFloat {
    #[inline]
    fn from(s: String) -> Self {
        Self(SmallText::Owned(s))
    }
}

impl From<FixFloat> for FieldValue {
    #[inline]
    fn from(v: FixFloat) -> Self {
        v.0.into_field_value()
    }
}

/// UTC timestamp wrapper for FIX `UTCTIMESTAMP` fields (`YYYYMMDD-HH:MM:SS.sss`).
///
/// Accepts [`OffsetDateTime`] as well as pre-formatted FIX timestamp strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixTimestamp(SmallText);

impl FixTimestamp {
    /// Fallibly constructs a [`FixTimestamp`] from an [`OffsetDateTime`], requiring year `0000..=9999`.
    #[inline]
    pub fn try_from_datetime(dt: OffsetDateTime) -> Option<Self> {
        format_fix_timestamp_21(dt).map(|buf| Self(SmallText::Inline(InlineStr::from_ascii_slice(&buf))))
    }

    /// Fallibly constructs a [`FixTimestamp`] from a string, validating FIX `UTCTIMESTAMP` syntax.
    #[inline]
    pub fn try_from_str(s: &str) -> Option<Self> {
        is_valid_utc_timestamp(s.as_bytes()).then(|| Self(SmallText::from_str(s)))
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[inline]
    pub fn into_string(self) -> String {
        self.0.into_string()
    }
}

impl fmt::Display for FixTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

impl From<OffsetDateTime> for FixTimestamp {
    #[inline]
    fn from(dt: OffsetDateTime) -> Self {
        Self::try_from_datetime(dt)
            .expect("FIX UTCTIMESTAMP year must be in 0000..=9999")
    }
}

impl From<&str> for FixTimestamp {
    #[inline]
    fn from(s: &str) -> Self {
        Self(SmallText::from_str(s))
    }
}

impl From<String> for FixTimestamp {
    #[inline]
    fn from(s: String) -> Self {
        Self(SmallText::Owned(s))
    }
}

impl From<FixTimestamp> for FieldValue {
    #[inline]
    fn from(v: FixTimestamp) -> Self {
        v.0.into_field_value()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::{Date, Month, PrimitiveDateTime, Time};

    #[test]
    fn inline_str_and_field_basics() {
        let ch = InlineStr::from_char('€');
        assert_eq!(ch.as_str(), "€");
        assert_eq!(ch.len(), 3);
        assert_eq!(ch, InlineStr::try_from_str("€").unwrap());
        assert_eq!(format!("{ch:?}"), "\"€\"");

        let f = Field::new(55, "AAPL");
        assert_eq!(f.tag(), 55);
        assert!(!f.is_data());
        assert_eq!(f.value().as_str(), Some("AAPL"));
        assert_eq!(format!("{f}"), "55=AAPL\x01");

        let d = Field::new_data(96, "A\x01B");
        assert_eq!(d.tag(), 96);
        assert!(d.is_data());
        assert_eq!(d.value().as_str(), Some("A\x01B"));
    }

    #[test]
    fn field_value_conversions_equality_and_accessors() {
        // Number, Inline, Static, Text variants
        let num = FieldValue::from(42u32);
        let inline_str = FieldValue::from("42");
        let static_str = FieldValue::from_static("42");
        let owned_str = FieldValue::from("42".to_string());
        let long_str = FieldValue::from("abcdefghijklmnopqrstuvwxyz012345");

        assert_eq!(num, FieldValue::from(42i32));
        assert_eq!(num, inline_str);
        assert_eq!(inline_str, num);
        assert_eq!(num, static_str);
        assert_eq!(num, owned_str);
        assert_ne!(num, long_str);

        assert_eq!(format!("{num}"), "42");
        assert_eq!(format!("{inline_str}"), "42");
        assert_eq!(format!("{static_str}"), "42");
        assert_eq!(format!("{owned_str}"), "42");
        assert_eq!(format!("{num:?}"), "42");
        assert_eq!(format!("{inline_str:?}"), "\"42\"");
        assert_eq!(format!("{static_str:?}"), "\"42\"");
        assert_eq!(format!("{owned_str:?}"), "\"42\"");

        // Signed / wide integers & char & Cow
        assert_eq!(FieldValue::from(-7i32).as_str(), Some("-7"));
        assert_eq!(FieldValue::from(u64::MAX).as_str(), Some("18446744073709551615"));
        assert_eq!(FieldValue::from(-99i64).as_str(), Some("-99"));
        assert_eq!(FieldValue::from(99i64), FieldValue::from(99u32));
        assert_eq!(FieldValue::from('B').as_str(), Some("B"));
        assert_eq!(
            FieldValue::from(Cow::Borrowed("STAT")).as_str(),
            Some("STAT")
        );
        assert_eq!(
            FieldValue::from(Cow::Owned("OWN".to_string())).as_str(),
            Some("OWN")
        );

        // Accessors
        assert_eq!(num.as_str(), None);
        assert_eq!(num.as_u64(), Some(42));
        assert_eq!(num.as_u32(), Some(42));
        assert_eq!(FieldValue::from("abc").as_u64(), None);
        assert_eq!(FieldValue::from("").as_u64(), None);
        assert_eq!(FieldValue::from("Y").as_bool_yn(), Some(true));
        assert_eq!(FieldValue::from("N").as_bool_yn(), Some(false));
        assert_eq!(FieldValue::from("X").as_bool_yn(), None);

        // Internal helpers
        assert_eq!(num.byte_len(), 2);
        assert_eq!(static_str.byte_len(), 2);
        assert_eq!(inline_str.byte_len(), 2);
        assert_eq!(long_str.byte_len(), 32);
        assert!(!num.contains_soh());
        assert!(FieldValue::from_static("a\x01b").contains_soh());
    }

    #[test]
    fn fix_str_conversions_and_traits() {
        let s1 = FixStr::from("AAPL");
        let s2 = FixStr::from("AAPL".to_string());
        let owned_ref = "AAPL".to_string();
        let s3 = FixStr::from(&owned_ref);
        let s4 = FixStr::from("AAPL".to_string().into_boxed_str());
        let s5 = FixStr::from(Cow::Borrowed("AAPL"));
        let s6 = FixStr::from(Cow::Owned("AAPL".to_string()));

        assert_eq!(s1, s2);
        assert_eq!(s1, s3);
        assert_eq!(s1, s4);
        assert_eq!(s1, s5);
        assert_eq!(s1, s6);
        assert_eq!(s1.as_str(), "AAPL");
        assert_eq!(s2.as_str(), "AAPL");
        assert_eq!(format!("{s1}"), "AAPL");
        assert_eq!(format!("{s1:?}"), "FixStr(\"AAPL\")");
        assert_eq!(s1.into_string(), "AAPL");
        assert_eq!(s2.into_string(), "AAPL");
    }

    #[test]
    fn fix_float_conversions_overflow_and_validation() {
        assert_eq!(FixFloat::try_from_f32(1.5).unwrap().as_str(), "1.5");
        assert_eq!(FixFloat::try_from_f32(-0.0).unwrap().as_str(), "0");
        assert!(FixFloat::try_from_f32(f32::NAN).is_none());
        assert!(FixFloat::try_from_f32(f32::INFINITY).is_none());

        assert_eq!(FixFloat::from(2.25f32).as_str(), "2.25");
        assert_eq!(FixFloat::from(-10i32).as_str(), "-10");
        assert_eq!(FixFloat::from(-10i64).as_str(), "-10");
        assert_eq!(FixFloat::from(10u32).as_str(), "10");
        assert_eq!(FixFloat::from(10u64).as_str(), "10");
        assert_eq!(FixFloat::from("12.34").as_str(), "12.34");
        assert_eq!(FixFloat::from("56.78".to_string()).as_str(), "56.78");
        assert_eq!(FixFloat::try_from_str("-0.25").unwrap().as_str(), "-0.25");
        assert!(FixFloat::try_from_str("not-a-float").is_none());

        // >23-byte formatted float overflows InlineFmtWriter into Owned String
        let huge = FixFloat::from(1e30_f64);
        assert!(huge.as_str().len() > 23);
        assert_eq!(format!("{huge}"), huge.as_str());
        assert_eq!(huge.clone().into_string(), huge.as_str());

        assert!(std::panic::catch_unwind(|| FixFloat::from(f32::NAN)).is_err());
    }

    #[test]
    fn fix_timestamp_conversions_and_validation() {
        let dt = PrimitiveDateTime::new(
            Date::from_calendar_date(2026, Month::December, 20).unwrap(),
            Time::from_hms_milli(12, 34, 56, 789).unwrap(),
        )
        .assume_utc();
        let ts = FixTimestamp::from(dt);
        assert_eq!(ts.as_str(), "20261220-12:34:56.789");
        assert_eq!(format!("{ts}"), "20261220-12:34:56.789");
        assert_eq!(ts.clone().into_string(), "20261220-12:34:56.789");

        assert_eq!(
            FixTimestamp::try_from_str("20261220-12:34:56.789").unwrap(),
            ts
        );
        assert!(FixTimestamp::try_from_str("bad-ts").is_none());
        assert_eq!(
            FixTimestamp::from("20261220-12:34:56.789".to_string()),
            ts
        );
    }
}
