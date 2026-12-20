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
pub struct InlineStr {
    len: u8,
    buf: [u8; INLINE_CAP],
}

impl InlineStr {
    #[inline]
    pub fn try_from_str(s: &str) -> Option<Self> {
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
    pub fn from_char(c: char) -> Self {
        let mut buf = [0u8; INLINE_CAP];
        let s = c.encode_utf8(&mut buf);
        let len = s.len() as u8;
        Self { len, buf }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).expect("InlineStr contains valid UTF-8")
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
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

impl fmt::Display for InlineStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

struct InlineFmtWriter {
    len: usize,
    buf: [u8; INLINE_CAP],
    overflow: bool,
}

impl InlineFmtWriter {
    #[inline]
    fn new() -> Self {
        Self {
            len: 0,
            buf: [0u8; INLINE_CAP],
            overflow: false,
        }
    }

    #[inline]
    fn finish(self) -> Option<InlineStr> {
        if self.overflow {
            None
        } else {
            Some(InlineStr {
                len: self.len as u8,
                buf: self.buf,
            })
        }
    }
}

impl fmt::Write for InlineFmtWriter {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let b = s.as_bytes();
        if self.overflow || self.len + b.len() > INLINE_CAP {
            self.overflow = true;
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
        if write!(w, "{v}").is_ok()
            && let Some(inline) = w.finish()
        {
            return Self::Inline(inline);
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
            Self::Inline(s) => FieldValue::Inline(s),
            Self::Owned(s) => FieldValue::Text(s),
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

impl fmt::Display for SmallText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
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

#[derive(Debug, Clone, Eq)]
pub enum FieldValue {
    Text(String),
    Static(&'static str),
    Inline(InlineStr),
    Number(u32),
}

impl PartialEq for FieldValue {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Number(a), Self::Number(b)) => a == b,
            (Self::Number(n), other) | (other, Self::Number(n)) => {
                let mut buf = [0u8; 20];
                other
                    .as_str()
                    .is_some_and(|s| s.as_bytes() == format_u64_buf(*n as u64, &mut buf))
            }
            _ => self.as_str() == other.as_str(),
        }
    }
}

impl fmt::Display for FieldValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FieldValue::Text(s) => f.write_str(s),
            FieldValue::Static(s) => f.write_str(s),
            FieldValue::Inline(s) => f.write_str(s.as_str()),
            FieldValue::Number(n) => write!(f, "{n}"),
        }
    }
}

impl From<u32> for FieldValue {
    #[inline]
    fn from(value: u32) -> Self {
        FieldValue::Number(value)
    }
}

impl From<i32> for FieldValue {
    #[inline]
    fn from(value: i32) -> Self {
        match u32::try_from(value) {
            Ok(v) => FieldValue::Number(v),
            Err(_) => {
                let mut buf = [0u8; 21];
                FieldValue::Inline(InlineStr::from_ascii_slice(format_i64_buf(
                    value as i64,
                    &mut buf,
                )))
            }
        }
    }
}

impl From<u64> for FieldValue {
    #[inline]
    fn from(value: u64) -> Self {
        match u32::try_from(value) {
            Ok(v) => FieldValue::Number(v),
            Err(_) => {
                let mut buf = [0u8; 20];
                FieldValue::Inline(InlineStr::from_ascii_slice(format_u64_buf(value, &mut buf)))
            }
        }
    }
}

impl From<i64> for FieldValue {
    #[inline]
    fn from(value: i64) -> Self {
        match u32::try_from(value) {
            Ok(v) => FieldValue::Number(v),
            Err(_) => {
                let mut buf = [0u8; 21];
                FieldValue::Inline(InlineStr::from_ascii_slice(format_i64_buf(value, &mut buf)))
            }
        }
    }
}

impl From<char> for FieldValue {
    #[inline]
    fn from(c: char) -> Self {
        FieldValue::Inline(InlineStr::from_char(c))
    }
}

impl From<&str> for FieldValue {
    #[inline]
    fn from(s: &str) -> Self {
        match InlineStr::try_from_str(s) {
            Some(inline) => FieldValue::Inline(inline),
            None => FieldValue::Text(s.to_string()),
        }
    }
}

impl From<String> for FieldValue {
    #[inline]
    fn from(s: String) -> Self {
        FieldValue::Text(s)
    }
}

impl From<Cow<'static, str>> for FieldValue {
    #[inline]
    fn from(s: Cow<'static, str>) -> Self {
        match s {
            Cow::Borrowed(s) => FieldValue::Static(s),
            Cow::Owned(s) => FieldValue::Text(s),
        }
    }
}

impl FieldValue {
    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            FieldValue::Text(s) => Some(s.as_str()),
            FieldValue::Static(s) => Some(s),
            FieldValue::Inline(s) => Some(s.as_str()),
            FieldValue::Number(_) => None,
        }
    }

    #[inline]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            FieldValue::Number(n) => Some(*n as u64),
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
        match self {
            FieldValue::Text(s) => s.len(),
            FieldValue::Static(s) => s.len(),
            FieldValue::Inline(s) => s.len(),
            FieldValue::Number(n) => {
                let mut buf = [0u8; 20];
                format_u64_buf(*n as u64, &mut buf).len()
            }
        }
    }

    #[inline]
    pub(crate) fn contains_soh(&self) -> bool {
        match self {
            FieldValue::Text(s) => s.as_bytes().contains(&SOH),
            FieldValue::Static(s) => s.as_bytes().contains(&SOH),
            FieldValue::Inline(s) => s.as_bytes().contains(&SOH),
            FieldValue::Number(_) => false,
        }
    }

    #[inline]
    pub(crate) fn write_bytes(&self, out: &mut Vec<u8>) {
        match self {
            FieldValue::Text(s) => out.extend_from_slice(s.as_bytes()),
            FieldValue::Static(s) => out.extend_from_slice(s.as_bytes()),
            FieldValue::Inline(s) => out.extend_from_slice(s.as_bytes()),
            FieldValue::Number(n) => push_u32(out, *n),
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
