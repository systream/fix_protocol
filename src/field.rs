use std::fmt;

use time::{OffsetDateTime, UtcOffset};

use crate::FIX_TIME_MS_FMT;

// ASCII Start of Header (SOH, 0x01) — the standard FIX wire delimiter.
pub(crate) const SEPARATOR: char = '\x01';

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub(crate) tag: u32,
    pub(crate) value: FieldValue
}

impl Field {
    pub fn new(tag: u32, value: impl Into<FieldValue>) -> Self {
        Self { 
            tag,
            value: value.into(),
        }
    }

    pub fn tag(&self) -> u32 {
        self.tag
    }

    pub fn value(&self) -> &FieldValue {
        &self.value
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}{}", self.tag, self.value, SEPARATOR)
    }
}

impl fmt::Display for FieldValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FieldValue::Text(s) => write!(f, "{}", s),
            FieldValue::Number(n) => write!(f, "{}", n),
        }
    }
}

impl From<u32> for FieldValue {
    fn from(value: u32) -> Self {
        FieldValue::Number(value)
    }
}

impl From<i32> for FieldValue {
    fn from(value: i32) -> Self {
        match u32::try_from(value) {
            Ok(v) => FieldValue::Number(v),
            Err(_) => FieldValue::Text(value.to_string()),
        }
    }
}

impl From<u64> for FieldValue {
    fn from(value: u64) -> Self {
        match u32::try_from(value) {
            Ok(v) => FieldValue::Number(v),
            Err(_) => FieldValue::Text(value.to_string()),
        }
    }
}

impl From<&str> for FieldValue {
    fn from(s: &str) -> Self {
        FieldValue::Text(s.to_string())
    }
}

impl From<String> for FieldValue {
    fn from(s: String) -> Self {
        FieldValue::Text(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Text(String),
    Number(u32),
}

impl FieldValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            FieldValue::Text(s) => Some(s.as_str()),
            FieldValue::Number(_) => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            FieldValue::Number(n) => Some(*n as u64),
            FieldValue::Text(s) => {
                if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                    s.parse().ok()
                } else {
                    None
                }
            }
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }

    pub fn as_bool_yn(&self) -> Option<bool> {
        match self {
            FieldValue::Text(s) if s == "Y" => Some(true),
            FieldValue::Text(s) if s == "N" => Some(false),
            _ => None,
        }
    }
}

/// Decimal/floating-point wrapper for FIX `FLOAT`, `PRICE`, `QTY`, `AMT`, `PERCENTAGE`, and `PRICEOFFSET` fields.
///
/// Accepts numeric literals (`f64`, `f32`, integers) as well as exact decimal strings (`&str`, `String`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixFloat(String);

impl FixFloat {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for FixFloat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<f64> for FixFloat {
    fn from(v: f64) -> Self {
        Self(v.to_string())
    }
}

impl From<f32> for FixFloat {
    fn from(v: f32) -> Self {
        Self(v.to_string())
    }
}

impl From<i64> for FixFloat {
    fn from(v: i64) -> Self {
        Self(v.to_string())
    }
}

impl From<i32> for FixFloat {
    fn from(v: i32) -> Self {
        Self(v.to_string())
    }
}

impl From<u64> for FixFloat {
    fn from(v: u64) -> Self {
        Self(v.to_string())
    }
}

impl From<u32> for FixFloat {
    fn from(v: u32) -> Self {
        Self(v.to_string())
    }
}

impl From<&str> for FixFloat {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<String> for FixFloat {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<FixFloat> for FieldValue {
    fn from(v: FixFloat) -> Self {
        FieldValue::Text(v.0)
    }
}

/// UTC timestamp wrapper for FIX `UTCTIMESTAMP` fields (`YYYYMMDD-HH:MM:SS.sss`).
///
/// Accepts [`OffsetDateTime`] as well as pre-formatted FIX timestamp strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixTimestamp(String);

impl FixTimestamp {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for FixTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<OffsetDateTime> for FixTimestamp {
    fn from(dt: OffsetDateTime) -> Self {
        let formatted = dt
            .to_offset(UtcOffset::UTC)
            .format(&FIX_TIME_MS_FMT)
            .expect("valid FIX timestamp format");
        Self(formatted)
    }
}

impl From<&str> for FixTimestamp {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<String> for FixTimestamp {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<FixTimestamp> for FieldValue {
    fn from(v: FixTimestamp) -> Self {
        FieldValue::Text(v.0)
    }
}
