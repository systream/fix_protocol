
use std::fmt;

// ASCII Start of Header (SOH, 0x01) — the standard FIX wire delimiter.
pub(crate) const SEPARATOR: char = '\x01';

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

pub enum FieldValue {
    Text(String),
    Number(u32),
}
