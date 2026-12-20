//! FIX protocol library with compile-time generated typestate builders and static validators
//! for every QuickFIX XML specification in `specs/`.
//!
//! Each `specs/<NAME>.xml` file is automatically exposed as a top-level module (e.g.
//! `fix_protocol::fix42`, `fix_protocol::fix44`), containing typed tags, enums, repeating group
//! entry builders, typestate message builders, and a spec-specific `FastValidator`.
//!
//! # Examples
//!
//! Constructing a valid FIX 4.4 `Logon` message (required fields enforced at compile time via typestate):
//! ```
//! use fix_protocol::Auth;
//! use fix_protocol::fix44::{
//!     ENCRYPT_METHOD, EncryptMethod, HEART_BT_INT, Logon, RESET_SEQ_NUM_FLAG,
//! };
//!
//! let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());
//! let msg = Logon::new()
//!     .with(HEART_BT_INT, 30)
//!     .with(ENCRYPT_METHOD, EncryptMethod::None)
//!     .with(RESET_SEQ_NUM_FLAG, true)
//!     .into_message(&auth, 1);
//!
//! assert_eq!(msg.begin_string(), "FIX.4.4");
//! assert_eq!(msg.get_message_type(), "A");
//! ```
//!
//! Omitting a required field (`HEART_BT_INT`) is a compile-time error:
//! ```compile_fail
//! use fix_protocol::Auth;
//! use fix_protocol::fix44::{ENCRYPT_METHOD, EncryptMethod, Logon};
//!
//! let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());
//! let _msg = Logon::new()
//!     .with(ENCRYPT_METHOD, EncryptMethod::None)
//!     .into_message(&auth, 1);
//! ```
//!
//! Passing a field that does not belong to `Logon` (`SIDE`) is also a compile-time error:
//! ```compile_fail
//! use fix_protocol::fix44::{ENCRYPT_METHOD, EncryptMethod, HEART_BT_INT, Logon, SIDE, Side};
//!
//! let _logon = Logon::new()
//!     .with(ENCRYPT_METHOD, EncryptMethod::None)
//!     .with(HEART_BT_INT, 30)
//!     .with(SIDE, Side::Buy);
//! ```
//!
//! Omitting a required field (`SIDE`) on `NewOrderSingle` is also a compile-time error:
//! ```compile_fail
//! use fix_protocol::Auth;
//! use fix_protocol::fix44::{CL_ORD_ID, NewOrderSingle, ORD_TYPE, OrdType, TRANSACT_TIME};
//!
//! let auth = Auth::new("BUYER".into(), "VENUE".into());
//! let _msg = NewOrderSingle::new()
//!     .with(CL_ORD_ID, "ORD-1")
//!     .with(TRANSACT_TIME, "20261219-11:30:00.000")
//!     .with(ORD_TYPE, OrdType::Limit)
//!     .into_message(&auth, 1);
//! ```
//!
//! Passing an empty iterator to a required repeating group is also a compile-time error:
//! ```compile_fail
//! use fix_protocol::fix44::{
//!     MARKET_DEPTH, MD_REQ_ID, MarketDataRequest, NO_MD_ENTRY_TYPES,
//!     SUBSCRIPTION_REQUEST_TYPE, SubscriptionRequestType,
//! };
//!
//! let _req = MarketDataRequest::new()
//!     .with(MD_REQ_ID, "R1")
//!     .with(SUBSCRIPTION_REQUEST_TYPE, SubscriptionRequestType::Snapshot)
//!     .with(MARKET_DEPTH, 1)
//!     .with(NO_MD_ENTRY_TYPES, std::iter::empty());
//! ```

pub mod tags;
pub mod msg_types;
mod field;
mod dictionary;
mod validator;
mod message_ref;
#[doc(hidden)]
pub mod fast_validator;
pub(crate) mod builder;
mod wire;

include!(concat!(env!("OUT_DIR"), "/specs_generated.rs"));

pub use builder::{NonEmpty, NonEmptyIter};
pub use dictionary::{Dictionary, FieldSpec, FieldType, GroupSpec, MessageSpec, SectionSpec, SpecError};
pub use fast_validator::SpecFastValidator;
pub use message_ref::{DecodeScratch, FieldRef, MessageRef};
pub use validator::{Section, ValidationConfig, ValidationError, Validator};
use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;
use crate::wire::{
    FrameEncodeHeader, SOH, Scanner, encode_frame_bytes, encode_into_string,
    is_valid_utc_timestamp, parse_frame_header, push_tag_field_value_checked,
    scan_canonical_header, scan_msg_type, scan_simple_field, validate_fast_checksum, with_scratch,
    write_usize_ascii,
};
use crate::message_ref::parse_ascii_u64;
use crate::tags::*;
use crate::field::*;
use time::OffsetDateTime;
pub use field::{Field, FieldValue, FixFloat, FixStr, FixTimestamp};

pub(crate) const CHECKSUM_LEN: usize = 7; // the checksum tag length


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixVersion {
    Fix40,
    Fix41,
    Fix42,
    Fix43,
    Fix44,
    FixT11,
    Custom(String),
}

impl FixVersion {
    pub fn as_str(&self) -> &str {
        match self {
            FixVersion::Fix40 => "FIX.4.0",
            FixVersion::Fix41 => "FIX.4.1",
            FixVersion::Fix42 => "FIX.4.2",
            FixVersion::Fix43 => "FIX.4.3",
            FixVersion::Fix44 => "FIX.4.4",
            FixVersion::FixT11 => "FIXT.1.1",
            FixVersion::Custom(s) => s.as_str(),
        }
    }

    pub fn from_begin_string(s: &str) -> Self {
        match s {
            "FIX.4.0" => FixVersion::Fix40,
            "FIX.4.1" => FixVersion::Fix41,
            "FIX.4.2" => FixVersion::Fix42,
            "FIX.4.3" => FixVersion::Fix43,
            "FIX.4.4" => FixVersion::Fix44,
            "FIXT.1.1" => FixVersion::FixT11,
            other => FixVersion::Custom(other.to_string()),
        }
    }
}

impl fmt::Display for FixVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for FixVersion {
    fn from(s: &str) -> Self {
        Self::from_begin_string(s)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct InnerAuth {
    sender_comp_id: String,
    target_comp_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    inner: Arc<InnerAuth>
}


impl Auth {
    pub fn new(sender_comp_id: String, target_comp_id: String) -> Self {
        Self { inner: Arc::new(InnerAuth{ sender_comp_id, target_comp_id })}
    }

    pub fn sender(&self) -> &str {
        &self.inner.sender_comp_id
    }

    pub fn target(&self) -> &str {
        &self.inner.target_comp_id
    }
}

#[derive(Debug, Clone)]
pub struct Message {
    version: FixVersion,
    msg_type: Cow<'static, str>,
    auth: Auth,
    pub msg_seq_num: u64,
    body: Vec<Field>,
    pub send_time: Option<OffsetDateTime>
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    MalformedField(String),
    InvalidTag(String),
    InvalidValue { tag: u32, value: String },
    MissingTag(u32),
    DuplicateTag(u32),
    InvalidChecksum { expected: u8, actual: u8 },
    InvalidBodyLength { expected: usize, actual: usize },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::MalformedField(s) => write!(f, "malformed FIX field: {s}"),
            DecodeError::InvalidTag(t) => write!(f, "invalid FIX tag: {t}"),
            DecodeError::InvalidValue { tag, value } => {
                write!(f, "invalid value for tag {tag}: {value}")
            }
            DecodeError::MissingTag(tag) => write!(f, "missing required FIX tag: {tag}"),
            DecodeError::DuplicateTag(tag) => write!(f, "duplicate FIX header/framing tag: {tag}"),
            DecodeError::InvalidChecksum { expected, actual } => {
                write!(f, "invalid checksum: expected {expected:03}, got {actual:03}")
            }
            DecodeError::InvalidBodyLength { expected, actual } => {
                write!(f, "invalid body length: expected {expected}, got {actual}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

/// Errors returned when encoding a FIX message with unsafe or unrepresentable values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    /// A header or non-`DATA` field value contains the FIX SOH (`\x01`) delimiter.
    ContainsDelimiter { tag: u32 },
    /// A required framing/header field (`BeginString`, `MsgType`, `SenderCompID`, `TargetCompID`) is empty.
    EmptyHeaderField { tag: u32 },
    /// A timestamp year is outside the FIX-representable range `0000..=9999`.
    InvalidTimestamp { tag: u32 },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::ContainsDelimiter { tag } => {
                write!(f, "FIX tag {tag} value contains illegal SOH (0x01) delimiter")
            }
            EncodeError::EmptyHeaderField { tag } => {
                write!(f, "required FIX header tag {tag} must not be empty")
            }
            EncodeError::InvalidTimestamp { tag } => {
                write!(f, "FIX timestamp tag {tag} has year outside 0000..=9999")
            }
        }
    }
}

impl std::error::Error for EncodeError {}

impl Message {
    pub fn new(msg_type: impl Into<Cow<'static, str>>, auth: &Auth, msg_seq_num: u64) -> Self {
        Self::with_version(FixVersion::Fix44, msg_type, auth, msg_seq_num)
    }

    pub fn with_version(
        version: FixVersion,
        msg_type: impl Into<Cow<'static, str>>,
        auth: &Auth,
        msg_seq_num: u64,
    ) -> Self {
        Self {
            version,
            msg_type: msg_type.into(),
            auth: auth.clone(),
            msg_seq_num,
            body: Vec::new(),
            send_time: Option::None,
        }
    }

    pub(crate) fn from_parts(
        version: FixVersion,
        msg_type: Cow<'static, str>,
        auth: Auth,
        msg_seq_num: u64,
        body: Vec<Field>,
        send_time: Option<OffsetDateTime>,
    ) -> Self {
        Self {
            version,
            msg_type,
            auth,
            msg_seq_num,
            body,
            send_time,
        }
    }

    pub fn version(&self) -> &FixVersion {
        &self.version
    }

    pub fn begin_string(&self) -> &str {
        self.version.as_str()
    }

    pub fn set_version(&mut self, version: FixVersion) {
        self.version = version;
    }

    pub fn push(&mut self, field: Field) {
        self.body.push(field);
    }

    pub fn add(&mut self, tag: u32, value: impl Into<FieldValue>) {
        self.push(Field::new(tag, value));
    }

    /// Appends a FIX `DATA` field whose value may contain embedded SOH (`\x01`) bytes.
    pub fn add_data(&mut self, tag: u32, value: impl Into<FieldValue>) {
        self.push(Field::new_data(tag, value));
    }

    pub fn set_send_time(&mut self, send_time: OffsetDateTime) {
        self.send_time = Option::Some(send_time);
    }

    pub fn decode(raw: &str) -> Result<Message, DecodeError> {
        let (msg, mlen) = Self::decode_next(raw)?;
        if mlen != raw.len() {
            return Err(DecodeError::MalformedField(raw[mlen..].to_string()));
        }
        Ok(msg)
    }

    pub fn decode_with_validator(
        raw: &str,
        validator: &Validator,
    ) -> Result<Message, ValidationError> {
        validator.decode(raw)
    }

    pub fn decode_next_with_validator(
        raw: &str,
        validator: &Validator,
    ) -> Result<(Message, usize), ValidationError> {
        validator.decode_next(raw)
    }

    /// Zero-copy unvalidated decode of a single complete FIX message into [`MessageRef`].
    #[inline]
    pub fn decode_ref<'a>(
        raw: &'a str,
        scratch: &'a mut DecodeScratch,
    ) -> Result<MessageRef<'a>, DecodeError> {
        let (msg, mlen) = Self::decode_next_ref(raw, scratch)?;
        if mlen != raw.len() {
            return Err(DecodeError::MalformedField(raw[mlen..].to_string()));
        }
        Ok(msg)
    }

    /// Zero-copy unvalidated decode of the next FIX message from a stream buffer into [`MessageRef`].
    pub fn decode_next_ref<'a>(
        raw: &'a str,
        scratch: &'a mut DecodeScratch,
    ) -> Result<(MessageRef<'a>, usize), DecodeError> {
        let frame = parse_frame_header(raw)?;
        let bytes = raw.as_bytes();

        // Tag 35: MsgType (must be third)
        let (msg_type, pos) = scan_msg_type(raw, bytes, frame.header_size, frame.total_len)?;

        // Fast path: standard 7-byte checksum trailer `10=xxx\x01` right at `body_end`.
        let (scan_end, fast_checksum_ok) =
            match validate_fast_checksum(raw, bytes, frame.body_end, frame.total_len) {
                Some(Ok(())) => (frame.body_end, true),
                Some(Err(e)) => return Err(e),
                None => (frame.total_len, false),
            };

        scratch.clear();
        let mut scanner = Scanner::new(raw, pos, scan_end);
        let hdr = scan_canonical_header(&mut scanner, true);
        let mut pos = scanner.pos;
        let mut sender_comp_id = hdr.sender_comp_id;
        let mut target_comp_id = hdr.target_comp_id;
        let msg_seq_num = hdr.msg_seq_num;
        let mut seq_num_slice: Option<&'a str> = None;
        let mut sending_time_slice = hdr.sending_time_raw;
        let sending_time_validated = sending_time_slice.is_some();

        while pos < scan_end {
            let (tag, val_start, val_end, next_pos) = scan_simple_field(raw, pos, scan_end)?;
            pos = next_pos;
            match tag {
                BEGIN_STRING | BODY_LENGTH | MSG_TYPE => {
                    return Err(DecodeError::DuplicateTag(tag));
                }
                CHECK_SUM if fast_checksum_ok => {
                    return Err(DecodeError::DuplicateTag(tag));
                }
                SENDER_COMP_ID => {
                    if sender_comp_id.is_some() {
                        return Err(DecodeError::DuplicateTag(tag));
                    }
                    sender_comp_id = Some(&raw[val_start..val_end]);
                }
                TARGET_COMP_ID => {
                    if target_comp_id.is_some() {
                        return Err(DecodeError::DuplicateTag(tag));
                    }
                    target_comp_id = Some(&raw[val_start..val_end]);
                }
                MSG_SEQ_NUM => {
                    if msg_seq_num.is_some() || seq_num_slice.is_some() {
                        return Err(DecodeError::DuplicateTag(tag));
                    }
                    seq_num_slice = Some(&raw[val_start..val_end]);
                }
                SENDING_TIME => {
                    if sending_time_slice.is_some() {
                        return Err(DecodeError::DuplicateTag(tag));
                    }
                    sending_time_slice = Some(&raw[val_start..val_end]);
                }
                _ => {
                    scratch.push(tag, val_start, val_end);
                }
            }
        }

        // Slow checksum error path (short checksum like `10=7\x01` or missing tag 10).
        if !fast_checksum_ok {
            let last = scratch.spans.pop().ok_or(DecodeError::MissingTag(CHECK_SUM))?;
            if last.tag != CHECK_SUM {
                return Err(DecodeError::MissingTag(CHECK_SUM));
            }
            return Err(DecodeError::InvalidValue {
                tag: CHECK_SUM,
                value: raw[last.start()..last.end()].to_string(),
            });
        }

        let sender_comp_id = sender_comp_id.ok_or(DecodeError::MissingTag(SENDER_COMP_ID))?;
        if sender_comp_id.is_empty() {
            return Err(DecodeError::InvalidValue {
                tag: SENDER_COMP_ID,
                value: String::new(),
            });
        }

        let target_comp_id = target_comp_id.ok_or(DecodeError::MissingTag(TARGET_COMP_ID))?;
        if target_comp_id.is_empty() {
            return Err(DecodeError::InvalidValue {
                tag: TARGET_COMP_ID,
                value: String::new(),
            });
        }

        let msg_seq_num = match msg_seq_num {
            Some(seq) => seq,
            None => {
                let seq_str = seq_num_slice.ok_or(DecodeError::MissingTag(MSG_SEQ_NUM))?;
                parse_ascii_u64(seq_str.as_bytes()).ok_or_else(|| DecodeError::InvalidValue {
                    tag: MSG_SEQ_NUM,
                    value: seq_str.to_string(),
                })?
            }
        };

        if !sending_time_validated
            && let Some(ts) = sending_time_slice
            && !is_valid_utc_timestamp(ts.as_bytes())
        {
            return Err(DecodeError::InvalidValue {
                tag: SENDING_TIME,
                value: ts.to_string(),
            });
        }

        let msg_ref = MessageRef::new(
            raw,
            frame.begin_string,
            msg_type,
            sender_comp_id,
            target_comp_id,
            msg_seq_num,
            sending_time_slice,
            &scratch.spans,
        );
        Ok((msg_ref, frame.total_len))
    }

    pub fn decode_next(raw: &str) -> Result<(Message, usize), DecodeError> {
        with_scratch(|scratch| {
            let (msg_ref, consumed) = Self::decode_next_ref(raw, scratch)?;
            Ok((msg_ref.to_owned_message(), consumed))
        })
    }

    /// Encodes the FIX message into a newly allocated `String`.
    ///
    /// For zero-allocation encoding in hot loops, prefer [`Message::encode_into_bytes`]
    /// or [`Message::encode_into`].
    ///
    /// # Example
    /// ```
    /// use fix_protocol::{Field, Message, Auth};
    /// use fix_protocol::tags::*;
    /// use fix_protocol::msg_types::*;
    ///
    /// let sender = String::from("sender");
    /// let target = String::from("target");
    /// let auth: Auth = Auth::new(sender, target);
    /// let mut seq_num: u64 = 1;
    /// let mut msg = Message::new(HEARTBEAT, &auth, seq_num);
    /// msg.add(TEST_REQ_ID, "TEST001");
    /// let wire_msg = msg.encode();
    /// ```
    pub fn encode(&self) -> String {
        self.try_encode()
            .expect("invalid FIX field value during encoding")
    }

    /// Fallibly encodes the FIX message into a `String`, rejecting SOH (`\x01`) in headers or non-`DATA` fields.
    pub fn try_encode(&self) -> Result<String, EncodeError> {
        let mut buf = Vec::new();
        self.try_encode_into_bytes(&mut buf)?;
        Ok(String::from_utf8(buf).expect("encoded FIX message is valid UTF-8"))
    }

    /// Encodes the FIX message into `out`, clearing any previous contents and reusing capacity.
    pub fn encode_into(&self, out: &mut String) {
        self.try_encode_into(out)
            .expect("invalid FIX field value during encoding");
    }

    /// Fallibly encodes the FIX message into `out`, clearing any previous contents and reusing capacity.
    pub fn try_encode_into(&self, out: &mut String) -> Result<(), EncodeError> {
        encode_into_string(out, |bytes| self.try_encode_into_bytes(bytes))
    }

    /// Encodes the FIX message into `out` as raw wire bytes, clearing any previous contents
    /// and reusing capacity for zero-allocation encoding in hot loops.
    pub fn encode_into_bytes(&self, out: &mut Vec<u8>) {
        self.try_encode_into_bytes(out)
            .expect("invalid FIX field value during encoding");
    }

    /// Fallibly encodes the FIX message into `out` as raw wire bytes, rejecting SOH (`\x01`)
    /// in header or non-`DATA` fields and invalid timestamp years.
    pub fn try_encode_into_bytes(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let send_time = self.send_time.unwrap_or_else(OffsetDateTime::now_utc);
        encode_frame_bytes(
            FrameEncodeHeader {
                ver: self.version.as_str().as_bytes(),
                msg_type: self.msg_type.as_bytes(),
                auth: &self.auth,
                msg_seq_num: self.msg_seq_num,
                send_time,
                body_field_count: self.body.len(),
            },
            out,
            |buf| {
                for field in &self.body {
                    push_tag_field_value_checked(buf, field.tag, &field.value, field.is_data)?;
                }
                Ok(())
            },
        )
    }

    #[inline]
    pub(crate) fn finalize_frame(
        out: &mut Vec<u8>,
        ver: &[u8],
        prefix_reserve: usize,
        body_len: usize,
    ) {
        let mut hlen = 0usize;
        out[hlen] = b'8';
        out[hlen + 1] = b'=';
        hlen += 2;
        out[hlen..hlen + ver.len()].copy_from_slice(ver);
        hlen += ver.len();
        out[hlen] = SOH;
        out[hlen + 1] = b'9';
        out[hlen + 2] = b'=';
        hlen += 3;
        hlen += write_usize_ascii(&mut out[hlen..], body_len);
        out[hlen] = SOH;
        hlen += 1;

        debug_assert!(hlen <= prefix_reserve);
        out.copy_within(prefix_reserve.., hlen);
        out.truncate(hlen + body_len);

        let checksum = Self::calculate_checksum(out);
        let cs_bytes = [
            b'1',
            b'0',
            b'=',
            b'0' + (checksum / 100),
            b'0' + ((checksum / 10) % 10),
            b'0' + (checksum % 10),
            SOH,
        ];
        out.extend_from_slice(&cs_bytes);
    }

    #[inline]
    pub(crate) fn calculate_checksum(msg: &[u8]) -> u8 {
        let (chunks, rem) = msg.as_chunks::<16>();
        let mut acc = [0u8; 16];
        for chunk in chunks {
            for i in 0..16 {
                acc[i] = acc[i].wrapping_add(chunk[i]);
            }
        }
        acc.into_iter()
            .chain(rem.iter().copied())
            .fold(0u8, u8::wrapping_add)
    }

    pub fn get_message_type(&self) -> &str {
        &self.msg_type
    }

    pub fn auth(&self) -> &Auth {
        &self.auth
    }

    pub fn body(&self) -> &[Field] {
        &self.body
    }

    pub fn get_field(&self, tag: u32) -> Option<&FieldValue> {
        self.body.iter().find(|f| f.tag == tag).map(|f| &f.value)
    }

    pub fn get_str(&self, tag: u32) -> Option<&str> {
        self.get_field(tag).and_then(FieldValue::as_str)
    }

    pub fn get_u64(&self, tag: u32) -> Option<u64> {
        self.get_field(tag).and_then(FieldValue::as_u64)
    }

    pub fn get_u32(&self, tag: u32) -> Option<u32> {
        self.get_field(tag).and_then(FieldValue::as_u32)
    }

    pub fn get_bool_yn(&self, tag: u32) -> Option<bool> {
        self.get_field(tag).and_then(FieldValue::as_bool_yn)
    }

    pub fn set_field(&mut self, tag: u32, value: impl Into<FieldValue>) {
        let value = value.into();
        if let Some(existing) = self.body.iter_mut().find(|f| f.tag == tag) {
            existing.value = value;
        } else {
            self.body.push(Field::new(tag, value));
        }
    }

    pub fn remove_field(&mut self, tag: u32) {
        self.body.retain(|f| f.tag != tag);
    }

}

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.encode().replace(SEPARATOR, "|"))
    }
}


#[cfg(test)]
mod tests {
    use std::sync::LazyLock;
    use crate::msg_types::{HEARTBEAT, LOGON};
    use time::PrimitiveDateTime;
    use time::format_description::{self, BorrowedFormatItem};

    use super::*;

    static FIX_TIME_MS_FMT: LazyLock<Vec<BorrowedFormatItem<'static>>> = LazyLock::new(|| {
        format_description::parse_borrowed::<2>(
            "[year][month][day]-[hour]:[minute]:[second].[subsecond digits:3]",
        )
        .expect("valid FIX timestamp format")
    });

    /// Helper to wrap a FIX body (starting at tag 35) with valid BeginString, BodyLength, and CheckSum.
    fn wrap_fix(body: &str) -> String {
        let prefix = format!("8=FIX.4.2\x019={}\x01{}", body.len(), body);
        let checksum = Message::calculate_checksum(prefix.as_bytes());
        format!("{}10={:03}\x01", prefix, checksum)
    }

    #[test]
    fn decode_test_happy() {
        //"8=FIX.4.2|9=55|35=0|49=sender|56=target|34=0|52=20270101-01:01:01.000|10=187|";
        let msg = "8=FIX.4.2\u{1}9=55\u{1}35=0\u{1}49=sender\u{1}56=target\u{1}34=0\u{1}52=20270101-01:01:01.000\u{1}10=187\u{1}";
        let m = Message::decode(msg).unwrap();
        assert_eq!(m.msg_seq_num, 0);
        assert_eq!(m.get_message_type(), "0");
        assert_eq!(m.auth.sender(), "sender");
        assert_eq!(m.auth.target(), "target");
        assert!(m.send_time.is_some());
        assert!(m.body.is_empty());
        assert_eq!(m.encode(), msg);
    }

    #[test]
    fn encode_test() {
        let sender = String::from("sender");
        let target = String::from("target");
        let auth: Auth = Auth::new(sender, target);
        let seq_number: u64 = 0;
        let mut msg = Message::new(HEARTBEAT, &auth, seq_number);

        let send_time: OffsetDateTime = PrimitiveDateTime::parse(
            "20270101-01:01:01.000",
            &FIX_TIME_MS_FMT,
        )
        .unwrap()
        .assume_utc();
        msg.set_send_time(send_time);

        // empty
        assert_encode("8=FIX.4.4\u{1}9=55\u{1}35=0\u{1}49=sender\u{1}56=target\u{1}34=0\u{1}52=20270101-01:01:01.000\u{1}10=189\u{1}", &msg);
        msg.add(TEST_REQ_ID, "TEST001");

        assert_encode("8=FIX.4.4\u{1}9=67\u{1}35=0\u{1}49=sender\u{1}56=target\u{1}34=0\u{1}52=20270101-01:01:01.000\u{1}112=TEST001\u{1}10=099\u{1}", &msg);
        assert_eq!(msg.to_string(), "8=FIX.4.4|9=67|35=0|49=sender|56=target|34=0|52=20270101-01:01:01.000|112=TEST001|10=099|");
    }

    fn assert_encode(expected: &str, msg: &Message) {
        let encoded: String = msg.encode();
        assert_eq!(encoded, expected);
    }

    // --- Round-trip & valid edge cases ---

    #[test]
    fn roundtrip_custom_msg_type_max_seq_and_equals_in_value() {
        let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());
        let mut msg = Message::new("AE", &auth, u64::MAX);
        let send_time = PrimitiveDateTime::parse(
            "20270101-12:34:56.789",
            &FIX_TIME_MS_FMT,
        )
        .unwrap()
        .assume_utc();
        msg.set_send_time(send_time);
        msg.add(58, "key=val=123");
        msg.add(38, 1000u32);

        let wire = msg.encode();
        let decoded = Message::decode(&wire).unwrap();

        assert_eq!(decoded.get_message_type(), "AE");
        assert_eq!(decoded.msg_seq_num, u64::MAX);
        assert_eq!(decoded.send_time, Some(send_time));
        assert_eq!(decoded.body.len(), 2);
        assert_eq!(decoded.encode(), wire);
    }

    #[test]
    fn roundtrip_utf8_and_empty_body_value() {
        let auth = Auth::new("S".into(), "T".into());
        let mut msg = Message::new(LOGON, &auth, 42);
        let send_time = PrimitiveDateTime::parse(
            "20270101-01:01:01.000",
            &FIX_TIME_MS_FMT,
        )
        .unwrap()
        .assume_utc();
        msg.set_send_time(send_time);
        msg.add(58, "árvíztűrő 🚀");
        msg.add(TEST_REQ_ID, "");

        let wire = msg.encode();
        let decoded = Message::decode(&wire).unwrap();
        assert_eq!(decoded.get_message_type(), LOGON);
        assert_eq!(decoded.msg_seq_num, 42);
        assert_eq!(decoded.encode(), wire);
    }

    #[test]
    fn decode_sending_time_without_millis_and_omitted() {
        let raw_no_ms = wrap_fix("35=0\x0149=s\x0156=t\x0134=7\x0152=20270101-01:01:01\x01");
        let decoded = Message::decode(&raw_no_ms).unwrap();
        assert_eq!(decoded.msg_seq_num, 7);
        assert!(decoded.send_time.is_some());

        let raw_no_time = wrap_fix("35=0\x0149=s\x0156=t\x0134=7\x01");
        let decoded = Message::decode(&raw_no_time).unwrap();
        assert_eq!(decoded.send_time, None);
    }

    #[test]
    fn decode_large_message_iterative_no_stack_overflow() {
        let auth = Auth::new("S".into(), "T".into());
        let mut msg = Message::new(HEARTBEAT, &auth, 1);
        for i in 0..5_000u32 {
            msg.add(5000 + i, i);
        }
        let wire = msg.encode();
        let decoded = Message::decode(&wire).unwrap();
        assert_eq!(decoded.body.len(), 5_000);
    }

    // --- Malformed input & tag syntax edge cases ---

    #[test]
    fn decode_empty_and_malformed_framing() {
        assert_eq!(
            Message::decode("").err(),
            Some(DecodeError::MalformedField(String::new()))
        );
        assert_eq!(
            Message::decode("8=FIX.4.2").err(),
            Some(DecodeError::MalformedField("8=FIX.4.2".into()))
        );
        assert_eq!(
            Message::decode("8FIX.4.2\x019=0\x0110=000\x01").err(),
            Some(DecodeError::MalformedField("8FIX.4.2".into()))
        );
    }

    #[test]
    fn decode_invalid_tags() {
        assert_eq!(
            Message::decode("abc=FIX.4.2\x01").err(),
            Some(DecodeError::InvalidTag("abc".into()))
        );
        assert_eq!(
            Message::decode("=FIX.4.2\x01").err(),
            Some(DecodeError::InvalidTag(String::new()))
        );
        assert_eq!(
            Message::decode("0=FIX.4.2\x01").err(),
            Some(DecodeError::InvalidTag("0".into()))
        );
        assert_eq!(
            Message::decode("+8=FIX.4.2\x01").err(),
            Some(DecodeError::InvalidTag("+8".into()))
        );
        assert_eq!(
            Message::decode("-8=FIX.4.2\x01").err(),
            Some(DecodeError::InvalidTag("-8".into()))
        );
    }

    // --- Header order & value validation ---

    #[test]
    fn decode_wrong_or_empty_begin_string() {
        assert_eq!(
            Message::decode("9=5\x0135=0\x0110=000\x01").err(),
            Some(DecodeError::MissingTag(BEGIN_STRING))
        );
        assert_eq!(
            Message::decode("8=\x019=5\x0135=0\x0110=000\x01").err(),
            Some(DecodeError::InvalidValue {
                tag: BEGIN_STRING,
                value: String::new(),
            })
        );
    }

    #[test]
    fn decode_body_length_edge_cases() {
        // Wrong second tag
        assert_eq!(
            Message::decode("8=FIX.4.2\x0135=0\x0110=000\x01").err(),
            Some(DecodeError::MissingTag(BODY_LENGTH))
        );
        // Non-numeric / signed / empty BodyLength
        for bad in ["abc", "+10", "-5", ""] {
            let raw = format!("8=FIX.4.2\x019={bad}\x0135=0\x0110=000\x01");
            assert_eq!(
                Message::decode(&raw).err(),
                Some(DecodeError::InvalidValue {
                    tag: BODY_LENGTH,
                    value: bad.into(),
                })
            );
        }
        // Truncated shorter than CHECKSUM_LEN (must not underflow!)
        assert_eq!(
            Message::decode("8=FIX.4.2\x019=55\x0135=0").err(),
            Some(DecodeError::InvalidBodyLength {
                expected: 4,
                actual: 55,
            })
        );
        // Mismatched short BodyLength (< MSG_EXTRA_SIZE, previously underflowed!)
        assert_eq!(
            Message::decode("8=FIX.4.2\x019=99\x0135=0\x0110=000\x01").err(),
            Some(DecodeError::InvalidBodyLength {
                expected: 5,
                actual: 99,
            })
        );
    }

    #[test]
    fn decode_wrong_or_empty_msg_type() {
        assert_eq!(
            Message::decode("8=FIX.4.2\x019=5\x0149=a\x0110=000\x01").err(),
            Some(DecodeError::MissingTag(MSG_TYPE))
        );
        assert_eq!(
            Message::decode("8=FIX.4.2\x019=4\x0135=\x0110=000\x01").err(),
            Some(DecodeError::InvalidValue {
                tag: MSG_TYPE,
                value: String::new(),
            })
        );
    }

    // --- Checksum validation ---

    #[test]
    fn decode_checksum_edge_cases() {
        // Wrong checksum value
        let bad_cs = "8=FIX.4.2\x019=55\x0135=0\x0149=sender\x0156=target\x0134=0\x0152=20270101-01:01:01.000\x0110=188\x01";
        assert_eq!(
            Message::decode(bad_cs).err(),
            Some(DecodeError::InvalidChecksum {
                expected: 187,
                actual: 188,
            })
        );

        // Non-numeric, out-of-range (>255), signed (+07), wrong length (7)
        for bad in ["abc", "256", "+07"] {
            let raw = format!(
                "8=FIX.4.2\x019=55\x0135=0\x0149=sender\x0156=target\x0134=0\x0152=20270101-01:01:01.000\x0110={bad}\x01"
            );
            assert_eq!(
                Message::decode(&raw).err(),
                Some(DecodeError::InvalidValue {
                    tag: CHECK_SUM,
                    value: bad.into(),
                })
            );
        }

        // Short checksum "10=7\x01" with BodyLength adjusted so it reaches checksum check
        let short_cs = "8=FIX.4.2\x019=53\x0135=0\x0149=sender\x0156=target\x0134=0\x0152=20270101-01:01:01.000\x0110=7\x01";
        assert_eq!(
            Message::decode(short_cs).err(),
            Some(DecodeError::InvalidValue {
                tag: CHECK_SUM,
                value: "7".into(),
            })
        );

        // Missing checksum tag (body ends with non-10 tag; BodyLength adjusted to pass length check)
        let no_cs_body = "35=0\x0149=sender\x0156=target\x0134=0\x0158=hello\x01";
        let raw_no_cs = format!(
            "8=FIX.4.2\x019={}\x01{}",
            no_cs_body.len() - CHECKSUM_LEN,
            no_cs_body
        );
        assert_eq!(
            Message::decode(&raw_no_cs).err(),
            Some(DecodeError::MissingTag(CHECK_SUM))
        );

        // Missing checksum with empty `body` vec (only special_fields parsed)
        let only_special = "35=0\x0149=sender\x0156=target\x0134=0\x01";
        let raw_only_special = format!(
            "8=FIX.4.2\x019={}\x01{}",
            only_special.len() - CHECKSUM_LEN,
            only_special
        );
        assert_eq!(
            Message::decode(&raw_only_special).err(),
            Some(DecodeError::MissingTag(CHECK_SUM))
        );
    }

    #[test]
    fn decode_trailing_garbage_after_checksum() {
        let valid = wrap_fix("35=0\x0149=s\x0156=t\x0134=1\x01");
        assert!(Message::decode(&format!("{valid}GARBAGE")).is_err());
        assert!(Message::decode(&format!("{valid}58=extra\x01")).is_err());
    }

    // --- Required header fields ---

    #[test]
    fn decode_missing_or_empty_auth_fields() {
        let missing_sender = wrap_fix("35=0\x0156=target\x0134=1\x01");
        assert_eq!(
            Message::decode(&missing_sender).err(),
            Some(DecodeError::MissingTag(SENDER_COMP_ID))
        );

        let empty_sender = wrap_fix("35=0\x0149=\x0156=target\x0134=1\x01");
        assert_eq!(
            Message::decode(&empty_sender).err(),
            Some(DecodeError::InvalidValue {
                tag: SENDER_COMP_ID,
                value: String::new(),
            })
        );

        let missing_target = wrap_fix("35=0\x0149=sender\x0134=1\x01");
        assert_eq!(
            Message::decode(&missing_target).err(),
            Some(DecodeError::MissingTag(TARGET_COMP_ID))
        );

        let empty_target = wrap_fix("35=0\x0149=sender\x0156=\x0134=1\x01");
        assert_eq!(
            Message::decode(&empty_target).err(),
            Some(DecodeError::InvalidValue {
                tag: TARGET_COMP_ID,
                value: String::new(),
            })
        );
    }

    #[test]
    fn decode_missing_or_invalid_seq_num_and_sending_time() {
        let missing_seq = wrap_fix("35=0\x0149=s\x0156=t\x01");
        assert_eq!(
            Message::decode(&missing_seq).err(),
            Some(DecodeError::MissingTag(MSG_SEQ_NUM))
        );

        for bad_seq in ["abc", "+1", ""] {
            let raw = wrap_fix(&format!("35=0\x0149=s\x0156=t\x0134={bad_seq}\x01"));
            assert_eq!(
                Message::decode(&raw).err(),
                Some(DecodeError::InvalidValue {
                    tag: MSG_SEQ_NUM,
                    value: bad_seq.into(),
                })
            );
        }

        let bad_time = wrap_fix("35=0\x0149=s\x0156=t\x0134=1\x0152=not-a-timestamp\x01");
        assert_eq!(
            Message::decode(&bad_time).err(),
            Some(DecodeError::InvalidValue {
                tag: SENDING_TIME,
                value: "not-a-timestamp".into(),
            })
        );
    }

    #[test]
    fn fix_version_and_error_display_coverage() {
        for (raw, expected) in [
            ("FIX.4.0", FixVersion::Fix40),
            ("FIX.4.1", FixVersion::Fix41),
            ("FIX.4.2", FixVersion::Fix42),
            ("FIX.4.3", FixVersion::Fix43),
            ("FIX.4.4", FixVersion::Fix44),
            ("FIXT.1.1", FixVersion::FixT11),
            ("FIX.5.0", FixVersion::Custom("FIX.5.0".into())),
        ] {
            let v = FixVersion::from(raw);
            assert_eq!(v, expected);
            assert_eq!(v.as_str(), raw);
            assert_eq!(format!("{v}"), raw);
        }

        // DecodeError Display variants
        let decode_errs = [
            DecodeError::MalformedField("bad".into()),
            DecodeError::InvalidTag("x".into()),
            DecodeError::InvalidValue {
                tag: 34,
                value: "abc".into(),
            },
            DecodeError::MissingTag(10),
            DecodeError::DuplicateTag(35),
            DecodeError::InvalidChecksum {
                expected: 1,
                actual: 2,
            },
            DecodeError::InvalidBodyLength {
                expected: 10,
                actual: 20,
            },
        ];
        for err in &decode_errs {
            assert!(!err.to_string().is_empty());
        }

        // EncodeError Display variants
        let encode_errs = [
            EncodeError::ContainsDelimiter { tag: 58 },
            EncodeError::EmptyHeaderField { tag: 49 },
            EncodeError::InvalidTimestamp { tag: 52 },
        ];
        for err in &encode_errs {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn message_mutators_encode_into_and_decode_ref_edge_cases() {
        let auth = Auth::new("SENDER".into(), "TARGET".into());
        let mut msg = Message::new(HEARTBEAT, &auth, 1);
        msg.set_version(FixVersion::Fix42);
        assert_eq!(msg.version(), &FixVersion::Fix42);

        msg.set_field(TEST_REQ_ID, "FIRST");
        assert_eq!(msg.get_str(TEST_REQ_ID), Some("FIRST"));
        msg.set_field(TEST_REQ_ID, "SECOND");
        assert_eq!(msg.get_str(TEST_REQ_ID), Some("SECOND"));
        msg.add(38, 123456789012u64);
        assert_eq!(msg.get_u64(38), Some(123456789012u64));
        msg.add_data(96, "A\x01B");
        assert_eq!(msg.get_str(96), Some("A\x01B"));
        msg.remove_field(TEST_REQ_ID);
        assert_eq!(msg.get_str(TEST_REQ_ID), None);

        let mut out = String::from("stale");
        msg.encode_into(&mut out);
        assert!(out.starts_with("8=FIX.4.2\x01"));

        // decode_ref happy & trailing bytes
        let clean = Message::new(HEARTBEAT, &auth, 1).encode();
        let mut scratch = DecodeScratch::new();
        let mref = Message::decode_ref(&clean, &mut scratch).unwrap();
        assert_eq!(mref.msg_seq_num(), 1);
        assert_eq!(
            Message::decode_ref(&format!("{clean}EXTRA"), &mut scratch).err(),
            Some(DecodeError::MalformedField("EXTRA".into()))
        );

        // Empty header field validation in try_encode_into (also clears `out`)
        let mut buf = String::from("must-clear");
        let empty_ver = Message::with_version(FixVersion::Custom(String::new()), "0", &auth, 1);
        assert_eq!(
            empty_ver.try_encode_into(&mut buf),
            Err(EncodeError::EmptyHeaderField { tag: BEGIN_STRING })
        );
        assert!(buf.is_empty());

        let empty_mt = Message::new("", &auth, 1);
        assert_eq!(
            empty_mt.try_encode(),
            Err(EncodeError::EmptyHeaderField { tag: MSG_TYPE })
        );

        let empty_sender = Auth::new(String::new(), "T".into());
        assert_eq!(
            Message::new("0", &empty_sender, 1).try_encode(),
            Err(EncodeError::EmptyHeaderField {
                tag: SENDER_COMP_ID
            })
        );

        let empty_target = Auth::new("S".into(), String::new());
        assert_eq!(
            Message::new("0", &empty_target, 1).try_encode(),
            Err(EncodeError::EmptyHeaderField {
                tag: TARGET_COMP_ID
            })
        );
    }
}