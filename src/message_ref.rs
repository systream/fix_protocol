use std::borrow::Cow;

use time::OffsetDateTime;

use crate::wire::parse_utc_timestamp_direct;
use crate::{Auth, Field, FixVersion, Message, intern_known_msg_type};

const DATA_FLAG_BIT: u32 = 1 << 31;
const OFFSET_MASK: u32 = !DATA_FLAG_BIT;

/// Maximum wire buffer length supported by [`DecodeScratch`] (`i32::MAX`, ~2 GiB).
pub(crate) const MAX_FRAME_LEN: usize = i32::MAX as usize;

/// Compact 12-byte offset entry storing a field's tag and byte slice span inside the wire buffer.
///
/// The high bit of `end` records whether the field is a FIX `DATA` field (which may contain SOH).
/// Lifetime-free so [`DecodeScratch`] can be reused indefinitely across decode calls with zero allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FieldSpan {
    pub(crate) tag: u32,
    pub(crate) start: u32,
    pub(crate) end_and_flags: u32,
}

impl FieldSpan {
    #[inline(always)]
    pub(crate) fn start(self) -> usize {
        self.start as usize
    }

    #[inline(always)]
    pub(crate) fn end(self) -> usize {
        (self.end_and_flags & OFFSET_MASK) as usize
    }

    #[inline(always)]
    pub(crate) fn is_data(self) -> bool {
        (self.end_and_flags & DATA_FLAG_BIT) != 0
    }
}

/// Reusable scratch buffer for zero-allocation FIX decoding into [`MessageRef`].
///
/// Allocate once per thread or TCP connection and pass `&mut scratch` to
/// [`FastValidator::decode_next_ref`](crate::FastValidator::decode_next_ref) /
/// [`FastValidator::decode_ref`](crate::FastValidator::decode_ref).
#[derive(Debug, Clone, Default)]
pub struct DecodeScratch {
    pub(crate) spans: Vec<FieldSpan>,
}

impl DecodeScratch {
    pub fn new() -> Self {
        Self { spans: Vec::new() }
    }

    pub fn with_capacity(fields: usize) -> Self {
        Self {
            spans: Vec::with_capacity(fields),
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.spans.clear();
    }

    #[inline]
    pub(crate) fn push(&mut self, tag: u32, start: usize, end: usize) {
        self.push_with_data_flag(tag, start, end, false);
    }

    #[inline]
    pub(crate) fn push_with_data_flag(&mut self, tag: u32, start: usize, end: usize, is_data: bool) {
        debug_assert!(start <= MAX_FRAME_LEN && end <= MAX_FRAME_LEN && start <= end);
        let end_and_flags = (end as u32) | if is_data { DATA_FLAG_BIT } else { 0 };
        self.spans.push(FieldSpan {
            tag,
            start: start as u32,
            end_and_flags,
        });
    }
}

/// Zero-copy borrowed FIX field referencing the original input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldRef<'a> {
    tag: u32,
    value: &'a str,
}

impl<'a> FieldRef<'a> {
    #[inline]
    pub fn tag(&self) -> u32 {
        self.tag
    }

    #[inline]
    pub fn as_str(&self) -> &'a str {
        self.value
    }

    #[inline]
    pub fn as_u64(&self) -> Option<u64> {
        parse_ascii_u64(self.value.as_bytes())
    }

    #[inline]
    pub fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }

    #[inline]
    pub fn as_bool_yn(&self) -> Option<bool> {
        match self.value {
            "Y" => Some(true),
            "N" => Some(false),
            _ => None,
        }
    }
}

/// Zero-copy borrowed view of a validated FIX message referencing the raw input `&str`
/// and a reusable [`DecodeScratch`] buffer.
#[derive(Debug, Clone, Copy)]
pub struct MessageRef<'a> {
    raw: &'a str,
    begin_string: &'a str,
    msg_type: &'a str,
    sender_comp_id: &'a str,
    target_comp_id: &'a str,
    msg_seq_num: u64,
    sending_time_raw: Option<&'a str>,
    spans: &'a [FieldSpan],
}

impl<'a> MessageRef<'a> {
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub(crate) fn new(
        raw: &'a str,
        begin_string: &'a str,
        msg_type: &'a str,
        sender_comp_id: &'a str,
        target_comp_id: &'a str,
        msg_seq_num: u64,
        sending_time_raw: Option<&'a str>,
        spans: &'a [FieldSpan],
    ) -> Self {
        Self {
            raw,
            begin_string,
            msg_type,
            sender_comp_id,
            target_comp_id,
            msg_seq_num,
            sending_time_raw,
            spans,
        }
    }

    #[inline]
    pub fn begin_string(&self) -> &'a str {
        self.begin_string
    }

    #[inline]
    pub fn version(&self) -> FixVersion {
        FixVersion::from_begin_string(self.begin_string)
    }

    #[inline]
    pub fn msg_type(&self) -> &'a str {
        self.msg_type
    }

    #[inline]
    pub fn sender_comp_id(&self) -> &'a str {
        self.sender_comp_id
    }

    #[inline]
    pub fn target_comp_id(&self) -> &'a str {
        self.target_comp_id
    }

    #[inline]
    pub fn msg_seq_num(&self) -> u64 {
        self.msg_seq_num
    }

    #[inline]
    pub fn send_time(&self) -> Option<OffsetDateTime> {
        self.sending_time_raw.and_then(|s| {
            parse_utc_timestamp_direct(s.as_bytes())
                .or_else(|| crate::wire::parse_utc_timestamp_relaxed(s))
        })
    }

    #[inline]
    pub fn sending_time_raw(&self) -> Option<&'a str> {
        self.sending_time_raw
    }

    #[inline]
    pub fn body_len(&self) -> usize {
        self.spans.len()
    }

    #[inline]
    pub fn is_body_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Iterate over all body/extra fields (excluding core header fields 8, 9, 35, 49, 56, 34, 52 and checksum 10).
    #[inline]
    pub fn fields(&self) -> impl Iterator<Item = FieldRef<'a>> + '_ {
        let raw = self.raw;
        self.spans.iter().map(move |s| FieldRef {
            tag: s.tag,
            value: &raw[s.start()..s.end()],
        })
    }

    #[inline]
    pub fn get_str(&self, tag: u32) -> Option<&'a str> {
        let raw = self.raw;
        self.spans
            .iter()
            .find(|s| s.tag == tag)
            .map(|s| &raw[s.start()..s.end()])
    }

    #[inline]
    pub fn get_u64(&self, tag: u32) -> Option<u64> {
        self.get_str(tag).and_then(|s| parse_ascii_u64(s.as_bytes()))
    }

    #[inline]
    pub fn get_u32(&self, tag: u32) -> Option<u32> {
        self.get_u64(tag).and_then(|v| u32::try_from(v).ok())
    }

    #[inline]
    pub fn get_bool_yn(&self, tag: u32) -> Option<bool> {
        match self.get_str(tag) {
            Some("Y") => Some(true),
            Some("N") => Some(false),
            _ => None,
        }
    }

    /// Materialize an owned [`Message`] (allocates owned `String`s and `Vec<Field>`).
    pub fn to_owned_message(&self) -> Message {
        let mut body = Vec::with_capacity(self.spans.len());
        let raw = self.raw;
        for s in self.spans {
            let val = &raw[s.start()..s.end()];
            if s.is_data() {
                body.push(Field::new_data(s.tag, val));
            } else {
                body.push(Field::new(s.tag, val));
            }
        }
        let msg_type = match intern_known_msg_type(self.msg_type.as_bytes()) {
            Some(static_mt) => Cow::Borrowed(static_mt),
            None => Cow::Owned(self.msg_type.to_string()),
        };
        Message::from_parts(
            FixVersion::from_begin_string(self.begin_string),
            msg_type,
            Auth::new(
                self.sender_comp_id.to_string(),
                self.target_comp_id.to_string(),
            ),
            self.msg_seq_num,
            body,
            self.send_time(),
        )
    }
}

#[inline]
pub(crate) fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(d as u64)?;
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Message;

    #[test]
    fn message_ref_and_field_ref_accessors() {
        let body = "35=CUSTOM\x0149=S\x0156=T\x0134=9\x0152=20261220-12:00:00.000\x01112=PING\x0138=100\x01141=Y\x0143=N\x01";
        let prefix = format!("8=FIX.4.2\x019={}\x01{body}", body.len());
        let cs = Message::calculate_checksum(prefix.as_bytes());
        let wire = format!("{prefix}10={cs:03}\x01");

        let mut scratch = DecodeScratch::new();
        let mref = Message::decode_ref(&wire, &mut scratch).unwrap();
        assert_eq!(mref.version(), FixVersion::Fix42);
        assert_eq!(mref.sending_time_raw(), Some("20261220-12:00:00.000"));
        assert!(!mref.is_body_empty());
        assert_eq!(mref.get_bool_yn(141), Some(true));
        assert_eq!(mref.get_bool_yn(43), Some(false));
        assert_eq!(mref.get_bool_yn(112), None);

        let fields: Vec<FieldRef<'_>> = mref.fields().collect();
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0].tag(), 112);
        assert_eq!(fields[0].as_str(), "PING");
        assert_eq!(fields[0].as_u64(), None);
        assert_eq!(fields[0].as_bool_yn(), None);
        assert_eq!(fields[1].tag(), 38);
        assert_eq!(fields[1].as_u64(), Some(100));
        assert_eq!(fields[1].as_u32(), Some(100));
        assert_eq!(fields[2].as_bool_yn(), Some(true));
        assert_eq!(fields[3].as_bool_yn(), Some(false));

        let owned = mref.to_owned_message();
        assert_eq!(owned.get_message_type(), "CUSTOM");
        assert_eq!(owned.version(), &FixVersion::Fix42);

        // Empty body
        let empty_body = "35=0\x0149=S\x0156=T\x0134=1\x01";
        let empty_prefix = format!("8=FIX.4.4\x019={}\x01{empty_body}", empty_body.len());
        let empty_cs = Message::calculate_checksum(empty_prefix.as_bytes());
        let empty_wire = format!("{empty_prefix}10={empty_cs:03}\x01");
        let empty_ref = Message::decode_ref(&empty_wire, &mut scratch).unwrap();
        assert!(empty_ref.is_body_empty());
    }
}
