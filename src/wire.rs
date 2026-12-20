use std::cell::RefCell;
use std::sync::LazyLock;

use time::format_description::{self, BorrowedFormatItem};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

use crate::dictionary::FieldType;
use crate::message_ref::{DecodeScratch, MAX_FRAME_LEN, parse_ascii_u64};
use crate::tags::{
    BEGIN_STRING, BODY_LENGTH, CHECK_SUM, MSG_SEQ_NUM, MSG_TYPE, SENDER_COMP_ID, SENDING_TIME,
    TARGET_COMP_ID,
};
use crate::{CHECKSUM_LEN, DecodeError, EncodeError, Message};

pub(crate) const SOH: u8 = 0x01;

static FIX_TIME_SUBSEC_FMT: LazyLock<Vec<BorrowedFormatItem<'static>>> = LazyLock::new(|| {
    format_description::parse_borrowed::<2>(
        "[year][month][day]-[hour]:[minute]:[second].[subsecond]",
    )
    .expect("valid FIX subsecond timestamp format")
});

thread_local! {
    static THREAD_SCRATCH: RefCell<DecodeScratch> = RefCell::new(DecodeScratch::with_capacity(64));
}

/// Runs `f` with a reusable per-thread [`DecodeScratch`], avoiding heap allocations in owned decode APIs.
#[inline]
pub(crate) fn with_scratch<R>(f: impl FnOnce(&mut DecodeScratch) -> R) -> R {
    THREAD_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut scratch) => f(&mut scratch),
        Err(_) => f(&mut DecodeScratch::with_capacity(64)),
    })
}

pub(crate) struct FrameHeader<'a> {
    pub begin_string: &'a str,
    pub header_size: usize,
    pub body_end: usize,
    pub total_len: usize,
}

/// Parses Tag 8 (`BeginString`) and Tag 9 (`BodyLength`), validating frame bounds.
/// Shared by both [`crate::SpecFastValidator`] and [`Message::decode_next_ref`].
#[inline]
pub(crate) fn parse_frame_header(raw: &str) -> Result<FrameHeader<'_>, DecodeError> {
    parse_frame_header_with_hint(raw, "FIX.4.4", b"8=FIX.4.4\x01")
}

/// Parses Tag 8 (`BeginString`) and Tag 9 (`BodyLength`) with a spec-specific fast-path prefix hint.
#[inline]
pub(crate) fn parse_frame_header_with_hint<'a>(
    raw: &'a str,
    expected_begin: &'static str,
    expected_prefix: &'static [u8],
) -> Result<FrameHeader<'a>, DecodeError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return Err(DecodeError::MalformedField(String::new()));
    }

    let (begin_string, pos) = if bytes.starts_with(expected_prefix) {
        (expected_begin, expected_prefix.len())
    } else {
        scan_required_frame_field(raw, 0, bytes.len(), BEGIN_STRING)?
    };

    let (msg_len, header_size) = match take_u64_field(bytes, pos, b"9=", 9) {
        Some((len, next)) => (
            usize::try_from(len).map_err(|_| DecodeError::InvalidValue {
                tag: BODY_LENGTH,
                value: len.to_string(),
            })?,
            next,
        ),
        None => parse_body_length_slow(raw, pos)?,
    };

    let remaining = bytes.len() - header_size;
    let expected_msg_len = remaining
        .checked_sub(CHECKSUM_LEN)
        .ok_or(DecodeError::InvalidBodyLength {
            expected: remaining,
            actual: msg_len,
        })?;
    if msg_len > expected_msg_len {
        return Err(DecodeError::InvalidBodyLength {
            expected: expected_msg_len,
            actual: msg_len,
        });
    }

    let body_end = header_size + msg_len;
    let total_len = body_end + CHECKSUM_LEN;
    if total_len > MAX_FRAME_LEN
        || !raw.is_char_boundary(body_end)
        || !raw.is_char_boundary(total_len)
    {
        return Err(DecodeError::InvalidValue {
            tag: BODY_LENGTH,
            value: msg_len.to_string(),
        });
    }

    Ok(FrameHeader {
        begin_string,
        header_size,
        body_end,
        total_len,
    })
}

/// Fast-path parsing for Tag 35 (`MsgType`, must be third field).
#[inline(always)]
pub(crate) fn scan_msg_type<'a>(
    raw: &'a str,
    bytes: &[u8],
    pos: usize,
    end: usize,
) -> Result<(&'a str, usize), DecodeError> {
    let slice = &bytes[pos..end];
    if slice.len() >= 5 && slice[..3] == *b"35=" && slice[3] != SOH {
        if slice[4] == SOH {
            return Ok((&raw[pos + 3..pos + 4], pos + 5));
        }
        if slice.len() >= 6 && slice[4] != SOH && slice[5] == SOH {
            return Ok((&raw[pos + 3..pos + 5], pos + 6));
        }
    }
    scan_required_frame_field(raw, pos, end, MSG_TYPE)
}

#[cold]
#[inline(never)]
fn scan_required_frame_field(
    raw: &str,
    pos: usize,
    end: usize,
    expected_tag: u32,
) -> Result<(&str, usize), DecodeError> {
    let (tag, start, val_end, next_pos) = scan_simple_field(raw, pos, end)?;
    if tag != expected_tag {
        return Err(DecodeError::MissingTag(expected_tag));
    }
    if start == val_end {
        return Err(DecodeError::InvalidValue {
            tag: expected_tag,
            value: String::new(),
        });
    }
    Ok((&raw[start..val_end], next_pos))
}

#[cold]
#[inline(never)]
fn parse_body_length_slow(raw: &str, pos: usize) -> Result<(usize, usize), DecodeError> {
    let (val, header_size) = scan_required_frame_field(raw, pos, raw.len(), BODY_LENGTH)?;
    let len = parse_ascii_u64(val.as_bytes())
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| DecodeError::InvalidValue {
            tag: BODY_LENGTH,
            value: val.to_string(),
        })?;
    Ok((len, header_size))
}

/// Fast 7-byte checksum validation (`10=xxx\x01`).
///
/// Returns `None` if `&bytes[body_end..total_len]` does not have the `10=???\x01` shape.
#[inline(always)]
pub(crate) fn validate_fast_checksum(
    raw: &str,
    bytes: &[u8],
    body_end: usize,
    total_len: usize,
) -> Option<Result<(), DecodeError>> {
    let trailer = &bytes[body_end..total_len];
    if trailer[..3] != *b"10=" || trailer[6] != SOH {
        return None;
    }
    let (d0, d1, d2) = (
        trailer[3].wrapping_sub(b'0'),
        trailer[4].wrapping_sub(b'0'),
        trailer[5].wrapping_sub(b'0'),
    );
    if d0 <= 9 && d1 <= 9 && d2 <= 9 {
        let val = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
        if val <= 255 {
            let expected = Message::calculate_checksum(&bytes[..body_end]);
            return Some(if expected == val as u8 {
                Ok(())
            } else {
                Err(DecodeError::InvalidChecksum {
                    expected,
                    actual: val as u8,
                })
            });
        }
    }
    Some(Err(DecodeError::InvalidValue {
        tag: CHECK_SUM,
        value: raw[body_end + 3..body_end + 6].to_string(),
    }))
}

#[cold]
#[inline(never)]
pub(crate) fn validate_checksum_slow(raw: &str, body_end: usize, total_len: usize) -> DecodeError {
    match scan_simple_field(raw, body_end, total_len) {
        Err(e) => e,
        Ok((tag, _, _, _)) if tag != CHECK_SUM => DecodeError::MissingTag(CHECK_SUM),
        Ok((_, v_start, v_end, _)) => DecodeError::InvalidValue {
            tag: CHECK_SUM,
            value: raw[v_start..v_end].to_string(),
        },
    }
}

pub(crate) struct CanonicalHeader<'a> {
    pub sender_comp_id: Option<&'a str>,
    pub target_comp_id: Option<&'a str>,
    pub msg_seq_num: Option<u64>,
    pub sending_time_raw: Option<&'a str>,
    pub seen_word0: u64,
}

/// Optional fast path for the canonical FIX header sequence
/// `49=<sender>\x0156=<target>\x0134=<seq>\x0152=<timestamp>\x01` right after `35=...`.
///
/// Any missing, out-of-order, empty, or malformed field leaves `scanner.pos` untouched so
/// the general loop handles arbitrary ordering and exact error reporting.
#[inline]
pub(crate) fn scan_canonical_header<'a>(
    scanner: &mut Scanner<'a>,
    allow_zero_seq: bool,
) -> CanonicalHeader<'a> {
    let mut out = CanonicalHeader {
        sender_comp_id: None,
        target_comp_id: None,
        msg_seq_num: None,
        sending_time_raw: None,
        seen_word0: 0,
    };

    let Some((s, next)) = take_str_field(scanner.raw, scanner.bytes, scanner.pos, b"49=") else {
        return out;
    };
    scanner.pos = next;
    out.sender_comp_id = Some(s);
    out.seen_word0 |= 1u64 << SENDER_COMP_ID;

    let Some((s, next)) = take_str_field(scanner.raw, scanner.bytes, scanner.pos, b"56=") else {
        return out;
    };
    scanner.pos = next;
    out.target_comp_id = Some(s);
    out.seen_word0 |= 1u64 << TARGET_COMP_ID;

    let Some((seq, next)) = take_u64_field(scanner.bytes, scanner.pos, b"34=", 18)
        .filter(|&(seq, _)| allow_zero_seq || seq != 0)
    else {
        return out;
    };
    scanner.pos = next;
    out.msg_seq_num = Some(seq);
    out.seen_word0 |= 1u64 << MSG_SEQ_NUM;

    let rest = &scanner.bytes[scanner.pos..];
    if rest.len() >= 21 && rest[..3] == *b"52=" {
        let start = scanner.pos + 3;
        let rel = if rest.len() >= 25 && rest[24] == SOH {
            Some(21)
        } else {
            find_soh(&scanner.bytes[start..])
        };
        if let Some(rel) = rel
            && is_valid_utc_timestamp(&scanner.bytes[start..start + rel])
        {
            scanner.pos = start + rel + 1;
            out.sending_time_raw = Some(&scanner.raw[start..start + rel]);
            out.seen_word0 |= 1u64 << SENDING_TIME;
        }
    }

    out
}

#[inline(always)]
fn take_str_field<'a>(
    raw: &'a str,
    bytes: &[u8],
    pos: usize,
    prefix: &[u8],
) -> Option<(&'a str, usize)> {
    if !bytes.get(pos..)?.starts_with(prefix) {
        return None;
    }
    let start = pos + prefix.len();
    let rel = find_soh(&bytes[start..])?;
    (rel > 0).then(|| (&raw[start..start + rel], start + rel + 1))
}

#[inline(always)]
fn take_u64_field(
    bytes: &[u8],
    pos: usize,
    prefix: &[u8],
    max_digits: usize,
) -> Option<(u64, usize)> {
    if !bytes.get(pos..)?.starts_with(prefix) {
        return None;
    }
    let start = pos + prefix.len();
    let mut i = start;
    let mut acc = 0u64;
    while i < bytes.len() {
        let b = bytes[i];
        let d = b.wrapping_sub(b'0');
        if d <= 9 {
            acc = acc.wrapping_mul(10).wrapping_add(d as u64);
            i += 1;
            continue;
        }
        let len = i - start;
        return (b == SOH && len > 0 && len <= max_digits).then_some((acc, i + 1));
    }
    None
}

#[derive(Clone, Copy)]
pub(crate) struct Scanner<'a> {
    raw: &'a str,
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
    pending_data_tag: u32,
    pending_data_len: usize,
}

impl<'a> Scanner<'a> {
    #[inline(always)]
    pub(crate) fn new(raw: &'a str, pos: usize, end: usize) -> Self {
        Self {
            raw,
            bytes: &raw.as_bytes()[..end],
            pos,
            pending_data_tag: 0,
            pending_data_len: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    #[inline(always)]
    pub(crate) fn set_pending_data(&mut self, tag: u32, len: usize) {
        self.pending_data_tag = tag;
        self.pending_data_len = len;
    }

    #[inline(always)]
    pub(crate) fn next_field(&mut self) -> Result<(u32, usize, usize), DecodeError> {
        if self.pending_data_tag != 0 {
            return self.next_field_with_data();
        }
        let (tag, start, end, next_pos) = scan_simple_bytes(self.raw, self.bytes, self.pos)?;
        self.pos = next_pos;
        Ok((tag, start, end))
    }

    #[cold]
    #[inline(never)]
    fn next_field_with_data(&mut self) -> Result<(u32, usize, usize), DecodeError> {
        let expected_tag = self.pending_data_tag;
        let data_len = self.pending_data_len;
        self.pending_data_tag = 0;

        let start = self.pos;
        let bytes = self.bytes;
        if start < bytes.len() && bytes[start] != b'0' {
            let mut i = start;
            let mut tag = 0u32;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'=' {
                    if i > start && tag == expected_tag {
                        let val_start = i + 1;
                        let Some(val_end) = val_start.checked_add(data_len) else {
                            return Err(malformed_field(self.raw, start, bytes.len()));
                        };
                        if val_end >= bytes.len()
                            || !self.raw.is_char_boundary(val_end)
                            || bytes[val_end] != SOH
                        {
                            return Err(malformed_field(self.raw, start, bytes.len()));
                        }
                        self.pos = val_end + 1;
                        return Ok((tag, val_start, val_end));
                    }
                    break;
                }
                let d = b.wrapping_sub(b'0');
                if d > 9 {
                    break;
                }
                let Some(next_tag) = tag.checked_mul(10).and_then(|t| t.checked_add(d as u32))
                else {
                    break;
                };
                tag = next_tag;
                i += 1;
            }
        }
        let (tag, v_start, v_end, next_pos) = scan_simple_bytes(self.raw, bytes, start)?;
        self.pos = next_pos;
        Ok((tag, v_start, v_end))
    }
}

/// Parse one `tag=value\x01` field using byte scanning (no UTF-8 split overhead).
#[inline(always)]
pub(crate) fn scan_simple_field(
    raw: &str,
    pos: usize,
    end: usize,
) -> Result<(u32, usize, usize, usize), DecodeError> {
    scan_simple_bytes(raw, &raw.as_bytes()[..end], pos)
}

#[inline(always)]
fn scan_simple_bytes(
    raw: &str,
    bytes: &[u8],
    pos: usize,
) -> Result<(u32, usize, usize, usize), DecodeError> {
    let mut i = pos;
    let mut tag = 0u64;

    while i < bytes.len() {
        let b = bytes[i];
        let d = b.wrapping_sub(b'0');
        if d <= 9 {
            tag = tag.wrapping_mul(10).wrapping_add(d as u64);
            i += 1;
            continue;
        }
        if b == b'=' {
            let digits = i - pos;
            let tag_u32 = if digits > 0 && digits <= 9 && bytes[pos] != b'0' {
                tag as u32
            } else {
                parse_tag_slow(raw, pos, i)?
            };
            let val_start = i + 1;
            let Some(rel_end) = find_soh(&bytes[val_start..]) else {
                return Err(malformed_field(raw, pos, bytes.len()));
            };
            let val_end = val_start + rel_end;
            return Ok((tag_u32, val_start, val_end, val_end + 1));
        }
        return Err(scan_tag_error(raw, bytes, pos, i));
    }

    Err(malformed_field(raw, pos, bytes.len()))
}

/// SWAR 8-byte scan for ASCII SOH (`0x01`).
#[inline(always)]
fn find_soh(haystack: &[u8]) -> Option<usize> {
    const SOH_MASK: u64 = 0x0101_0101_0101_0101;
    const HI_BITS: u64 = 0x8080_8080_8080_8080;

    let mut i = 0;
    while i + 8 <= haystack.len() {
        let word = u64::from_ne_bytes(haystack[i..i + 8].try_into().unwrap());
        let x = word ^ SOH_MASK;
        let hit = x.wrapping_sub(SOH_MASK) & !x & HI_BITS;
        if hit != 0 {
            #[cfg(target_endian = "little")]
            return Some(i + (hit.trailing_zeros() >> 3) as usize);
            #[cfg(target_endian = "big")]
            return Some(i + (hit.leading_zeros() >> 3) as usize);
        }
        i += 8;
    }
    while i < haystack.len() {
        if haystack[i] == SOH {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cold]
#[inline(never)]
fn parse_tag_slow(raw: &str, start: usize, end: usize) -> Result<u32, DecodeError> {
    let s = &raw[start..end];
    if s.starts_with('0') {
        return Err(DecodeError::InvalidTag(s.to_string()));
    }
    match s.parse::<u32>() {
        Ok(t) if t != 0 => Ok(t),
        _ => Err(DecodeError::InvalidTag(s.to_string())),
    }
}

#[cold]
#[inline(never)]
fn malformed_field(raw: &str, start: usize, end: usize) -> DecodeError {
    DecodeError::MalformedField(raw[start..end].to_string())
}

#[cold]
#[inline(never)]
fn scan_tag_error(raw: &str, bytes: &[u8], pos: usize, mut i: usize) -> DecodeError {
    if bytes[i] == SOH {
        return DecodeError::MalformedField(raw[pos..i].to_string());
    }
    while i < bytes.len() && bytes[i] != b'=' && bytes[i] != SOH {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'=' {
        DecodeError::InvalidTag(raw[pos..i].to_string())
    } else {
        DecodeError::MalformedField(raw[pos..i].to_string())
    }
}

// --- Zero-allocation byte-level FIX datatype validators ---

#[inline]
pub(crate) fn is_valid_type_bytes(field_type: FieldType, b: &[u8]) -> bool {
    match field_type {
        FieldType::Int => {
            let digits = b.strip_prefix(b"-").unwrap_or(b);
            !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)
        }
        FieldType::Length => parse_ascii_u64(b)
            .and_then(|n| usize::try_from(n).ok())
            .is_some(),
        FieldType::NumInGroup => parse_ascii_u64(b)
            .and_then(|n| usize::try_from(n).ok())
            .is_some_and(|n| n > 0),
        FieldType::SeqNum => parse_ascii_u64(b).is_some_and(|n| n > 0),
        FieldType::TagNum => {
            !b.starts_with(b"0")
                && parse_ascii_u64(b).is_some_and(|n| n > 0 && n <= u32::MAX as u64)
        }
        FieldType::DayOfMonth => parse_ascii_u64(b).is_some_and(|d| (1..=31).contains(&d)),
        FieldType::Float
        | FieldType::Qty
        | FieldType::Price
        | FieldType::PriceOffset
        | FieldType::Amt
        | FieldType::Percentage => is_fix_float(b),
        FieldType::Char => b.len() == 1 && (0x21..=0x7E).contains(&b[0]),
        FieldType::Boolean => b == b"Y" || b == b"N",
        FieldType::String | FieldType::Data => true,
        FieldType::MultipleValueString => {
            !b.is_empty() && b.split(|&c| c == b' ').all(|t| !t.is_empty())
        }
        FieldType::Country => matches!(b, [a, c] if a.is_ascii_uppercase() && c.is_ascii_uppercase()),
        FieldType::Currency => matches!(b, [a, c, d] if a.is_ascii_uppercase() && c.is_ascii_uppercase() && d.is_ascii_uppercase()),
        FieldType::Exchange => {
            b.len() == 4 && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        }
        FieldType::UtcDateOnly | FieldType::LocalMktDate => is_valid_date_yyyymmdd(b),
        FieldType::UtcTimeOnly => is_valid_time_only(b),
        FieldType::UtcTimestamp => is_valid_utc_timestamp(b),
        FieldType::MonthYear => is_valid_month_year(b),
    }
}

#[inline]
pub(crate) fn is_fix_float(b: &[u8]) -> bool {
    let body = b.strip_prefix(b"-").unwrap_or(b);
    let mut saw_dot = false;
    let mut saw_digit = false;
    for &c in body {
        match c {
            b'0'..=b'9' => saw_digit = true,
            b'.' if !saw_dot => saw_dot = true,
            _ => return false,
        }
    }
    saw_digit
}

#[inline(always)]
fn parse_2_digits(a: u8, b: u8) -> Option<u8> {
    let (d0, d1) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'));
    if d0 <= 9 && d1 <= 9 {
        Some(d0 * 10 + d1)
    } else {
        None
    }
}

#[inline(always)]
fn is_4_ascii_digits(b: &[u8; 4]) -> bool {
    let w = u32::from_ne_bytes(*b);
    ((w & 0xF0F0_F0F0) == 0x3030_3030)
        & ((w.wrapping_add(0x0606_0606) & 0xF0F0_F0F0) == 0x3030_3030)
}

#[inline]
fn is_valid_date_yyyymmdd(b: &[u8]) -> bool {
    const DAYS_IN_MONTH: [u8; 13] = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let Ok(b): Result<&[u8; 8], _> = b.try_into() else {
        return false;
    };
    if !is_4_ascii_digits(&[b[0], b[1], b[2], b[3]]) {
        return false;
    }
    let (Some(month), Some(day)) = (parse_2_digits(b[4], b[5]), parse_2_digits(b[6], b[7])) else {
        return false;
    };
    if month == 0 || month > 12 || day == 0 {
        return false;
    }
    if day <= DAYS_IN_MONTH[month as usize] {
        return true;
    }
    if month == 2 && day == 29 {
        let year = (b[0] - b'0') as i32 * 1000
            + (b[1] - b'0') as i32 * 100
            + (b[2] - b'0') as i32 * 10
            + (b[3] - b'0') as i32;
        return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    }
    false
}

#[inline]
fn is_valid_time_only(b: &[u8]) -> bool {
    if b.len() < 8 || b[2] != b':' || b[5] != b':' {
        return false;
    }
    let (Some(h), Some(m), Some(s)) = (
        parse_2_digits(b[0], b[1]),
        parse_2_digits(b[3], b[4]),
        parse_2_digits(b[6], b[7]),
    ) else {
        return false;
    };
    if h > 23 || m > 59 || s > 60 {
        return false;
    }
    match b.len() {
        8 => true,
        12 => b[8] == b'.' && b[9..12].iter().all(u8::is_ascii_digit),
        15 => b[8] == b'.' && b[9..15].iter().all(u8::is_ascii_digit),
        18 => b[8] == b'.' && b[9..18].iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// Pure-integer FIX UTC timestamp validator (`YYYYMMDD-HH:MM:SS[.sss[sss[sss]]]`).
#[inline]
pub(crate) fn is_valid_utc_timestamp(b: &[u8]) -> bool {
    b.len() >= 17
        && b[8] == b'-'
        && is_valid_date_yyyymmdd(&b[..8])
        && is_valid_time_only(&b[9..])
}

/// Directly constructs an `OffsetDateTime` from a FIX UTC timestamp (called lazily on demand).
#[inline]
pub(crate) fn parse_utc_timestamp_direct(b: &[u8]) -> Option<OffsetDateTime> {
    if !is_valid_utc_timestamp(b) {
        return None;
    }
    let year = (b[0] - b'0') as i32 * 1000
        + (b[1] - b'0') as i32 * 100
        + (b[2] - b'0') as i32 * 10
        + (b[3] - b'0') as i32;
    let month = Month::try_from(parse_2_digits(b[4], b[5])?).ok()?;
    let day = parse_2_digits(b[6], b[7])?;
    let date = Date::from_calendar_date(year, month, day).ok()?;

    let t = &b[9..];
    let hour = parse_2_digits(t[0], t[1])?;
    let min = parse_2_digits(t[3], t[4])?;
    let sec = parse_2_digits(t[6], t[7])?;
    let nanos = match t.len() {
        8 => 0,
        12 => parse_ascii_u64(&t[9..12])? as u32 * 1_000_000,
        15 => parse_ascii_u64(&t[9..15])? as u32 * 1_000,
        18 => parse_ascii_u64(&t[9..18])? as u32,
        _ => return None,
    };
    let time = Time::from_hms_nano(hour, min, sec.min(59), nanos).ok()?;
    Some(PrimitiveDateTime::new(date, time).assume_utc())
}

/// Relaxed FIX UTC timestamp parser allowing arbitrary subsecond digit counts (for `validate_field_types = false`).
#[cold]
#[inline(never)]
pub(crate) fn parse_utc_timestamp_relaxed(s: &str) -> Option<OffsetDateTime> {
    if let Some(dt) = parse_utc_timestamp_direct(s.as_bytes()) {
        return Some(dt);
    }
    PrimitiveDateTime::parse(s, &FIX_TIME_SUBSEC_FMT)
        .ok()
        .map(PrimitiveDateTime::assume_utc)
}

#[inline]
fn is_valid_month_year(b: &[u8]) -> bool {
    match b {
        [y0, y1, y2, y3, m0, m1] | [y0, y1, y2, y3, m0, m1, b'w', b'1'..=b'5'] => {
            is_4_ascii_digits(&[*y0, *y1, *y2, *y3])
                && parse_2_digits(*m0, *m1).is_some_and(|m| (1..=12).contains(&m))
        }
        _ => is_valid_date_yyyymmdd(b),
    }
}

// --- Fast, allocation-free ASCII wire encoding helpers ---

const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

#[inline]
pub(crate) fn format_u64_buf(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = 20usize;
    while n >= 100 {
        let d = ((n % 100) * 2) as usize;
        n /= 100;
        i -= 2;
        buf[i] = DEC_DIGITS_LUT[d];
        buf[i + 1] = DEC_DIGITS_LUT[d + 1];
    }
    if n < 10 {
        i -= 1;
        buf[i] = b'0' + (n as u8);
    } else {
        let d = (n * 2) as usize;
        i -= 2;
        buf[i] = DEC_DIGITS_LUT[d];
        buf[i + 1] = DEC_DIGITS_LUT[d + 1];
    }
    &buf[i..]
}

#[inline]
pub(crate) fn format_i64_buf(n: i64, buf: &mut [u8; 21]) -> &[u8] {
    let mut u = n.unsigned_abs();
    let mut i = 21usize;
    while u >= 100 {
        let d = ((u % 100) * 2) as usize;
        u /= 100;
        i -= 2;
        buf[i] = DEC_DIGITS_LUT[d];
        buf[i + 1] = DEC_DIGITS_LUT[d + 1];
    }
    if u < 10 {
        i -= 1;
        buf[i] = b'0' + (u as u8);
    } else {
        let d = (u * 2) as usize;
        i -= 2;
        buf[i] = DEC_DIGITS_LUT[d];
        buf[i + 1] = DEC_DIGITS_LUT[d + 1];
    }
    if n < 0 {
        i -= 1;
        buf[i] = b'-';
    }
    &buf[i..]
}

#[inline]
pub(crate) fn push_u64(out: &mut Vec<u8>, n: u64) {
    let mut buf = [0u8; 20];
    out.extend_from_slice(format_u64_buf(n, &mut buf));
}

#[inline]
pub(crate) fn push_u32(out: &mut Vec<u8>, n: u32) {
    push_u64(out, n as u64);
}

#[inline]
pub(crate) fn write_usize_ascii(dst: &mut [u8], n: usize) -> usize {
    let mut buf = [0u8; 20];
    let s = format_u64_buf(n as u64, &mut buf);
    dst[..s.len()].copy_from_slice(s);
    s.len()
}

/// Formats a UTC `OffsetDateTime` as `YYYYMMDD-HH:MM:SS.sss` in 21 ASCII bytes without allocation.
#[inline]
pub(crate) fn format_fix_timestamp_21(dt: OffsetDateTime) -> Option<[u8; 21]> {
    let utc = dt.to_offset(time::UtcOffset::UTC);
    let (year, month, day) = utc.to_calendar_date();
    if !(0..=9999).contains(&year) {
        return None;
    }
    let y = year as usize;
    let y_hi = (y / 100) * 2;
    let y_lo = (y % 100) * 2;
    let mo = (month as usize) * 2;
    let d = (day as usize) * 2;
    let (hour, min, sec, ms) = utc.to_hms_milli();
    let h = (hour as usize) * 2;
    let mi = (min as usize) * 2;
    let s = (sec as usize) * 2;
    let ms_hi = (ms / 100) as u8;
    let ms_lo = ((ms % 100) as usize) * 2;

    Some([
        DEC_DIGITS_LUT[y_hi],
        DEC_DIGITS_LUT[y_hi + 1],
        DEC_DIGITS_LUT[y_lo],
        DEC_DIGITS_LUT[y_lo + 1],
        DEC_DIGITS_LUT[mo],
        DEC_DIGITS_LUT[mo + 1],
        DEC_DIGITS_LUT[d],
        DEC_DIGITS_LUT[d + 1],
        b'-',
        DEC_DIGITS_LUT[h],
        DEC_DIGITS_LUT[h + 1],
        b':',
        DEC_DIGITS_LUT[mi],
        DEC_DIGITS_LUT[mi + 1],
        b':',
        DEC_DIGITS_LUT[s],
        DEC_DIGITS_LUT[s + 1],
        b'.',
        b'0' + ms_hi,
        DEC_DIGITS_LUT[ms_lo],
        DEC_DIGITS_LUT[ms_lo + 1],
    ])
}

#[inline]
pub(crate) fn push_tag_bytes_checked(
    out: &mut Vec<u8>,
    tag: u32,
    val: &[u8],
) -> Result<(), EncodeError> {
    if val.contains(&SOH) {
        return Err(EncodeError::ContainsDelimiter { tag });
    }
    push_tag_bytes(out, tag, val);
    Ok(())
}

#[inline]
pub(crate) fn push_tag_timestamp_checked(
    out: &mut Vec<u8>,
    tag: u32,
    dt: OffsetDateTime,
) -> Result<(), EncodeError> {
    let Some(buf) = format_fix_timestamp_21(dt) else {
        return Err(EncodeError::InvalidTimestamp { tag });
    };
    push_u32(out, tag);
    out.push(b'=');
    out.extend_from_slice(&buf);
    out.push(SOH);
    Ok(())
}

#[inline]
pub(crate) fn push_tag_field_value_checked(
    out: &mut Vec<u8>,
    tag: u32,
    val: &crate::FieldValue,
    is_data: bool,
) -> Result<(), EncodeError> {
    if !is_data && val.contains_soh() {
        return Err(EncodeError::ContainsDelimiter { tag });
    }
    push_tag_field_value(out, tag, val);
    Ok(())
}

#[inline]
pub(crate) fn push_tag_bytes(out: &mut Vec<u8>, tag: u32, val: &[u8]) {
    push_u32(out, tag);
    out.push(b'=');
    out.extend_from_slice(val);
    out.push(SOH);
}

#[inline]
pub(crate) fn push_tag_u64(out: &mut Vec<u8>, tag: u32, val: u64) {
    push_u32(out, tag);
    out.push(b'=');
    push_u64(out, val);
    out.push(SOH);
}

#[inline]
pub(crate) fn push_tag_field_value(out: &mut Vec<u8>, tag: u32, val: &crate::FieldValue) {
    push_u32(out, tag);
    out.push(b'=');
    val.write_bytes(out);
    out.push(SOH);
}
