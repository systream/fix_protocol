use std::borrow::Cow;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, LazyLock};

use time::PrimitiveDateTime;
use time::format_description::{self, BorrowedFormatItem};

use crate::dictionary::{Dictionary, FieldSpec, FieldType, GroupSpec, SpecError, TagSet};
use crate::field::{Field, SEPARATOR};
use crate::msg_types::{HEARTBEAT, LOGON};
use crate::tags::{
    BEGIN_STRING, BODY_LENGTH, CHECK_SUM, MSG_SEQ_NUM, MSG_TYPE, SENDER_COMP_ID, SENDING_TIME,
    TARGET_COMP_ID,
};
use crate::{Auth, CHECKSUM_LEN, DecodeError, FIX_TIME_MS_FMT, FIX_TIME_SEC_FMT, FixVersion, Message};

static FIX_TIME_SUBSEC_FMT: LazyLock<Vec<BorrowedFormatItem<'static>>> = LazyLock::new(|| {
    format_description::parse_borrowed::<2>(
        "[year][month][day]-[hour]:[minute]:[second].[subsecond]",
    )
    .expect("valid FIX subsecond timestamp format")
});

/// Logical section of a FIX message, ordered `Header < Body < Trailer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    Header,
    Body,
    Trailer,
}

impl fmt::Display for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Section::Header => f.write_str("Header"),
            Section::Body => f.write_str("Body"),
            Section::Trailer => f.write_str("Trailer"),
        }
    }
}

/// Configurable validation behavior for [`Validator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationConfig {
    /// Require `BeginString` (tag 8) to match the loaded dictionary version. Default: `true`.
    pub validate_begin_string: bool,
    /// Enforce strict `Header -> Body -> Trailer` tag ordering. Default: `false`.
    pub strict_section_order: bool,
    /// Allow tags not present in the XML dictionary to be decoded without failing. Default: `true`.
    pub allow_unknown_fields: bool,
    /// Reject known dictionary tags that are not defined for the message's `MsgType`. Default: `true`.
    pub reject_unexpected_message_fields: bool,
    /// Reject empty field values (e.g. `58=\x01`) for non-`DATA` fields. Default: `true`.
    pub reject_empty_values: bool,
    /// Validate field value syntax against the dictionary datatype (`INT`, `FLOAT`, `UTCTIMESTAMP`, etc.). Default: `true`.
    pub validate_field_types: bool,
    /// Validate field values against `<value enum='...'/>` definitions in the dictionary. Default: `true`.
    pub validate_enum_values: bool,
}

impl Default for ValidationConfig {
    fn default() -> Self {
        Self {
            validate_begin_string: true,
            strict_section_order: false,
            allow_unknown_fields: true,
            reject_unexpected_message_fields: true,
            reject_empty_values: true,
            validate_field_types: true,
            validate_enum_values: true,
        }
    }
}

impl ValidationConfig {
    pub fn with_validate_begin_string(mut self, enabled: bool) -> Self {
        self.validate_begin_string = enabled;
        self
    }

    pub fn with_strict_section_order(mut self, enabled: bool) -> Self {
        self.strict_section_order = enabled;
        self
    }

    pub fn with_allow_unknown_fields(mut self, enabled: bool) -> Self {
        self.allow_unknown_fields = enabled;
        self
    }

    pub fn with_reject_unexpected_message_fields(mut self, enabled: bool) -> Self {
        self.reject_unexpected_message_fields = enabled;
        self
    }

    pub fn with_reject_empty_values(mut self, enabled: bool) -> Self {
        self.reject_empty_values = enabled;
        self
    }

    pub fn with_validate_field_types(mut self, enabled: bool) -> Self {
        self.validate_field_types = enabled;
        self
    }

    pub fn with_validate_enum_values(mut self, enabled: bool) -> Self {
        self.validate_enum_values = enabled;
        self
    }
}

/// Errors produced by integrated FIX decoding and specification validation.
#[derive(Debug, PartialEq, Eq)]
pub enum ValidationError {
    Decode(DecodeError),
    VersionMismatch {
        expected: String,
        actual: String,
    },
    UnknownMsgType(String),
    UnknownTag(u32),
    TagNotDefinedForMessage {
        tag: u32,
        msg_type: String,
    },
    MissingRequiredTag {
        tag: u32,
        context: String,
    },
    DuplicateTag {
        tag: u32,
    },
    InvalidSectionOrder {
        tag: u32,
        found: Section,
        current: Section,
    },
    EmptyValue {
        tag: u32,
    },
    InvalidFieldType {
        tag: u32,
        expected: FieldType,
        value: String,
    },
    InvalidFieldValue {
        tag: u32,
        value: String,
    },
    InvalidGroupCount {
        tag: u32,
        expected: usize,
        actual: usize,
    },
    UnexpectedGroupDelimiter {
        group_tag: u32,
        expected_delimiter: u32,
        actual_tag: u32,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidationError::Decode(e) => write!(f, "{e}"),
            ValidationError::VersionMismatch { expected, actual } => {
                write!(f, "FIX version mismatch: expected {expected}, got {actual}")
            }
            ValidationError::UnknownMsgType(mt) => write!(f, "unknown FIX MsgType: {mt}"),
            ValidationError::UnknownTag(tag) => write!(f, "unknown FIX tag: {tag}"),
            ValidationError::TagNotDefinedForMessage { tag, msg_type } => {
                write!(f, "tag {tag} is not defined for MsgType '{msg_type}'")
            }
            ValidationError::MissingRequiredTag { tag, context } => {
                write!(f, "missing required tag {tag} in {context}")
            }
            ValidationError::DuplicateTag { tag } => {
                write!(f, "duplicate tag {tag} outside repeating group")
            }
            ValidationError::InvalidSectionOrder {
                tag,
                found,
                current,
            } => {
                write!(
                    f,
                    "invalid section order for tag {tag}: found {found} tag while in {current}"
                )
            }
            ValidationError::EmptyValue { tag } => {
                write!(f, "empty value for tag {tag}")
            }
            ValidationError::InvalidFieldType {
                tag,
                expected,
                value,
            } => {
                write!(
                    f,
                    "invalid value for tag {tag} (expected {expected}): '{value}'"
                )
            }
            ValidationError::InvalidFieldValue { tag, value } => {
                write!(f, "value '{value}' is not in allowed enum set for tag {tag}")
            }
            ValidationError::InvalidGroupCount {
                tag,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "repeating group {tag} count mismatch: expected {expected}, got {actual}"
                )
            }
            ValidationError::UnexpectedGroupDelimiter {
                group_tag,
                expected_delimiter,
                actual_tag,
            } => {
                write!(
                    f,
                    "repeating group {group_tag} expected delimiter tag {expected_delimiter}, got {actual_tag}"
                )
            }
        }
    }
}

impl std::error::Error for ValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ValidationError::Decode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<DecodeError> for ValidationError {
    fn from(err: DecodeError) -> Self {
        ValidationError::Decode(err)
    }
}

/// Integrated FIX decoder and specification validator backed by a compiled [`Dictionary`].
#[derive(Debug, Clone)]
pub struct Validator {
    dictionary: Arc<Dictionary>,
    config: ValidationConfig,
}

impl Validator {
    pub fn new(dictionary: Arc<Dictionary>) -> Self {
        Self {
            dictionary,
            config: ValidationConfig::default(),
        }
    }

    pub fn with_config(dictionary: Arc<Dictionary>, config: ValidationConfig) -> Self {
        Self { dictionary, config }
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, SpecError> {
        Ok(Self::new(Arc::new(Dictionary::from_file(path)?)))
    }

    pub fn from_xml(xml: &str) -> Result<Self, SpecError> {
        Ok(Self::new(Arc::new(Dictionary::from_xml(xml)?)))
    }

    pub fn dictionary(&self) -> &Dictionary {
        &self.dictionary
    }

    pub fn config(&self) -> &ValidationConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: ValidationConfig) {
        self.config = config;
    }

    /// Decode and validate a single complete FIX message. Fails if trailing bytes remain.
    pub fn decode(&self, raw: &str) -> Result<Message, ValidationError> {
        let (msg, consumed) = self.decode_next(raw)?;
        if consumed != raw.len() {
            return Err(DecodeError::MalformedField(raw[consumed..].to_string()).into());
        }
        Ok(msg)
    }

    /// Decode and validate the next FIX message from a stream buffer, returning `(Message, bytes_consumed)`.
    pub fn decode_next(&self, raw: &str) -> Result<(Message, usize), ValidationError> {
        if raw.is_empty() {
            return Err(DecodeError::MalformedField(String::new()).into());
        }

        // Tag 8: BeginString (must be first)
        let (version_tag, version_value, rest) = Message::parse_next(raw)?;
        if version_tag != BEGIN_STRING {
            return Err(DecodeError::MissingTag(BEGIN_STRING).into());
        }
        if version_value.is_empty() {
            return Err(DecodeError::InvalidValue {
                tag: BEGIN_STRING,
                value: String::new(),
            }
            .into());
        }
        if self.config.validate_begin_string && version_value != self.dictionary.begin_string() {
            return Err(ValidationError::VersionMismatch {
                expected: self.dictionary.begin_string().to_string(),
                actual: version_value.to_string(),
            });
        }

        // Tag 9: BodyLength (must be second)
        let (msg_len_tag, msg_len_str, rest) = Message::parse_next(rest)?;
        if msg_len_tag != BODY_LENGTH {
            return Err(DecodeError::MissingTag(BODY_LENGTH).into());
        }
        if msg_len_str.is_empty() || !msg_len_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DecodeError::InvalidValue {
                tag: BODY_LENGTH,
                value: msg_len_str.to_string(),
            }
            .into());
        }
        let msg_len: usize = msg_len_str.parse().map_err(|_| DecodeError::InvalidValue {
            tag: BODY_LENGTH,
            value: msg_len_str.to_string(),
        })?;

        let expected_msg_len =
            rest.len()
                .checked_sub(CHECKSUM_LEN)
                .ok_or(DecodeError::InvalidBodyLength {
                    expected: rest.len(),
                    actual: msg_len,
                })?;

        if msg_len > expected_msg_len {
            return Err(DecodeError::InvalidBodyLength {
                expected: expected_msg_len,
                actual: msg_len,
            }
            .into());
        }

        let header_size = raw.len() - rest.len();
        let frame = &rest[..msg_len + CHECKSUM_LEN];
        let total_len = header_size + msg_len + CHECKSUM_LEN;

        // Tag 35: MsgType (must be third)
        let (msg_type_tag, msg_type_str, frame_rest) = Message::parse_next(frame)?;
        if msg_type_tag != MSG_TYPE {
            return Err(DecodeError::MissingTag(MSG_TYPE).into());
        }
        if msg_type_str.is_empty() {
            return Err(DecodeError::InvalidValue {
                tag: MSG_TYPE,
                value: String::new(),
            }
            .into());
        }

        let msg_spec = self
            .dictionary
            .message(msg_type_str)
            .ok_or_else(|| ValidationError::UnknownMsgType(msg_type_str.to_string()))?;

        // Tokenize all remaining fields with LENGTH -> DATA awareness (zero value allocations).
        let mut raw_fields = self.tokenize_frame(frame_rest)?;

        // Pop and validate CheckSum (tag 10, must be last).
        let (checksum_tag, checksum_str) = raw_fields
            .pop()
            .ok_or(DecodeError::MissingTag(CHECK_SUM))?;
        if checksum_tag != CHECK_SUM {
            return Err(DecodeError::MissingTag(CHECK_SUM).into());
        }
        if checksum_str.len() != 3 || !checksum_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DecodeError::InvalidValue {
                tag: CHECK_SUM,
                value: checksum_str.to_string(),
            }
            .into());
        }
        let checksum_actual: u8 = checksum_str.parse().map_err(|_| DecodeError::InvalidValue {
            tag: CHECK_SUM,
            value: checksum_str.to_string(),
        })?;
        let checksum_expected = Message::calculate_checksum(&raw.as_bytes()[..header_size + msg_len]);
        if checksum_expected != checksum_actual {
            return Err(DecodeError::InvalidChecksum {
                expected: checksum_expected,
                actual: checksum_actual,
            }
            .into());
        }

        // Validate message structure, section ordering, repeating groups, field types, and enums.
        self.validate_fields(&raw_fields, msg_type_str, msg_spec)?;

        // Build Message from validated fields (including unknown fields).
        let mut sender_comp_id: Option<&str> = None;
        let mut target_comp_id: Option<&str> = None;
        let mut msg_seq_num_str: Option<&str> = None;
        let mut sending_time_str: Option<&str> = None;
        let mut body: Vec<Field> = Vec::with_capacity(raw_fields.len());

        for &(tag, value) in &raw_fields {
            match tag {
                SENDER_COMP_ID if sender_comp_id.is_none() => sender_comp_id = Some(value),
                TARGET_COMP_ID if target_comp_id.is_none() => target_comp_id = Some(value),
                MSG_SEQ_NUM if msg_seq_num_str.is_none() => msg_seq_num_str = Some(value),
                SENDING_TIME if sending_time_str.is_none() => sending_time_str = Some(value),
                _ => body.push(Field::new(tag, value)),
            }
        }

        let sender_comp_id = sender_comp_id.ok_or(DecodeError::MissingTag(SENDER_COMP_ID))?;
        if sender_comp_id.is_empty() {
            return Err(DecodeError::InvalidValue {
                tag: SENDER_COMP_ID,
                value: String::new(),
            }
            .into());
        }

        let target_comp_id = target_comp_id.ok_or(DecodeError::MissingTag(TARGET_COMP_ID))?;
        if target_comp_id.is_empty() {
            return Err(DecodeError::InvalidValue {
                tag: TARGET_COMP_ID,
                value: String::new(),
            }
            .into());
        }

        let seq_str = msg_seq_num_str.ok_or(DecodeError::MissingTag(MSG_SEQ_NUM))?;
        if seq_str.is_empty() || !seq_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DecodeError::InvalidValue {
                tag: MSG_SEQ_NUM,
                value: seq_str.to_string(),
            }
            .into());
        }
        let msg_seq_num: u64 = seq_str.parse().map_err(|_| DecodeError::InvalidValue {
            tag: MSG_SEQ_NUM,
            value: seq_str.to_string(),
        })?;

        let send_time = match sending_time_str {
            Some(ts) => {
                let dt = PrimitiveDateTime::parse(ts, &FIX_TIME_MS_FMT)
                    .or_else(|_| PrimitiveDateTime::parse(ts, &FIX_TIME_SEC_FMT))
                    .or_else(|_| PrimitiveDateTime::parse(ts, &FIX_TIME_SUBSEC_FMT))
                    .map_err(|_| DecodeError::InvalidValue {
                        tag: SENDING_TIME,
                        value: ts.to_string(),
                    })?;
                Some(dt.assume_utc())
            }
            None => None,
        };

        let auth = Auth::new(sender_comp_id.to_string(), target_comp_id.to_string());
        let msg_type = match msg_type_str {
            HEARTBEAT => Cow::Borrowed(HEARTBEAT),
            LOGON => Cow::Borrowed(LOGON),
            other => Cow::Owned(other.to_string()),
        };

        let message = Message::from_parts(
            FixVersion::from_begin_string(version_value),
            msg_type,
            auth,
            msg_seq_num,
            body,
            send_time,
        );

        Ok((message, total_len))
    }

    fn tokenize_frame<'a>(&self, mut rest: &'a str) -> Result<Vec<(u32, &'a str)>, DecodeError> {
        let mut fields = Vec::with_capacity(16);
        let mut pending_data: Option<(u32, usize)> = None;

        while !rest.is_empty() {
            if let Some((expected_data_tag, data_len)) = pending_data.take() {
                if let Some((tag, value, next_rest)) =
                    try_parse_data_field(rest, expected_data_tag, data_len)?
                {
                    fields.push((tag, value));
                    rest = next_rest;
                    continue;
                }
            }

            let (tag, value, next_rest) = Message::parse_next(rest)?;
            if let Some(field_spec) = self.dictionary.field(tag)
                && let Some(data_tag) = field_spec.associated_data_tag()
                && !value.is_empty()
                && value.bytes().all(|b| b.is_ascii_digit())
                && let Ok(len) = value.parse::<usize>()
            {
                pending_data = Some((data_tag, len));
            }

            fields.push((tag, value));
            rest = next_rest;
        }

        Ok(fields)
    }

    fn validate_fields(
        &self,
        fields: &[(u32, &str)],
        msg_type: &str,
        msg_spec: &crate::dictionary::MessageSpec,
    ) -> Result<(), ValidationError> {
        let header = self.dictionary.header();
        let trailer = self.dictionary.trailer();
        let body = msg_spec.body();

        let mut seen_header = TagSet::new();
        let mut seen_body = TagSet::new();
        let mut seen_trailer = TagSet::new();

        // Framing tags were already parsed and validated.
        seen_header.insert(BEGIN_STRING);
        seen_header.insert(BODY_LENGTH);
        seen_header.insert(MSG_TYPE);
        seen_trailer.insert(CHECK_SUM);

        let mut current_section = Section::Header;
        let mut cursor = 0usize;

        while cursor < fields.len() {
            let (tag, value) = fields[cursor];
            cursor += 1;

            let Some(field_spec) = self.dictionary.field(tag) else {
                if self.config.allow_unknown_fields {
                    continue;
                }
                return Err(ValidationError::UnknownTag(tag));
            };

            let section = if header.allowed_tags().contains(tag) {
                Some(Section::Header)
            } else if trailer.allowed_tags().contains(tag) {
                Some(Section::Trailer)
            } else if body.allowed_tags().contains(tag) {
                Some(Section::Body)
            } else {
                None
            };

            let Some(section) = section else {
                if self.config.reject_unexpected_message_fields {
                    return Err(ValidationError::TagNotDefinedForMessage {
                        tag,
                        msg_type: msg_type.to_string(),
                    });
                }
                self.validate_field_value(field_spec, value)?;
                continue;
            };

            if self.config.strict_section_order {
                if section < current_section {
                    return Err(ValidationError::InvalidSectionOrder {
                        tag,
                        found: section,
                        current: current_section,
                    });
                }
                current_section = section;
            }

            let seen_set = match section {
                Section::Header => &mut seen_header,
                Section::Body => &mut seen_body,
                Section::Trailer => &mut seen_trailer,
            };
            if !seen_set.insert(tag) {
                return Err(ValidationError::DuplicateTag { tag });
            }

            self.validate_field_value(field_spec, value)?;

            let group_spec = match section {
                Section::Header => header.find_group(tag),
                Section::Body => body.find_group(tag),
                Section::Trailer => trailer.find_group(tag),
            };
            if let Some(group_spec) = group_spec {
                let expected_count = parse_group_count(tag, value)?;
                self.validate_group(fields, &mut cursor, group_spec, expected_count)?;
            }
        }

        for &req_tag in header.required_tags() {
            if !seen_header.contains(req_tag) {
                return Err(ValidationError::MissingRequiredTag {
                    tag: req_tag,
                    context: "Header".to_string(),
                });
            }
        }

        for &req_tag in body.required_tags() {
            if !seen_body.contains(req_tag) {
                return Err(ValidationError::MissingRequiredTag {
                    tag: req_tag,
                    context: msg_spec.name().to_string(),
                });
            }
        }

        for &req_tag in trailer.required_tags() {
            if !seen_trailer.contains(req_tag) {
                return Err(ValidationError::MissingRequiredTag {
                    tag: req_tag,
                    context: "Trailer".to_string(),
                });
            }
        }

        Ok(())
    }

    fn validate_group(
        &self,
        fields: &[(u32, &str)],
        cursor: &mut usize,
        group: &GroupSpec,
        expected_count: usize,
    ) -> Result<(), ValidationError> {
        let mut entries_seen: usize = 0;
        let mut entry_seen = TagSet::new();

        while *cursor < fields.len() {
            let (tag, value) = fields[*cursor];

            if tag == group.delimiter_tag() {
                if entries_seen > 0 {
                    check_group_required(group, &entry_seen)?;
                }
                entries_seen += 1;
                entry_seen.clear();
                *cursor += 1;

                entry_seen.insert(tag);
                if let Some(spec) = self.dictionary.field(tag) {
                    self.validate_field_value(spec, value)?;
                }
                if let Some(nested) = group.find_nested_group(tag) {
                    let nested_count = parse_group_count(tag, value)?;
                    self.validate_group(fields, cursor, nested, nested_count)?;
                }
            } else if entries_seen == 0 {
                return Err(ValidationError::UnexpectedGroupDelimiter {
                    group_tag: group.num_in_group_tag(),
                    expected_delimiter: group.delimiter_tag(),
                    actual_tag: tag,
                });
            } else if group.allowed_tags().contains(tag) {
                *cursor += 1;
                if !entry_seen.insert(tag) {
                    return Err(ValidationError::DuplicateTag { tag });
                }
                if let Some(spec) = self.dictionary.field(tag) {
                    self.validate_field_value(spec, value)?;
                }
                if let Some(nested) = group.find_nested_group(tag) {
                    let nested_count = parse_group_count(tag, value)?;
                    self.validate_group(fields, cursor, nested, nested_count)?;
                }
            } else if self.config.allow_unknown_fields && self.dictionary.field(tag).is_none() {
                // Unknown tag encountered while inside a group: allow and decode without breaking group state.
                *cursor += 1;
            } else {
                break;
            }
        }

        if entries_seen > 0 {
            check_group_required(group, &entry_seen)?;
        }

        if entries_seen != expected_count {
            return Err(ValidationError::InvalidGroupCount {
                tag: group.num_in_group_tag(),
                expected: expected_count,
                actual: entries_seen,
            });
        }

        Ok(())
    }

    fn validate_field_value(&self, spec: &FieldSpec, value: &str) -> Result<(), ValidationError> {
        let field_type = spec.field_type();
        if value.is_empty() {
            if field_type == FieldType::Data || !self.config.reject_empty_values {
                return Ok(());
            }
            return Err(ValidationError::EmptyValue { tag: spec.tag() });
        }

        if self.config.validate_field_types && !is_valid_type(field_type, value) {
            return Err(ValidationError::InvalidFieldType {
                tag: spec.tag(),
                expected: field_type,
                value: value.to_string(),
            });
        }

        if self.config.validate_enum_values && spec.has_enum_values() {
            if field_type.is_multiple_value() {
                for token in value.split(' ') {
                    if token.is_empty() || !spec.is_allowed_value(token) {
                        return Err(ValidationError::InvalidFieldValue {
                            tag: spec.tag(),
                            value: value.to_string(),
                        });
                    }
                }
            } else if !spec.is_allowed_value(value) {
                return Err(ValidationError::InvalidFieldValue {
                    tag: spec.tag(),
                    value: value.to_string(),
                });
            }
        }

        Ok(())
    }
}

fn check_group_required(group: &GroupSpec, entry_seen: &TagSet) -> Result<(), ValidationError> {
    for &req_tag in group.required_tags() {
        if !entry_seen.contains(req_tag) {
            return Err(ValidationError::MissingRequiredTag {
                tag: req_tag,
                context: format!("group {}", group.name()),
            });
        }
    }
    Ok(())
}

fn parse_group_count(tag: u32, value: &str) -> Result<usize, ValidationError> {
    if !is_positive_int(value) {
        return Err(ValidationError::InvalidFieldType {
            tag,
            expected: FieldType::NumInGroup,
            value: value.to_string(),
        });
    }
    value.parse::<usize>().map_err(|_| ValidationError::InvalidFieldType {
        tag,
        expected: FieldType::NumInGroup,
        value: value.to_string(),
    })
}

/// Attempt to parse an exact-length `DATA` field when preceded by its paired `LENGTH` field.
/// Returns `Ok(None)` if the next tag is not `expected_data_tag`, letting the caller fall back to SOH splitting.
fn try_parse_data_field<'a>(
    raw: &'a str,
    expected_data_tag: u32,
    data_len: usize,
) -> Result<Option<(u32, &'a str, &'a str)>, DecodeError> {
    let Some((tag_str, after_eq)) = raw.split_once('=') else {
        return Err(DecodeError::MalformedField(raw.to_string()));
    };
    if tag_str.is_empty() || tag_str.starts_with('+') {
        return Err(DecodeError::InvalidTag(tag_str.to_string()));
    }
    let tag: u32 = tag_str
        .parse()
        .map_err(|_| DecodeError::InvalidTag(tag_str.to_string()))?;
    if tag != expected_data_tag {
        return Ok(None);
    }

    if after_eq.len() <= data_len
        || !after_eq.is_char_boundary(data_len)
        || after_eq.as_bytes()[data_len] != SEPARATOR as u8
    {
        return Err(DecodeError::MalformedField(raw.to_string()));
    }

    let value = &after_eq[..data_len];
    let rest = &after_eq[data_len + 1..];
    Ok(Some((tag, value, rest)))
}

// --- Zero-allocation FIX datatype validators ---

fn is_valid_type(field_type: FieldType, value: &str) -> bool {
    match field_type {
        FieldType::Int => is_signed_int(value),
        FieldType::Length => is_non_negative_int(value),
        FieldType::NumInGroup | FieldType::SeqNum => is_positive_int(value),
        FieldType::TagNum => is_positive_int(value) && !value.starts_with('0'),
        FieldType::DayOfMonth => {
            is_non_negative_int(value)
                && value
                    .parse::<u8>()
                    .is_ok_and(|d| (1..=31).contains(&d))
        }
        FieldType::Float
        | FieldType::Qty
        | FieldType::Price
        | FieldType::PriceOffset
        | FieldType::Amt
        | FieldType::Percentage => is_fix_float(value),
        FieldType::Char => {
            let bytes = value.as_bytes();
            bytes.len() == 1 && (0x21..=0x7E).contains(&bytes[0])
        }
        FieldType::Boolean => value == "Y" || value == "N",
        FieldType::String | FieldType::Data => true,
        FieldType::MultipleValueString => {
            !value.is_empty() && !value.split(' ').any(|tok| tok.is_empty())
        }
        FieldType::Country => {
            let b = value.as_bytes();
            b.len() == 2 && b.iter().all(|c| c.is_ascii_uppercase())
        }
        FieldType::Currency => {
            let b = value.as_bytes();
            b.len() == 3 && b.iter().all(|c| c.is_ascii_uppercase())
        }
        FieldType::Exchange => {
            let b = value.as_bytes();
            b.len() == 4 && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        }
        FieldType::UtcDateOnly | FieldType::LocalMktDate => is_valid_date_yyyymmdd(value.as_bytes()),
        FieldType::UtcTimeOnly => is_valid_time_only(value.as_bytes()),
        FieldType::UtcTimestamp => is_valid_utc_timestamp(value.as_bytes()),
        FieldType::MonthYear => is_valid_month_year(value.as_bytes()),
    }
}

#[inline]
fn is_signed_int(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

#[inline]
fn is_non_negative_int(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

#[inline]
fn is_positive_int(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.bytes().any(|b| b != b'0')
}

fn is_fix_float(s: &str) -> bool {
    let body = s.strip_prefix('-').unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    let mut saw_dot = false;
    let mut saw_digit = false;
    for b in body.bytes() {
        match b {
            b'0'..=b'9' => saw_digit = true,
            b'.' if !saw_dot => saw_dot = true,
            _ => return false,
        }
    }
    saw_digit
}

fn parse_digits_u32(bytes: &[u8]) -> Option<u32> {
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (b - b'0') as u32;
    }
    Some(acc)
}

fn is_valid_date_yyyymmdd(b: &[u8]) -> bool {
    if b.len() != 8 {
        return false;
    }
    let Some(year) = parse_digits_u32(&b[0..4]) else {
        return false;
    };
    let Some(month) = parse_digits_u32(&b[4..6]) else {
        return false;
    };
    let Some(day) = parse_digits_u32(&b[6..8]) else {
        return false;
    };
    if !(1..=12).contains(&month) {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

fn is_valid_time_only(b: &[u8]) -> bool {
    if b.len() < 8 {
        return false;
    }
    if b[2] != b':' || b[5] != b':' {
        return false;
    }
    let Some(hour) = parse_digits_u32(&b[0..2]) else {
        return false;
    };
    let Some(min) = parse_digits_u32(&b[3..5]) else {
        return false;
    };
    let Some(sec) = parse_digits_u32(&b[6..8]) else {
        return false;
    };
    if hour > 23 || min > 59 || sec > 60 {
        return false;
    }
    if b.len() == 8 {
        return true;
    }
    // Optional fractional seconds: .sss (or 6/9 digits)
    if b[8] != b'.' {
        return false;
    }
    let frac = &b[9..];
    matches!(frac.len(), 3 | 6 | 9) && frac.iter().all(|c| c.is_ascii_digit())
}

fn is_valid_utc_timestamp(b: &[u8]) -> bool {
    if b.len() < 17 || b[8] != b'-' {
        return false;
    }
    is_valid_date_yyyymmdd(&b[0..8]) && is_valid_time_only(&b[9..])
}

fn is_valid_month_year(b: &[u8]) -> bool {
    match b.len() {
        6 => {
            parse_digits_u32(&b[0..4]).is_some()
                && parse_digits_u32(&b[4..6]).is_some_and(|m| (1..=12).contains(&m))
        }
        8 => {
            if b[6] == b'w' {
                parse_digits_u32(&b[0..4]).is_some()
                    && parse_digits_u32(&b[4..6]).is_some_and(|m| (1..=12).contains(&m))
                    && (b'1'..=b'5').contains(&b[7])
            } else {
                is_valid_date_yyyymmdd(b)
            }
        }
        _ => false,
    }
}
