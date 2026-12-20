use std::sync::Arc;

use fix_protocol::msg_types::{HEARTBEAT, LOGON};
use fix_protocol::tags::{ENCRYP_METHOD, HEART_BT_INT, TEST_REQ_ID};
use fix_protocol::{
    Auth, DecodeError, Dictionary, FieldType, FixVersion, Message, Section, SpecError,
    ValidationConfig, ValidationError, Validator,
};

fn load_fix44_dict() -> Arc<Dictionary> {
    Arc::new(Dictionary::from_file("specs/FIX44.xml").expect("load specs/FIX44.xml"))
}

/// Build a valid wire message with computed BodyLength (9) and CheckSum (10).
fn build_fix(begin_string: &str, body_from_35: &str) -> String {
    let prefix = format!("8={begin_string}\x019={}\x01{body_from_35}", body_from_35.len());
    let checksum: u8 = prefix
        .as_bytes()
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    format!("{prefix}10={checksum:03}\x01")
}

#[test]
fn load_quickfix_fix44_dictionary() {
    let dict = load_fix44_dict();
    assert_eq!(dict.begin_string(), "FIX.4.4");
    assert_eq!(dict.version(), &FixVersion::Fix44);
    assert_eq!(dict.field_count(), 912);
    assert_eq!(dict.message_count(), 93);

    // LENGTH -> DATA pairs discovered automatically
    assert_eq!(dict.field(95).unwrap().associated_data_tag(), Some(96));
    assert_eq!(dict.field(212).unwrap().associated_data_tag(), Some(213));
    assert_eq!(dict.field(93).unwrap().associated_data_tag(), Some(89));
    assert_eq!(dict.field(354).unwrap().associated_data_tag(), Some(355));

    // Component-first repeating group resolves delimiter tag recursively (NoRelatedSym -> Instrument -> Symbol 55)
    let md_req = dict.message("V").expect("MarketDataRequest");
    let no_related_sym = md_req
        .body()
        .find_group(146)
        .expect("NoRelatedSym group on MarketDataRequest");
    assert_eq!(no_related_sym.delimiter_tag(), 55);
}

#[test]
fn message_stores_and_encodes_begin_string_without_hardcoding() {
    let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());
    let mut msg = Message::with_version(FixVersion::Fix44, LOGON, &auth, 1);
    msg.add(ENCRYP_METHOD, 0);
    msg.add(HEART_BT_INT, 30);

    let wire = msg.encode();
    assert!(wire.starts_with("8=FIX.4.4\x01"));

    let validator = Validator::new(load_fix44_dict());
    let decoded = Message::decode_with_validator(&wire, &validator).expect("valid FIX 4.4 Logon");
    assert_eq!(decoded.version(), &FixVersion::Fix44);
    assert_eq!(decoded.begin_string(), "FIX.4.4");
    assert_eq!(decoded.msg_seq_num, 1);
    assert_eq!(decoded.get_u32(ENCRYP_METHOD), Some(0));
    assert_eq!(decoded.get_u32(HEART_BT_INT), Some(30));

    // Re-encoding preserves FIX.4.4
    assert!(decoded.encode().starts_with("8=FIX.4.4\x01"));

    // Custom BeginString also preserved by Message::decode
    let custom_raw = build_fix(
        "FIX.4.4_CUSTOM",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01",
    );
    let custom_decoded = Message::decode(&custom_raw).unwrap();
    assert_eq!(
        custom_decoded.version(),
        &FixVersion::Custom("FIX.4.4_CUSTOM".to_string())
    );
    assert_eq!(custom_decoded.begin_string(), "FIX.4.4_CUSTOM");
    assert_eq!(custom_decoded.encode(), custom_raw);
}

#[test]
fn version_mismatch_rejected_and_configurable() {
    let dict = load_fix44_dict();
    let validator = Validator::new(dict.clone());
    let raw_42 = build_fix(
        "FIX.4.2",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01",
    );

    assert_eq!(
        validator.decode(&raw_42).err(),
        Some(ValidationError::VersionMismatch {
            expected: "FIX.4.4".into(),
            actual: "FIX.4.2".into(),
        })
    );

    let relaxed = Validator::with_config(
        dict,
        ValidationConfig::default().with_validate_begin_string(false),
    );
    let msg = relaxed.decode(&raw_42).expect("allowed when disabled");
    assert_eq!(msg.version(), &FixVersion::Fix42);
}

#[test]
fn unknown_fields_decoded_without_failing_by_default() {
    let dict = load_fix44_dict();
    let validator = Validator::new(dict.clone());

    let raw = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01112=PING\x019999=CUSTOM_VAL\x015001=42\x01",
    );
    let msg = validator.decode(&raw).expect("unknown tags should pass");
    assert_eq!(msg.get_str(TEST_REQ_ID), Some("PING"));
    assert_eq!(msg.get_str(9999), Some("CUSTOM_VAL"));
    assert_eq!(msg.get_u32(5001), Some(42));

    // Strict unknown-field rejection can still be opted into via config.
    let strict = Validator::with_config(
        dict,
        ValidationConfig::default().with_allow_unknown_fields(false),
    );
    assert_eq!(
        strict.decode(&raw).err(),
        Some(ValidationError::UnknownTag(9999))
    );
}

#[test]
fn strict_section_order_is_configurable() {
    let dict = load_fix44_dict();

    // Header field 43 (PossDupFlag) placed AFTER body field 112 (TestReqID)
    let out_of_order = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01112=PING\x0143=Y\x01",
    );

    // Default config: strict_section_order is false -> passes
    let default_validator = Validator::new(dict.clone());
    let msg = default_validator
        .decode(&out_of_order)
        .expect("default allows non-strict section order");
    assert_eq!(msg.get_bool_yn(43), Some(true));

    // Enabled: strict_section_order is true -> fails
    let strict_validator = Validator::with_config(
        dict.clone(),
        ValidationConfig::default().with_strict_section_order(true),
    );
    assert_eq!(
        strict_validator.decode(&out_of_order).err(),
        Some(ValidationError::InvalidSectionOrder {
            tag: 43,
            found: Section::Header,
            current: Section::Body,
        })
    );

    // Body field placed AFTER trailer field (93 SignatureLength) fails in strict mode
    let body_after_trailer = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0193=4\x0189=SIG1\x01112=PING\x01",
    );
    assert_eq!(
        strict_validator.decode(&body_after_trailer).err(),
        Some(ValidationError::InvalidSectionOrder {
            tag: 112,
            found: Section::Body,
            current: Section::Trailer,
        })
    );

    // Proper Header -> Body -> Trailer order succeeds in strict mode (including unknown tag)
    let proper_order = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0143=N\x01112=PING\x019999=EXTRA\x0193=4\x0189=SIG1\x01",
    );
    let decoded = strict_validator
        .decode(&proper_order)
        .expect("proper Header->Body->Trailer passes strict mode");
    assert_eq!(decoded.get_str(89), Some("SIG1"));
    assert_eq!(decoded.get_str(9999), Some("EXTRA"));
}

#[test]
fn required_fields_and_unexpected_known_tags() {
    let validator = Validator::new(load_fix44_dict());

    // Missing required header field 52 (SendingTime)
    let missing_52 = build_fix("FIX.4.4", "35=0\x0149=S\x0156=T\x0134=1\x01");
    assert_eq!(
        validator.decode(&missing_52).err(),
        Some(ValidationError::MissingRequiredTag {
            tag: 52,
            context: "Header".into(),
        })
    );

    // Missing required body field 108 (HeartBtInt) on Logon (35=A)
    let missing_hb = build_fix(
        "FIX.4.4",
        "35=A\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0198=0\x01",
    );
    assert_eq!(
        validator.decode(&missing_hb).err(),
        Some(ValidationError::MissingRequiredTag {
            tag: 108,
            context: "Logon".into(),
        })
    );

    // Known tag 54 (Side) is not defined on Heartbeat (35=0)
    let side_on_hb = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0154=1\x01",
    );
    assert_eq!(
        validator.decode(&side_on_hb).err(),
        Some(ValidationError::TagNotDefinedForMessage {
            tag: 54,
            msg_type: "0".into(),
        })
    );

    // Unknown MsgType
    let bad_mt = build_fix(
        "FIX.4.4",
        "35=ZZZ\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01",
    );
    assert_eq!(
        validator.decode(&bad_mt).err(),
        Some(ValidationError::UnknownMsgType("ZZZ".into()))
    );

    // Duplicate tag outside repeating group
    let dup = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01112=A\x01112=B\x01",
    );
    assert_eq!(
        validator.decode(&dup).err(),
        Some(ValidationError::DuplicateTag { tag: 112 })
    );
}

#[test]
fn valid_new_order_single_with_nested_repeating_groups_and_unknown_tag() {
    let validator = Validator::with_config(
        load_fix44_dict(),
        ValidationConfig::default().with_strict_section_order(true),
    );

    // NewOrderSingle (35=D) with:
    // - Header NoHops (627=1)
    // - Parties (453=2) with nested PartySubIDs (802=2) in entry 1
    // - MultipleValueString ExecInst (18=1 2 5)
    // - Custom unknown tag 9001 inside group and 9002 in body
    let body = concat!(
        "35=D\x0149=BUYER\x0156=VENUE\x0134=42\x0152=20261219-11:30:00.123456\x01",
        "627=1\x01628=HOP1\x01629=20261219-11:29:59.000\x01630=9\x01",
        "11=ORD-001\x01",
        "453=2\x01",
        "448=TRADER1\x01447=D\x01452=12\x019001=CUSTOM_IN_GRP\x01",
        "802=2\x01523=SUB1\x01803=1\x01523=SUB2\x01803=2\x01",
        "448=FIRM1\x01447=D\x01452=1\x01",
        "55=AAPL\x01",
        "54=1\x01",
        "60=20261219-11:30:00.123\x01",
        "38=100.5\x01",
        "40=2\x01",
        "44=185.25\x01",
        "15=USD\x01",
        "18=1 2 5\x01",
        "200=202612w2\x01",
        "207=XNAS\x01",
        "470=US\x01",
        "9002=CUSTOM_BODY\x01",
    );
    let wire = build_fix("FIX.4.4", body);
    let msg = validator.decode(&wire).expect("valid NewOrderSingle");

    assert_eq!(msg.get_message_type(), "D");
    assert_eq!(msg.version(), &FixVersion::Fix44);
    assert_eq!(msg.get_str(55), Some("AAPL"));
    assert_eq!(msg.get_str(9001), Some("CUSTOM_IN_GRP"));
    assert_eq!(msg.get_str(9002), Some("CUSTOM_BODY"));
}

#[test]
fn repeating_group_validation_errors() {
    let validator = Validator::new(load_fix44_dict());

    // 1. Group count mismatch (453=2 but only 1 entry provided)
    let bad_count = build_fix(
        "FIX.4.4",
        "35=D\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0111=O1\x01453=2\x01448=P1\x01447=D\x01452=1\x0155=AAPL\x0154=1\x0160=20261219-11:30:00.000\x0140=1\x01",
    );
    assert_eq!(
        validator.decode(&bad_count).err(),
        Some(ValidationError::InvalidGroupCount {
            tag: 453,
            expected: 2,
            actual: 1,
        })
    );

    // 2. Wrong delimiter tag right after 453=1 (expected 448 PartyID, got 447 PartyIDSource)
    let bad_delim = build_fix(
        "FIX.4.4",
        "35=D\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0111=O1\x01453=1\x01447=D\x01448=P1\x0155=AAPL\x0154=1\x0160=20261219-11:30:00.000\x0140=1\x01",
    );
    assert_eq!(
        validator.decode(&bad_delim).err(),
        Some(ValidationError::UnexpectedGroupDelimiter {
            group_tag: 453,
            expected_delimiter: 448,
            actual_tag: 447,
        })
    );

    // 3. Duplicate tag inside the same repeating group entry
    let dup_in_entry = build_fix(
        "FIX.4.4",
        "35=D\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0111=O1\x01453=1\x01448=P1\x01447=D\x01447=C\x0155=AAPL\x0154=1\x0160=20261219-11:30:00.000\x0140=1\x01",
    );
    assert_eq!(
        validator.decode(&dup_in_entry).err(),
        Some(ValidationError::DuplicateTag { tag: 447 })
    );

    // 4. Component-first group delimiter (MarketDataRequest 35=V, NoRelatedSym 146 -> Symbol 55)
    let valid_md = build_fix(
        "FIX.4.4",
        "35=V\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01262=REQ1\x01263=1\x01264=0\x01267=1\x01269=0\x01146=2\x0155=AAPL\x0155=MSFT\x01",
    );
    assert!(validator.decode(&valid_md).is_ok());

    let bad_md_delim = build_fix(
        "FIX.4.4",
        "35=V\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01262=REQ1\x01263=1\x01264=0\x01267=1\x01269=0\x01146=1\x0148=037833100\x01",
    );
    assert_eq!(
        validator.decode(&bad_md_delim).err(),
        Some(ValidationError::UnexpectedGroupDelimiter {
            group_tag: 146,
            expected_delimiter: 55,
            actual_tag: 48,
        })
    );
}

#[test]
fn datatype_and_enum_validation() {
    let validator = Validator::new(load_fix44_dict());

    // SEQNUM must be positive (>= 1)
    let seq_zero = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=0\x0152=20261219-11:30:00.000\x01",
    );
    assert_eq!(
        validator.decode(&seq_zero).err(),
        Some(ValidationError::InvalidFieldType {
            tag: 34,
            expected: FieldType::SeqNum,
            value: "0".into(),
        })
    );

    // Invalid enum value for Side (54=Z)
    let bad_side = build_fix(
        "FIX.4.4",
        "35=D\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0111=O1\x0154=Z\x0160=20261219-11:30:00.000\x0140=1\x01",
    );
    assert_eq!(
        validator.decode(&bad_side).err(),
        Some(ValidationError::InvalidFieldValue {
            tag: 54,
            value: "Z".into(),
        })
    );

    // Invalid MultipleValueString token (18=1 BAD)
    let bad_mvs = build_fix(
        "FIX.4.4",
        "35=D\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0111=O1\x0154=1\x0160=20261219-11:30:00.000\x0140=1\x0118=1 BAD\x01",
    );
    assert_eq!(
        validator.decode(&bad_mvs).err(),
        Some(ValidationError::InvalidFieldValue {
            tag: 18,
            value: "1 BAD".into(),
        })
    );

    // Invalid calendar date (2025 is not a leap year -> Feb 29 invalid)
    let bad_date = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20250229-11:30:00.000\x01",
    );
    assert_eq!(
        validator.decode(&bad_date).err(),
        Some(ValidationError::InvalidFieldType {
            tag: 52,
            expected: FieldType::UtcTimestamp,
            value: "20250229-11:30:00.000".into(),
        })
    );

    // Leap year 2024 Feb 29 is valid
    let leap_date = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20240229-23:59:59.999\x01",
    );
    assert!(validator.decode(&leap_date).is_ok());

    // Invalid Price float
    let bad_price = build_fix(
        "FIX.4.4",
        "35=D\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0111=O1\x0154=1\x0160=20261219-11:30:00.000\x0140=2\x0144=12.3.4\x01",
    );
    assert_eq!(
        validator.decode(&bad_price).err(),
        Some(ValidationError::InvalidFieldType {
            tag: 44,
            expected: FieldType::Price,
            value: "12.3.4".into(),
        })
    );

    // Empty value rejected by default
    let empty_val = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01112=\x01",
    );
    assert_eq!(
        validator.decode(&empty_val).err(),
        Some(ValidationError::EmptyValue { tag: 112 })
    );
}

#[test]
fn data_field_with_embedded_soh_bytes_decodes_cleanly() {
    let validator = Validator::new(load_fix44_dict());
    let payload = "A\x01B=C\x01D"; // 7 bytes including two SOH delimiters!
    let body = format!(
        "35=A\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0198=0\x01108=30\x0195={}\x0196={payload}\x01",
        payload.len()
    );
    let wire = build_fix("FIX.4.4", &body);
    let msg = validator
        .decode(&wire)
        .expect("DATA field with embedded SOH should decode");
    assert_eq!(msg.get_u32(95), Some(7));
    assert_eq!(msg.get_str(96), Some(payload));
}

#[test]
fn streaming_decode_next_handles_multiple_messages_and_partial_frames() {
    let validator = Validator::new(load_fix44_dict());
    let m1 = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01112=ONE\x01",
    );
    let m2 = build_fix(
        "FIX.4.4",
        "35=A\x0149=S\x0156=T\x0134=2\x0152=20261219-11:30:01.000\x0198=0\x01108=30\x01",
    );
    let partial = &m1[..m1.len() - 10];
    let stream = format!("{m1}{m2}{partial}");

    let (dec1, len1) = Message::decode_next_with_validator(&stream, &validator).unwrap();
    assert_eq!(dec1.get_message_type(), HEARTBEAT);
    assert_eq!(dec1.get_str(TEST_REQ_ID), Some("ONE"));
    assert_eq!(len1, m1.len());

    let (dec2, len2) = Message::decode_next_with_validator(&stream[len1..], &validator).unwrap();
    assert_eq!(dec2.get_message_type(), LOGON);
    assert_eq!(dec2.msg_seq_num, 2);
    assert_eq!(len2, m2.len());

    let err = Message::decode_next_with_validator(&stream[len1 + len2..], &validator).unwrap_err();
    assert!(matches!(
        err,
        ValidationError::Decode(DecodeError::InvalidBodyLength { .. })
    ));
}

#[test]
fn invalid_xml_specs_return_spec_error() {
    assert!(matches!(
        Dictionary::from_xml("<notfix/>"),
        Err(SpecError::InvalidFormat(_))
    ));
    assert!(matches!(
        Dictionary::from_xml("<fix major='4' minor='4'><broken>"),
        Err(SpecError::Xml(_))
    ));

    // Cyclic component detection
    let cyclic_xml = r#"
    <fix type='FIX' major='4' minor='4'>
      <header/>
      <trailer/>
      <messages>
        <message name='M' msgtype='0' msgcat='admin'>
          <component name='A' required='N'/>
        </message>
      </messages>
      <components>
        <component name='A'><component name='B' required='N'/></component>
        <component name='B'><component name='A' required='N'/></component>
      </components>
      <fields/>
    </fix>
    "#;
    assert!(matches!(
        Dictionary::from_xml(cyclic_xml),
        Err(SpecError::InvalidFormat(_))
    ));
}

#[test]
fn validator_api_errors_display_and_edge_cases() {
    use std::error::Error;

    // Section Display
    assert_eq!(Section::Header.to_string(), "Header");
    assert_eq!(Section::Body.to_string(), "Body");
    assert_eq!(Section::Trailer.to_string(), "Trailer");

    // ValidationError Display & source for every variant
    let decode_ve = ValidationError::Decode(DecodeError::MissingTag(10));
    assert!(decode_ve.source().is_some());
    assert!(!decode_ve.to_string().is_empty());

    let other_errs = [
        ValidationError::VersionMismatch {
            expected: "FIX.4.4".into(),
            actual: "FIX.4.2".into(),
        },
        ValidationError::UnknownMsgType("ZZ".into()),
        ValidationError::UnknownTag(9999),
        ValidationError::TagNotDefinedForMessage {
            tag: 54,
            msg_type: "0".into(),
        },
        ValidationError::MissingRequiredTag {
            tag: 108,
            context: "Logon".into(),
        },
        ValidationError::DuplicateTag { tag: 112 },
        ValidationError::InvalidSectionOrder {
            tag: 43,
            found: Section::Header,
            current: Section::Body,
        },
        ValidationError::EmptyValue { tag: 112 },
        ValidationError::InvalidFieldType {
            tag: 34,
            expected: FieldType::SeqNum,
            value: "0".into(),
        },
        ValidationError::InvalidFieldValue {
            tag: 54,
            value: "Z".into(),
        },
        ValidationError::InvalidGroupCount {
            tag: 453,
            expected: 2,
            actual: 1,
        },
        ValidationError::UnexpectedGroupDelimiter {
            group_tag: 453,
            expected_delimiter: 448,
            actual_tag: 447,
        },
    ];
    for e in &other_errs {
        assert!(e.source().is_none());
        assert!(!e.to_string().is_empty());
    }

    // Validator::from_file, dictionary(), config(), set_config(), decode trailing garbage
    let mut v = Validator::from_file("specs/FIX44.xml").unwrap();
    assert_eq!(v.dictionary().begin_string(), "FIX.4.4");
    assert!(v.config().validate_begin_string);
    v.set_config(ValidationConfig::default().with_strict_section_order(true));
    assert!(v.config().strict_section_order);

    let hb = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261220-12:00:00.000\x01",
    );
    assert_eq!(
        v.decode(&format!("{hb}GARBAGE")).err(),
        Some(ValidationError::Decode(DecodeError::MalformedField(
            "GARBAGE".into()
        )))
    );

    // Missing required field inside a repeating group (NewOrderList 35=E, NoOrders 73 requires 11, 67, 54)
    let missing_in_group = build_fix(
        "FIX.4.4",
        "35=E\x0149=S\x0156=T\x0134=1\x0152=20261220-12:00:00.000\x0166=L1\x01394=1\x0168=1\x0173=1\x0111=O1\x0154=1\x01",
    );
    assert_eq!(
        v.decode(&missing_in_group).err(),
        Some(ValidationError::MissingRequiredTag {
            tag: 67,
            context: "group NoOrders".into(),
        })
    );

    // Relaxed config edge cases: empty sender/target, invalid seq_num
    let relaxed = Validator::with_config(
        load_fix44_dict(),
        ValidationConfig::default()
            .with_reject_empty_values(false)
            .with_validate_field_types(false),
    );
    let empty_sender = build_fix(
        "FIX.4.4",
        "35=0\x0149=\x0156=T\x0134=1\x0152=20261220-12:00:00.000\x01",
    );
    assert_eq!(
        relaxed.decode(&empty_sender).err(),
        Some(ValidationError::Decode(DecodeError::InvalidValue {
            tag: 49,
            value: String::new(),
        }))
    );
    let empty_target = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=\x0134=1\x0152=20261220-12:00:00.000\x01",
    );
    assert_eq!(
        relaxed.decode(&empty_target).err(),
        Some(ValidationError::Decode(DecodeError::InvalidValue {
            tag: 56,
            value: String::new(),
        }))
    );
    let bad_seq = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=abc\x0152=20261220-12:00:00.000\x01",
    );
    assert_eq!(
        relaxed.decode(&bad_seq).err(),
        Some(ValidationError::Decode(DecodeError::InvalidValue {
            tag: 34,
            value: "abc".into(),
        }))
    );

    // Custom XML via Validator::from_xml:
    // - optional SendingTime (52 omitted -> send_time is None)
    // - custom non-interned msgtype "ZZ"
    // - required trailer tag (93)
    // - LENGTH+DATA inside repeating group (95/96) & mismatched DATA length
    let custom_xml = r#"
    <fix type='FIX' major='4' minor='4'>
      <header>
        <field name='BeginString' required='Y'/>
        <field name='BodyLength' required='Y'/>
        <field name='MsgType' required='Y'/>
        <field name='SenderCompID' required='Y'/>
        <field name='TargetCompID' required='Y'/>
        <field name='MsgSeqNum' required='Y'/>
        <field name='SendingTime' required='N'/>
      </header>
      <trailer>
        <field name='SignatureLength' required='Y'/>
        <field name='Signature' required='Y'/>
        <field name='CheckSum' required='Y'/>
      </trailer>
      <messages>
        <message name='Custom' msgtype='ZZ' msgcat='app'>
          <group name='NoItems' required='N'>
            <field name='ItemID' required='Y'/>
            <field name='RawDataLength' required='N'/>
            <field name='RawData' required='N'/>
          </group>
        </message>
      </messages>
      <fields>
        <field number='8' name='BeginString' type='STRING'/>
        <field number='9' name='BodyLength' type='LENGTH'/>
        <field number='10' name='CheckSum' type='STRING'/>
        <field number='34' name='MsgSeqNum' type='SEQNUM'/>
        <field number='35' name='MsgType' type='STRING'/>
        <field number='49' name='SenderCompID' type='STRING'/>
        <field number='52' name='SendingTime' type='UTCTIMESTAMP'/>
        <field number='56' name='TargetCompID' type='STRING'/>
        <field number='89' name='Signature' type='DATA'/>
        <field number='93' name='SignatureLength' type='LENGTH'/>
        <field number='95' name='RawDataLength' type='LENGTH'/>
        <field number='96' name='RawData' type='DATA'/>
        <field number='500' name='NoItems' type='NUMINGROUP'/>
        <field number='501' name='ItemID' type='STRING'/>
      </fields>
    </fix>
    "#;
    let custom_v = Validator::from_xml(custom_xml).unwrap();

    // Missing required trailer tag (89 comes before 93 in sorted required_tags)
    let no_trailer = build_fix("FIX.4.4", "35=ZZ\x0149=S\x0156=T\x0134=1\x01");
    assert_eq!(
        custom_v.decode(&no_trailer).err(),
        Some(ValidationError::MissingRequiredTag {
            tag: 89,
            context: "Trailer".into(),
        })
    );

    // Valid custom message: omitted 52, DATA inside group, trailer 93/89
    let ok_custom = build_fix(
        "FIX.4.4",
        "35=ZZ\x0149=S\x0156=T\x0134=1\x01500=1\x01501=I1\x0195=3\x0196=A\x01B\x0193=2\x0189=OK\x01",
    );
    let dec = custom_v.decode(&ok_custom).unwrap();
    assert_eq!(dec.get_message_type(), "ZZ");
    assert_eq!(dec.send_time, None);
    assert_eq!(dec.get_str(96), Some("A\x01B"));

    // Mismatched DATA length when LENGTH is non-numeric or overflows (triggers validate_length_data_pair mismatch when validate_field_types=false)
    let mut relaxed_custom = custom_v.clone();
    relaxed_custom.set_config(ValidationConfig::default().with_validate_field_types(false));
    let mismatch_data = build_fix(
        "FIX.4.4",
        "35=ZZ\x0149=S\x0156=T\x0134=1\x0193=2\x0189=OK\x01",
    );
    assert!(relaxed_custom.decode(&mismatch_data).is_ok());

    let bad_len_data = build_fix(
        "FIX.4.4",
        "35=ZZ\x0149=S\x0156=T\x0134=1\x0193=9\x0189=OK\x01",
    );
    assert!(matches!(
        custom_v.decode(&bad_len_data),
        Err(ValidationError::Decode(DecodeError::MalformedField(_)))
    ));
}
