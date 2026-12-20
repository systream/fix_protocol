use std::sync::Arc;

use fix_protocol::fix44::{
    CL_ORD_ID, CURRENCY, ENCRYPT_METHOD, EXEC_INST, EncryptMethod, ExecInst, HEART_BT_INT,
    Heartbeat, Logon, NO_PARTY_IDS, NO_PARTY_SUB_IDS, NewOrderSingle, NoPartyIDsEntry,
    NoPartySubIDsEntry, ORD_TYPE, ORDER_QTY, OrdType, PARTY_ID, PARTY_ID_SOURCE, PARTY_ROLE,
    PARTY_SUB_ID, PARTY_SUB_ID_TYPE, PRICE, PartyIDSource, PartyRole, PartySubIDType, RAW_DATA,
    SIDE, SYMBOL, Side, TEST_REQ_ID, TRANSACT_TIME,
};
use fix_protocol::{
    Auth, DecodeError, DecodeScratch, Dictionary, FastValidator, FixVersion, Section,
    ValidationConfig, ValidationError, Validator,
};

fn build_fix(begin_string: &str, body_from_35: &str) -> String {
    let prefix = format!("8={begin_string}\x019={}\x01{body_from_35}", body_from_35.len());
    let checksum: u8 = prefix
        .as_bytes()
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    format!("{prefix}10={checksum:03}\x01")
}

fn runtime_validator(config: ValidationConfig) -> Validator {
    let dict = Arc::new(Dictionary::from_file("specs/FIX44.xml").expect("load FIX44.xml"));
    Validator::with_config(dict, config)
}

#[test]
fn fast_validator_matches_runtime_validator_on_complex_valid_messages() {
    let config = ValidationConfig::default().with_strict_section_order(true);
    let rt = runtime_validator(config.clone());
    let fast = FastValidator::with_config(config);
    let mut scratch = DecodeScratch::with_capacity(64);

    let auth = Auth::new("BUYER".into(), "VENUE".into());
    let order_wire = NewOrderSingle::new()
        .with(CL_ORD_ID, "ORD-777")
        .with(SIDE, Side::Buy)
        .with(TRANSACT_TIME, "20261219-12:00:00.123456")
        .with(ORD_TYPE, OrdType::Limit)
        .with(SYMBOL, "AAPL")
        .with(ORDER_QTY, 250)
        .with(PRICE, 185.25)
        .with(CURRENCY, "USD")
        .with(EXEC_INST, [ExecInst::NotHeld, ExecInst::Work])
        .add(
            NO_PARTY_IDS,
            NoPartyIDsEntry::new()
                .with(PARTY_ID, "TRADER1")
                .with(PARTY_ID_SOURCE, PartyIDSource::Proprietary)
                .with(PARTY_ROLE, PartyRole::ExecutingTrader)
                .with_raw_field(9001, "IN_GROUP")
                .add(
                    NO_PARTY_SUB_IDS,
                    NoPartySubIDsEntry::new()
                        .with(PARTY_SUB_ID, "SUB1")
                        .with(PARTY_SUB_ID_TYPE, PartySubIDType::Firm),
                ),
        )
        .with_raw_field(9002, "IN_BODY")
        .into_message(&auth, 42)
        .encode();

    let rt_msg = rt.decode(&order_wire).expect("runtime valid");
    let fast_ref = fast
        .decode_ref(&order_wire, &mut scratch)
        .expect("fast zero-copy valid");

    assert_eq!(fast_ref.begin_string(), rt_msg.begin_string());
    assert_eq!(fast_ref.msg_type(), rt_msg.get_message_type());
    assert_eq!(fast_ref.sender_comp_id(), rt_msg.auth().sender());
    assert_eq!(fast_ref.target_comp_id(), rt_msg.auth().target());
    assert_eq!(fast_ref.msg_seq_num(), rt_msg.msg_seq_num);
    assert_eq!(fast_ref.send_time(), rt_msg.send_time);
    assert_eq!(fast_ref.get_str(55), Some("AAPL"));
    assert_eq!(fast_ref.get_str(44), Some("185.25"));
    assert_eq!(fast_ref.get_str(9001), Some("IN_GROUP"));
    assert_eq!(fast_ref.get_str(9002), Some("IN_BODY"));
    assert_eq!(fast_ref.body_len(), rt_msg.body().len());

    let fast_owned = fast_ref.to_owned_message();
    assert_eq!(fast_owned.version(), &FixVersion::Fix44);
    assert_eq!(fast_owned.body(), rt_msg.body());
}

#[test]
fn fast_validator_handles_embedded_soh_data_fields_and_header_groups() {
    let config = ValidationConfig::default().with_strict_section_order(true);
    let fast = FastValidator::with_config(config);
    let mut scratch = DecodeScratch::with_capacity(32);

    let auth = Auth::new("CLIENT".into(), "SERVER".into());
    let payload = "A\x01B=C\x01D";
    let wire = Logon::new()
        .with(ENCRYPT_METHOD, EncryptMethod::None)
        .with(HEART_BT_INT, 30)
        .with(RAW_DATA, payload)
        .into_message(&auth, 1)
        .encode();

    let msg_ref = fast
        .decode_ref(&wire, &mut scratch)
        .expect("SOH-containing RawData should decode");
    assert_eq!(msg_ref.get_u32(95), Some(7));
    assert_eq!(msg_ref.get_str(96), Some(payload));

    // Header NoHops (627) repeating group in strict section order
    let hops_wire = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01627=2\x01628=H1\x01629=20261219-11:29:00.000\x01630=1\x01628=H2\x01629=20261219-11:29:01.000\x01630=2\x01112=PING\x01",
    );
    let hops_ref = fast
        .decode_ref(&hops_wire, &mut scratch)
        .expect("NoHops header group valid");
    assert_eq!(hops_ref.get_u32(627), Some(2));
    assert_eq!(hops_ref.get_str(112), Some("PING"));
}

#[test]
fn fast_validator_streaming_loop_reuses_scratch_zero_lifetime_friction() {
    let fast = FastValidator::new();
    let auth = Auth::new("C".into(), "S".into());
    let mut acc = String::new();
    for seq in 1..=5 {
        acc.push_str(
            &Heartbeat::new()
                .with(TEST_REQ_ID, format!("T{seq}"))
                .into_message(&auth, seq)
                .encode(),
        );
    }
    // Append a partial truncated message at the end
    let partial = Heartbeat::new().into_message(&auth, 6).encode();
    acc.push_str(&partial[..partial.len() - 8]);

    let mut scratch = DecodeScratch::with_capacity(16);
    let mut seqs = Vec::new();
    while !acc.is_empty() {
        let consumed = match fast.decode_next_ref(&acc, &mut scratch) {
            Ok((msg_ref, len)) => {
                seqs.push(msg_ref.msg_seq_num());
                assert_eq!(
                    msg_ref.get_str(112),
                    Some(format!("T{}", msg_ref.msg_seq_num()).as_str())
                );
                len
            }
            Err(ValidationError::Decode(DecodeError::InvalidBodyLength { .. })) => break,
            Err(other) => panic!("unexpected error: {other}"),
        };
        acc.drain(..consumed);
    }
    assert_eq!(seqs, vec![1, 2, 3, 4, 5]);
}

#[test]
fn fast_validator_error_parity_with_runtime_validator() {
    let strict_cfg = ValidationConfig::default().with_strict_section_order(true);
    let rt = runtime_validator(strict_cfg.clone());
    let fast = FastValidator::with_config(strict_cfg);

    let cases = [
        // VersionMismatch
        build_fix(
            "FIX.4.2",
            "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01",
        ),
        // UnknownMsgType
        build_fix(
            "FIX.4.4",
            "35=ZZZ\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01",
        ),
        // MissingRequiredTag in Header (52)
        build_fix("FIX.4.4", "35=0\x0149=S\x0156=T\x0134=1\x01"),
        // MissingRequiredTag in Body (108)
        build_fix(
            "FIX.4.4",
            "35=A\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0198=0\x01",
        ),
        // DuplicateTag
        build_fix(
            "FIX.4.4",
            "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01112=A\x01112=B\x01",
        ),
        // TagNotDefinedForMessage
        build_fix(
            "FIX.4.4",
            "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0154=1\x01",
        ),
        // InvalidSectionOrder (Header after Body)
        build_fix(
            "FIX.4.4",
            "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01112=A\x0143=Y\x01",
        ),
        // InvalidSectionOrder (Body after Trailer)
        build_fix(
            "FIX.4.4",
            "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0193=4\x0189=SIG1\x01112=A\x01",
        ),
        // InvalidFieldType (SeqNum=0)
        build_fix(
            "FIX.4.4",
            "35=0\x0149=S\x0156=T\x0134=0\x0152=20261219-11:30:00.000\x01",
        ),
        // InvalidFieldValue (enum)
        build_fix(
            "FIX.4.4",
            "35=D\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0111=O1\x0154=Z\x0160=20261219-11:30:00.000\x0140=1\x01",
        ),
        // InvalidFieldValue (MultipleValueString)
        build_fix(
            "FIX.4.4",
            "35=D\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0111=O1\x0154=1\x0160=20261219-11:30:00.000\x0140=1\x0118=1 BAD\x01",
        ),
        // InvalidGroupCount
        build_fix(
            "FIX.4.4",
            "35=D\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0111=O1\x01453=2\x01448=P1\x01447=D\x01452=1\x0155=AAPL\x0154=1\x0160=20261219-11:30:00.000\x0140=1\x01",
        ),
        // UnexpectedGroupDelimiter
        build_fix(
            "FIX.4.4",
            "35=D\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0111=O1\x01453=1\x01447=D\x01448=P1\x0155=AAPL\x0154=1\x0160=20261219-11:30:00.000\x0140=1\x01",
        ),
        // EmptyValue
        build_fix(
            "FIX.4.4",
            "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01112=\x01",
        ),
    ];

    for wire in &cases {
        let rt_err = rt.decode(wire).unwrap_err();
        let fast_err = fast.decode(wire).unwrap_err();
        assert_eq!(fast_err, rt_err, "mismatch on wire: {}", wire.replace('\x01', "|"));
    }

    // Verify specific strict section order error variant directly
    let out_of_order = build_fix(
        "FIX.4.4",
        "35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01112=A\x0143=Y\x01",
    );
    assert_eq!(
        fast.decode(&out_of_order).err(),
        Some(ValidationError::InvalidSectionOrder {
            tag: 43,
            found: Section::Header,
            current: Section::Body,
        })
    );
}

#[test]
fn fast_validator_config_owned_stream_out_of_order_headers_and_group_required() {
    let mut fast = FastValidator::new();
    assert!(fast.config().validate_begin_string);
    assert!(format!("{fast:?}").contains("FIX.4.4"));

    fast.set_config(ValidationConfig::default().with_strict_section_order(true));
    let fast_clone = fast.clone();
    assert!(fast_clone.config().strict_section_order);

    let auth = Auth::new("C".into(), "S".into());
    let hb1 = Heartbeat::new().with(TEST_REQ_ID, "ONE").encode(&auth, 1);
    let hb2 = Heartbeat::new().with(TEST_REQ_ID, "TWO").encode(&auth, 2);

    // decode_ref trailing bytes error
    let mut scratch = DecodeScratch::new();
    assert_eq!(
        fast.decode_ref(&format!("{hb1}EXTRA"), &mut scratch).err(),
        Some(ValidationError::Decode(DecodeError::MalformedField(
            "EXTRA".into()
        )))
    );

    // decode_next owned streaming API
    let stream = format!("{hb1}{hb2}");
    let (m1, len1) = fast.decode_next(&stream).unwrap();
    assert_eq!(m1.get_str(112), Some("ONE"));
    let (m2, len2) = fast.decode_next(&stream[len1..]).unwrap();
    assert_eq!(m2.get_str(112), Some("TWO"));
    assert_eq!(len1 + len2, stream.len());

    // Out-of-order core header fields (bypasses scan_canonical_header fast path -> exercises handle_core_header_field)
    let reordered = build_fix(
        "FIX.4.4",
        "35=0\x0152=20261220-12:00:00.000\x0134=5\x0156=T\x0149=S\x01",
    );
    let dec = fast.decode(&reordered).unwrap();
    assert_eq!(dec.msg_seq_num, 5);
    assert_eq!(dec.auth().sender(), "S");
    assert_eq!(dec.auth().target(), "T");

    let reordered_seq0 = build_fix(
        "FIX.4.4",
        "35=0\x0152=20261220-12:00:00.000\x0134=0\x0156=T\x0149=S\x01",
    );
    assert!(matches!(
        fast.decode(&reordered_seq0),
        Err(ValidationError::InvalidFieldType { tag: 34, .. })
    ));

    // Missing required field in repeating group: both intermediate entry and final entry
    // NewOrderList (35=E): NoOrders (73) requires ClOrdID (11), ListSeqNo (67), Side (54).
    let missing_first_entry = build_fix(
        "FIX.4.4",
        "35=E\x0149=S\x0156=T\x0134=1\x0152=20261220-12:00:00.000\x0166=L1\x01394=1\x0168=2\x0173=2\x0111=O1\x0154=1\x0111=O2\x0167=2\x0154=1\x01",
    );
    assert_eq!(
        fast.decode(&missing_first_entry).err(),
        Some(ValidationError::MissingRequiredTag {
            tag: 67,
            context: "group NoOrders".into(),
        })
    );

    let missing_last_entry = build_fix(
        "FIX.4.4",
        "35=E\x0149=S\x0156=T\x0134=1\x0152=20261220-12:00:00.000\x0166=L1\x01394=1\x0168=1\x0173=1\x0111=O1\x0154=1\x01",
    );
    assert_eq!(
        fast.decode(&missing_last_entry).err(),
        Some(ValidationError::MissingRequiredTag {
            tag: 67,
            context: "group NoOrders".into(),
        })
    );
}
