use std::sync::Arc;

use fix_protocol::fix44::{
    EncryptMethod, ExecInst, Heartbeat, Logon, LogonRequired, NewOrderSingle,
    NewOrderSingleRequired, NoPartyIDsEntry, NoPartySubIDsEntry, OrdType, PartyIDSource, PartyRole,
    PartySubIDType, Side,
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
    let order_wire = NewOrderSingle::new(NewOrderSingleRequired {
        cl_ord_id: "ORD-777".into(),
        side: Side::Buy,
        transact_time: "20261219-12:00:00.123456".into(),
        ord_type: OrdType::Limit,
    })
    .with_symbol("AAPL")
    .with_order_qty(250)
    .with_price(185.25)
    .with_currency("USD")
    .with_exec_inst([ExecInst::NotHeld, ExecInst::Work])
    .add_no_party_ids(
        NoPartyIDsEntry::new()
            .with_party_id("TRADER1")
            .with_party_id_source(PartyIDSource::Proprietary)
            .with_party_role(PartyRole::ExecutingTrader)
            .with_raw_field(9001, "IN_GROUP")
            .add_no_party_sub_ids(
                NoPartySubIDsEntry::new()
                    .with_party_sub_id("SUB1")
                    .with_party_sub_id_type(PartySubIDType::Firm),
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
    let wire = Logon::new(LogonRequired {
        encrypt_method: EncryptMethod::None,
        heart_bt_int: 30,
    })
    .with_raw_data(payload)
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
                .with_test_req_id(format!("T{seq}"))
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
