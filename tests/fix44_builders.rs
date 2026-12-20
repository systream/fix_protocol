use std::sync::Arc;

use time::OffsetDateTime;

use fix_protocol::fix44::{
    CL_ORD_ID, COUNTRY_OF_ISSUE, CURRENCY, ENCRYPT_METHOD, EXEC_INST, EncryptMethod, ExecInst,
    HEART_BT_INT, Heartbeat, InstrmtMDReqGrpNoRelatedSymEntry, Logon, MARKET_DEPTH, MD_ENTRY_TYPE,
    MD_REQ_ID, MDEntryType, MarketDataRequest, NO_MD_ENTRY_TYPES, NO_PARTY_IDS, NO_PARTY_SUB_IDS,
    NO_RELATED_SYM, NewOrderSingle, NoMDEntryTypesEntry, NoPartyIDsEntry, NoPartySubIDsEntry,
    ORD_TYPE, ORDER_QTY, OrdType, PARTY_ID, PARTY_ID_SOURCE, PARTY_ROLE, PARTY_SUB_ID,
    PARTY_SUB_ID_TYPE, PRICE, PartyIDSource, PartyRole, PartySubIDType, RAW_DATA, RAW_DATA_LENGTH,
    RESET_SEQ_NUM_FLAG, SECURITY_EXCHANGE, SIDE, SUBSCRIPTION_REQUEST_TYPE, SYMBOL, Side,
    SubscriptionRequestType, TEST_REQ_ID, TRANSACT_TIME,
};
use fix_protocol::{
    Auth, DecodeScratch, Dictionary, FastValidator, FixVersion, ValidationConfig, Validator,
};

fn strict_validator() -> Validator {
    let dict = Arc::new(Dictionary::from_file("specs/FIX44.xml").expect("load FIX44.xml"));
    Validator::with_config(
        dict,
        ValidationConfig::default().with_strict_section_order(true),
    )
}

#[test]
fn typed_heartbeat_and_logon_with_auto_data_length() {
    let validator = strict_validator();
    let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());

    // Heartbeat has 0 required body fields -> `Heartbeat::new()`
    let hb_wire = Heartbeat::new()
        .with(TEST_REQ_ID, "PING-1")
        .into_message(&auth, 1)
        .encode();
    let hb = validator.decode(&hb_wire).expect("valid FIX 4.4 Heartbeat");
    assert_eq!(hb.version(), &FixVersion::Fix44);
    assert_eq!(hb.get_message_type(), "0");
    assert_eq!(hb.get_str(112), Some("PING-1"));

    // Logon requires EncryptMethod (98) and HeartBtInt (108), settable in any order.
    // Setting `.with(RAW_DATA, ...)` automatically emits RawDataLength (95) right before RawData (96).
    let raw_payload = "A\x01B=C\x01D";
    let logon_wire = Logon::new()
        .with(HEART_BT_INT, 30)
        .with(ENCRYPT_METHOD, EncryptMethod::None)
        .with(RESET_SEQ_NUM_FLAG, true)
        .with(RAW_DATA, raw_payload)
        .into_message(&auth, 2)
        .encode();

    let logon = validator.decode(&logon_wire).expect("valid FIX 4.4 Logon");
    assert_eq!(logon.get_message_type(), "A");
    assert_eq!(logon.get_u32(98), Some(0));
    assert_eq!(logon.get_u32(108), Some(30));
    assert_eq!(logon.get_bool_yn(141), Some(true));
    assert_eq!(logon.get_u32(95), Some(raw_payload.len() as u32));
    assert_eq!(logon.get_str(96), Some(raw_payload));
}

#[test]
fn typed_new_order_single_with_nested_groups_enums_and_raw_field() {
    let validator = strict_validator();
    let auth = Auth::new("BUYER".into(), "VENUE".into());

    // Deliberately call `.with(...)` in reverse order inside NoPartyIDsEntry to verify
    // generated code still emits delimiter tag 448 (PartyID) first in XML order.
    let party1 = NoPartyIDsEntry::new()
        .with(PARTY_ROLE, PartyRole::ExecutingTrader)
        .with(PARTY_ID_SOURCE, PartyIDSource::Proprietary)
        .with(PARTY_ID, "TRADER1")
        .add(
            NO_PARTY_SUB_IDS,
            NoPartySubIDsEntry::new()
                .with(PARTY_SUB_ID_TYPE, PartySubIDType::Firm)
                .with(PARTY_SUB_ID, "SUB-A"),
        )
        .add(
            NO_PARTY_SUB_IDS,
            NoPartySubIDsEntry::new()
                .with(PARTY_SUB_ID_TYPE, PartySubIDType::Person)
                .with(PARTY_SUB_ID, "SUB-B"),
        );

    let party2 = NoPartyIDsEntry::new()
        .with(PARTY_ID, "FIRM1")
        .with(PARTY_ID_SOURCE, PartyIDSource::Proprietary)
        .with(PARTY_ROLE, PartyRole::ExecutingFirm);

    let order_msg = NewOrderSingle::new()
        .with(CL_ORD_ID, "ORD-001")
        .with(SIDE, Side::Buy)
        .with(TRANSACT_TIME, OffsetDateTime::now_utc())
        .with(ORD_TYPE, OrdType::Limit)
        .with(SYMBOL, "AAPL")
        .with(ORDER_QTY, 100)
        .with(PRICE, 185.25)
        .with(CURRENCY, "USD")
        .with(SECURITY_EXCHANGE, "XNAS")
        .with(COUNTRY_OF_ISSUE, "US")
        .with(EXEC_INST, [ExecInst::NotHeld, ExecInst::Work])
        .with(NO_PARTY_IDS, [party1, party2])
        .with_raw_field(9001, "BROKER_CUSTOM")
        .into_message(&auth, 42);

    let wire = order_msg.encode();
    let decoded = validator
        .decode(&wire)
        .expect("typed NewOrderSingle must pass strict FIX 4.4 validation");

    assert_eq!(decoded.get_message_type(), "D");
    assert_eq!(decoded.get_str(11), Some("ORD-001"));
    assert_eq!(decoded.get_str(55), Some("AAPL"));
    assert_eq!(decoded.get_str(44), Some("185.25"));
    assert_eq!(decoded.get_str(18), Some("1 2"));
    assert_eq!(decoded.get_str(9001), Some("BROKER_CUSTOM"));
}

#[test]
fn typed_market_data_request_with_required_repeating_groups() {
    let validator = strict_validator();
    let auth = Auth::new("SUBSCRIBER".into(), "FEED".into());

    let md_req = MarketDataRequest::new()
        .with(MD_REQ_ID, "MD-1")
        .with(
            SUBSCRIPTION_REQUEST_TYPE,
            SubscriptionRequestType::SnapshotAndUpdates,
        )
        .with(MARKET_DEPTH, 0)
        .with(
            NO_MD_ENTRY_TYPES,
            [
                NoMDEntryTypesEntry::new().with(MD_ENTRY_TYPE, MDEntryType::Bid),
                NoMDEntryTypesEntry::new().with(MD_ENTRY_TYPE, MDEntryType::Offer),
            ],
        )
        .add(
            NO_RELATED_SYM,
            InstrmtMDReqGrpNoRelatedSymEntry::new().with(SYMBOL, "AAPL"),
        )
        .add(
            NO_RELATED_SYM,
            InstrmtMDReqGrpNoRelatedSymEntry::new().with(SYMBOL, "MSFT"),
        )
        .into_message(&auth, 7);

    let wire = md_req.encode();
    let decoded = validator
        .decode(&wire)
        .expect("typed MarketDataRequest must pass strict FIX 4.4 validation");
    assert_eq!(decoded.get_message_type(), "V");
    assert_eq!(decoded.get_str(262), Some("MD-1"));
    assert_eq!(decoded.get_u32(267), Some(2));
    assert_eq!(decoded.get_u32(146), Some(2));
}

#[test]
fn generated_enums_roundtrip() {
    assert_eq!(Side::Buy.as_str(), "1");
    assert_eq!(Side::from_fix("1"), Some(Side::Buy));
    assert_eq!(Side::from_fix("INVALID"), None);
    assert_eq!(OrdType::Limit.as_str(), "2");
    assert_eq!(OrdType::from_fix("2"), Some(OrdType::Limit));
}

#[test]
fn sparse_builder_is_compact_and_handles_overwrites_and_direct_encoding() {
    assert_eq!(std::mem::size_of::<NewOrderSingle>(), 24);

    let validator = strict_validator();
    let fast = FastValidator::with_config(
        ValidationConfig::default().with_strict_section_order(true),
    );
    let mut scratch = DecodeScratch::with_capacity(64);
    let auth = Auth::new("BUYER".into(), "VENUE".into());

    // Overwriting a field or replacing a group must not emit duplicates.
    let order = NewOrderSingle::new()
        .with(CL_ORD_ID, "OLD-ID")
        .with(CL_ORD_ID, "NEW-ID")
        .with(SIDE, Side::Sell)
        .with(SIDE, Side::Buy)
        .with(TRANSACT_TIME, "20261219-12:00:00.123")
        .with(ORD_TYPE, OrdType::Limit)
        .with(SYMBOL, "MSFT")
        .with(SYMBOL, "AAPL")
        .with(ORDER_QTY, 500u32)
        .with(PRICE, 199.5)
        .with(EXEC_INST, [ExecInst::NotHeld, ExecInst::Work])
        .with(
            NO_PARTY_IDS,
            [NoPartyIDsEntry::new()
                .with(PARTY_ID, "OLD_PARTY")
                .with(PARTY_ID_SOURCE, PartyIDSource::Proprietary)
                .with(PARTY_ROLE, PartyRole::ExecutingFirm)],
        )
        .with(
            NO_PARTY_IDS,
            [NoPartyIDsEntry::new()
                .with(PARTY_ROLE, PartyRole::ExecutingTrader)
                .with(PARTY_ID, "NEW_PARTY")
                .with(PARTY_ID_SOURCE, PartyIDSource::Proprietary)],
        );

    let mut wire_bytes = Vec::new();
    order.encode_into_bytes(&auth, 9, &mut wire_bytes);
    let wire_str = std::str::from_utf8(&wire_bytes).expect("valid UTF-8");

    let decoded = validator
        .decode(wire_str)
        .expect("direct-encoded NewOrderSingle passes strict Validator");
    assert_eq!(decoded.get_str(11), Some("NEW-ID"));
    assert_eq!(decoded.get_str(54), Some("1"));
    assert_eq!(decoded.get_str(55), Some("AAPL"));
    assert_eq!(decoded.get_str(44), Some("199.5"));
    assert_eq!(decoded.get_u32(453), Some(1));
    assert_eq!(decoded.get_str(448), Some("NEW_PARTY"));

    let fast_ref = fast
        .decode_ref(wire_str, &mut scratch)
        .expect("direct-encoded NewOrderSingle passes FastValidator");
    assert_eq!(fast_ref.msg_seq_num(), 9);
    assert_eq!(fast_ref.get_str(55), Some("AAPL"));

    // Explicit RawDataLength given AFTER RawData must still be emitted before RawData with no duplicate.
    let raw_payload = "X\x01Y=Z";
    let mut reuse_str = String::from("stale contents that must be cleared");
    Logon::new()
        .with(ENCRYPT_METHOD, EncryptMethod::None)
        .with(HEART_BT_INT, 30)
        .with(RAW_DATA, raw_payload)
        .with(RAW_DATA_LENGTH, raw_payload.len() as u64)
        .encode_into(&auth, 10, &mut reuse_str);

    let decoded_logon = validator
        .decode(&reuse_str)
        .expect("direct-encoded Logon with explicit reversed RawDataLength passes strict Validator");
    assert_eq!(decoded_logon.get_u32(95), Some(raw_payload.len() as u32));
    assert_eq!(decoded_logon.get_str(96), Some(raw_payload));

    // Message::encode_into_bytes / encode_into reuse buffer cleanly.
    let msg = order.into_message(&auth, 11);
    let mut msg_buf = Vec::new();
    msg.encode_into_bytes(&mut msg_buf);
    let msg_wire = std::str::from_utf8(&msg_buf).expect("valid UTF-8");
    let decoded_msg = validator
        .decode(msg_wire)
        .expect("Message::encode_into_bytes passes strict Validator");
    assert_eq!(decoded_msg.msg_seq_num, 11);
    assert_eq!(decoded_msg.get_str(55), Some("AAPL"));
}

#[test]
fn builder_non_empty_multi_enum_heap_sort_and_raw_data_edge_cases() {
    use fix_protocol::{EncodeError, NonEmpty};

    let validator = strict_validator();
    let auth = Auth::new("BUYER".into(), "VENUE".into());

    // NonEmpty::new & NonEmpty::try_from_iter (empty & non-empty)
    assert!(NonEmpty::<u32>::try_from_iter(std::iter::empty()).is_none());
    let ne_from_iter = NonEmpty::try_from_iter([
        NoMDEntryTypesEntry::new().with(MD_ENTRY_TYPE, MDEntryType::Bid),
        NoMDEntryTypesEntry::new().with(MD_ENTRY_TYPE, MDEntryType::Offer),
    ])
    .unwrap();
    let ne_new = NonEmpty::new(
        InstrmtMDReqGrpNoRelatedSymEntry::new().with(SYMBOL, "AAPL"),
        [InstrmtMDReqGrpNoRelatedSymEntry::new().with(SYMBOL, "MSFT")],
    );
    let md_wire = MarketDataRequest::new()
        .with(MD_REQ_ID, "MD-NE")
        .with(
            SUBSCRIPTION_REQUEST_TYPE,
            SubscriptionRequestType::Snapshot,
        )
        .with(MARKET_DEPTH, 1)
        .with(NO_MD_ENTRY_TYPES, ne_from_iter)
        .with(NO_RELATED_SYM, ne_new)
        .encode(&auth, 1);
    assert!(validator.decode(&md_wire).is_ok());

    // Multi-enum: 1 item (Static), 0 items (clears slot), and >23-byte overflow (Text)
    let single_exec = NewOrderSingle::new()
        .with(CL_ORD_ID, "ORD-S")
        .with(SIDE, Side::Buy)
        .with(TRANSACT_TIME, "20261220-12:00:00.000")
        .with(ORD_TYPE, OrdType::Market)
        .with(EXEC_INST, [ExecInst::NotHeld])
        .into_message(&auth, 2);
    assert_eq!(single_exec.get_str(18), Some("1"));

    let cleared_exec = NewOrderSingle::new()
        .with(CL_ORD_ID, "ORD-C")
        .with(SIDE, Side::Buy)
        .with(TRANSACT_TIME, "20261220-12:00:00.000")
        .with(ORD_TYPE, OrdType::Market)
        .with(EXEC_INST, [ExecInst::NotHeld])
        .with(EXEC_INST, std::iter::empty::<ExecInst>())
        .into_message(&auth, 3);
    assert_eq!(cleared_exec.get_str(18), None);

    let many_execs = [
        ExecInst::NotHeld,
        ExecInst::Work,
        ExecInst::GoAlong,
        ExecInst::OverTheDay,
        ExecInst::Held,
        ExecInst::ParticipateDoNotInitiate,
        ExecInst::StrictScale,
        ExecInst::TryToScale,
        ExecInst::StayOnBidSide,
        ExecInst::StayOnOfferSide,
        ExecInst::NoCross,
        ExecInst::OkToCross,
        ExecInst::CallFirst,
        ExecInst::PercentOfVolume,
    ];
    let overflow_exec = NewOrderSingle::new()
        .with(CL_ORD_ID, "ORD-OV")
        .with(SIDE, Side::Buy)
        .with(TRANSACT_TIME, "20261220-12:00:00.000")
        .with(ORD_TYPE, OrdType::Market)
        .with(EXEC_INST, many_execs)
        .into_message(&auth, 4);
    assert!(overflow_exec.get_str(18).unwrap().len() > 23);
    assert!(validator.decode(&overflow_exec.encode()).is_ok());

    // Fast-path into_fields with Raw field (no groups / no auto_len_tag)
    let hb_raw = Heartbeat::new()
        .with(TEST_REQ_ID, "P1")
        .with_raw_field(9001, "CUSTOM")
        .into_message(&auth, 5);
    assert_eq!(hb_raw.get_str(9001), Some("CUSTOM"));
    assert!(validator.decode(&hb_raw.encode()).is_ok());

    // Explicit RAW_DATA_LENGTH + RAW_DATA via into_message (syncs length)
    let payload = "X\x01Y";
    let logon_msg = Logon::new()
        .with(ENCRYPT_METHOD, EncryptMethod::None)
        .with(HEART_BT_INT, 30)
        .with(RAW_DATA_LENGTH, 999)
        .with(RAW_DATA, payload)
        .into_message(&auth, 6);
    assert_eq!(logon_msg.get_u32(95), Some(3));
    assert_eq!(logon_msg.get_str(96), Some(payload));

    // >32 items in builder triggers SortedOrder::Heap path during ordered wire emit
    let mut big = NewOrderSingle::new()
        .with(CL_ORD_ID, "ORD-BIG")
        .with(SIDE, Side::Buy)
        .with(TRANSACT_TIME, "20261220-12:00:00.000")
        .with(ORD_TYPE, OrdType::Market);
    for i in 0..35u32 {
        big = big.add(
            NO_PARTY_IDS,
            NoPartyIDsEntry::new()
                .with(PARTY_ID, format!("P{i}"))
                .with(PARTY_ID_SOURCE, PartyIDSource::Proprietary)
                .with(PARTY_ROLE, PartyRole::ExecutingTrader),
        );
    }
    let big_wire = big.encode(&auth, 7);
    let big_decoded = validator.decode(&big_wire).unwrap();
    assert_eq!(big_decoded.get_u32(453), Some(35));

    // try_encode_into error clears destination string
    let mut out = String::from("dirty");
    let bad_auth = Auth::new(String::new(), "VENUE".into());
    assert_eq!(
        Heartbeat::new().try_encode_into(&bad_auth, 1, &mut out),
        Err(EncodeError::EmptyHeaderField { tag: 49 })
    );
    assert!(out.is_empty());
}
