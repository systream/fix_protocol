use std::sync::Arc;

use time::OffsetDateTime;

use fix_protocol::fix44::{
    EncryptMethod, ExecInst, Heartbeat, InstrmtMDReqGrpNoRelatedSymEntry, Logon, LogonRequired,
    MDEntryType, MarketDataRequest, MarketDataRequestRequired, NewOrderSingle,
    NewOrderSingleRequired, NoMDEntryTypesEntry, NoMDEntryTypesEntryRequired, NoPartyIDsEntry,
    NoPartySubIDsEntry, OrdType, PartyIDSource, PartyRole, PartySubIDType, Side,
    SubscriptionRequestType,
};
use fix_protocol::{Auth, Dictionary, FixVersion, ValidationConfig, Validator};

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
        .with_test_req_id("PING-1")
        .into_message(&auth, 1)
        .encode();
    let hb = validator.decode(&hb_wire).expect("valid FIX 4.4 Heartbeat");
    assert_eq!(hb.version(), &FixVersion::Fix44);
    assert_eq!(hb.get_message_type(), "0");
    assert_eq!(hb.get_str(112), Some("PING-1"));

    // Logon requires EncryptMethod (98) and HeartBtInt (108).
    // Setting `.with_raw_data(...)` automatically emits RawDataLength (95) right before RawData (96).
    let raw_payload = "A\x01B=C\x01D";
    let logon_wire = Logon::new(LogonRequired {
        encrypt_method: EncryptMethod::None,
        heart_bt_int: 30,
    })
    .with_reset_seq_num_flag(true)
    .with_raw_data(raw_payload)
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

    // Deliberately call `.with_*()` in reverse order inside NoPartyIDsEntry to verify
    // generated code still emits delimiter tag 448 (PartyID) first in XML order.
    let party1 = NoPartyIDsEntry::new()
        .with_party_role(PartyRole::ExecutingTrader)
        .with_party_id_source(PartyIDSource::Proprietary)
        .with_party_id("TRADER1")
        .add_no_party_sub_ids(
            NoPartySubIDsEntry::new()
                .with_party_sub_id_type(PartySubIDType::Firm)
                .with_party_sub_id("SUB-A"),
        )
        .add_no_party_sub_ids(
            NoPartySubIDsEntry::new()
                .with_party_sub_id_type(PartySubIDType::Person)
                .with_party_sub_id("SUB-B"),
        );

    let party2 = NoPartyIDsEntry::new()
        .with_party_id("FIRM1")
        .with_party_id_source(PartyIDSource::Proprietary)
        .with_party_role(PartyRole::ExecutingFirm);

    let order_msg = NewOrderSingle::new(NewOrderSingleRequired {
        cl_ord_id: "ORD-001".into(),
        side: Side::Buy,
        transact_time: OffsetDateTime::now_utc().into(),
        ord_type: OrdType::Limit,
    })
    .with_symbol("AAPL")
    .with_order_qty(100)
    .with_price(185.25)
    .with_currency("USD")
    .with_security_exchange("XNAS")
    .with_country_of_issue("US")
    .with_exec_inst([ExecInst::NotHeld, ExecInst::Work])
    .with_no_party_ids([party1, party2])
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

    let md_req = MarketDataRequest::new(MarketDataRequestRequired {
        md_req_id: "MD-1".into(),
        subscription_request_type: SubscriptionRequestType::SnapshotAndUpdates,
        market_depth: 0,
        no_md_entry_types: vec![
            NoMDEntryTypesEntry::new(NoMDEntryTypesEntryRequired {
                md_entry_type: MDEntryType::Bid,
            }),
            NoMDEntryTypesEntry::new(NoMDEntryTypesEntryRequired {
                md_entry_type: MDEntryType::Offer,
            }),
        ],
        no_related_sym: vec![
            InstrmtMDReqGrpNoRelatedSymEntry::new().with_symbol("AAPL"),
            InstrmtMDReqGrpNoRelatedSymEntry::new().with_symbol("MSFT"),
        ],
    })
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
