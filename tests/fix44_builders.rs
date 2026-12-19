use std::sync::Arc;

use time::OffsetDateTime;

use fix_protocol::fix44::{
    CL_ORD_ID, COUNTRY_OF_ISSUE, CURRENCY, ENCRYPT_METHOD, EXEC_INST, EncryptMethod, ExecInst,
    HEART_BT_INT, Heartbeat, InstrmtMDReqGrpNoRelatedSymEntry, Logon, MARKET_DEPTH, MD_ENTRY_TYPE,
    MD_REQ_ID, MDEntryType, MarketDataRequest, NO_MD_ENTRY_TYPES, NO_PARTY_IDS, NO_PARTY_SUB_IDS,
    NO_RELATED_SYM, NewOrderSingle, NoMDEntryTypesEntry, NoPartyIDsEntry, NoPartySubIDsEntry,
    ORD_TYPE, ORDER_QTY, OrdType, PARTY_ID, PARTY_ID_SOURCE, PARTY_ROLE, PARTY_SUB_ID,
    PARTY_SUB_ID_TYPE, PRICE, PartyIDSource, PartyRole, PartySubIDType, RAW_DATA,
    RESET_SEQ_NUM_FLAG, SECURITY_EXCHANGE, SIDE, SUBSCRIPTION_REQUEST_TYPE, SYMBOL, Side,
    SubscriptionRequestType, TEST_REQ_ID, TRANSACT_TIME,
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
