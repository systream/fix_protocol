use std::sync::Arc;

use fix_protocol::fix42::{
    ALLOC_ACCOUNT, ALLOC_SHARES, CL_ORD_ID, CURRENCY, ENCRYPT_METHOD, EncryptMethod, HANDL_INST,
    HEART_BT_INT, HandlInst, Heartbeat, Logon, MARKET_DEPTH, MD_ENTRY_TYPE, MD_REQ_ID,
    MDEntryType, MarketDataRequest, MarketDataRequestNoRelatedSymEntry, NO_ALLOCS,
    NO_MD_ENTRY_TYPES, NO_RELATED_SYM, NewOrderSingle, NewOrderSingleNoAllocsEntry,
    NoMDEntryTypesEntry, ORD_TYPE, ORDER_QTY,
    OrdType, PRICE, RAW_DATA, RESET_SEQ_NUM_FLAG, SIDE, SUBSCRIPTION_REQUEST_TYPE, SYMBOL, Side,
    SubscriptionRequestType, TEST_REQ_ID, TRANSACT_TIME,
};
use fix_protocol::{
    Auth, DecodeScratch, Dictionary, FastValidator, FixVersion, ValidationConfig, ValidationError,
    Validator, fix42, fix44,
};

fn fix42_runtime_validator() -> Validator {
    let dict = Arc::new(Dictionary::from_file("specs/FIX42.xml").expect("load FIX42.xml"));
    Validator::with_config(
        dict,
        ValidationConfig::default().with_strict_section_order(true),
    )
}

#[test]
fn fix42_builders_and_fast_validator_match_runtime_validator() {
    let rt = fix42_runtime_validator();
    let fast = fix42::FastValidator::with_config(
        ValidationConfig::default().with_strict_section_order(true),
    );
    let mut scratch = DecodeScratch::with_capacity(64);
    let auth = Auth::new("CLIENT42".into(), "EXCHANGE42".into());

    // Heartbeat
    let hb_msg = Heartbeat::new()
        .with(TEST_REQ_ID, "PING-42")
        .into_message(&auth, 1);
    assert_eq!(hb_msg.version(), &FixVersion::Fix42);
    assert_eq!(hb_msg.begin_string(), "FIX.4.2");
    let hb_wire = hb_msg.encode();
    let rt_hb = rt.decode(&hb_wire).expect("runtime valid FIX 4.2 Heartbeat");
    let fast_hb = fast
        .decode_ref(&hb_wire, &mut scratch)
        .expect("fast valid FIX 4.2 Heartbeat");
    assert_eq!(fast_hb.begin_string(), "FIX.4.2");
    assert_eq!(fast_hb.get_str(112), rt_hb.get_str(112));

    // Logon with auto RawDataLength + direct encode_into_bytes
    let payload = "A\x01B=C\x01D";
    let mut logon_bytes = Vec::new();
    Logon::new()
        .with(HEART_BT_INT, 30)
        .with(ENCRYPT_METHOD, EncryptMethod::None)
        .with(RESET_SEQ_NUM_FLAG, true)
        .with(RAW_DATA, payload)
        .encode_into_bytes(&auth, 2, &mut logon_bytes);
    let logon_wire = String::from_utf8(logon_bytes).expect("valid UTF-8");
    assert!(logon_wire.starts_with("8=FIX.4.2\x01"));
    let rt_logon = rt.decode(&logon_wire).expect("runtime valid FIX 4.2 Logon");
    let fast_logon = fast
        .decode(&logon_wire)
        .expect("fast valid FIX 4.2 Logon");
    assert_eq!(fast_logon.version(), &FixVersion::Fix42);
    assert_eq!(fast_logon.get_u32(95), Some(payload.len() as u32));
    assert_eq!(fast_logon.get_str(96), Some(payload));
    assert_eq!(fast_logon.body(), rt_logon.body());

    // NewOrderSingle (FIX 4.2 requires HandlInst + Symbol + Side + TransactTime + OrdType + ClOrdID)
    let order_wire = NewOrderSingle::new()
        .with(CL_ORD_ID, "ORD-42-1")
        .with(HANDL_INST, HandlInst::AutomatedExecutionNoIntervention)
        .with(SYMBOL, "AAPL")
        .with(SIDE, Side::Buy)
        .with(TRANSACT_TIME, "20261220-12:00:00.000")
        .with(ORD_TYPE, OrdType::Limit)
        .with(ORDER_QTY, 100)
        .with(PRICE, 192.50)
        .with(CURRENCY, "USD")
        .add(
            NO_ALLOCS,
            NewOrderSingleNoAllocsEntry::new()
                .with(ALLOC_SHARES, 60)
                .with(ALLOC_ACCOUNT, "ACCT-A"),
        )
        .add(
            NO_ALLOCS,
            NewOrderSingleNoAllocsEntry::new()
                .with(ALLOC_SHARES, 40)
                .with(ALLOC_ACCOUNT, "ACCT-B"),
        )
        .encode(&auth, 3);

    let rt_order = rt
        .decode(&order_wire)
        .expect("runtime valid FIX 4.2 NewOrderSingle");
    let fast_order = fast
        .decode_ref(&order_wire, &mut scratch)
        .expect("fast valid FIX 4.2 NewOrderSingle");
    assert_eq!(fast_order.begin_string(), "FIX.4.2");
    assert_eq!(fast_order.msg_type(), "D");
    assert_eq!(fast_order.get_str(55), Some("AAPL"));
    assert_eq!(fast_order.get_str(44), Some("192.5"));
    assert_eq!(fast_order.to_owned_message().body(), rt_order.body());

    // MarketDataRequest with required repeating groups
    let md_wire = MarketDataRequest::new()
        .with(MD_REQ_ID, "MDR-42")
        .with(
            SUBSCRIPTION_REQUEST_TYPE,
            SubscriptionRequestType::SnapshotAndUpdates,
        )
        .with(MARKET_DEPTH, 5)
        .add(
            NO_MD_ENTRY_TYPES,
            NoMDEntryTypesEntry::new().with(MD_ENTRY_TYPE, MDEntryType::Bid),
        )
        .add(
            NO_MD_ENTRY_TYPES,
            NoMDEntryTypesEntry::new().with(MD_ENTRY_TYPE, MDEntryType::Offer),
        )
        .add(
            NO_RELATED_SYM,
            MarketDataRequestNoRelatedSymEntry::new().with(SYMBOL, "MSFT"),
        )
        .encode(&auth, 4);

    let rt_md = rt
        .decode(&md_wire)
        .expect("runtime valid FIX 4.2 MarketDataRequest");
    let fast_md = fast
        .decode(&md_wire)
        .expect("fast valid FIX 4.2 MarketDataRequest");
    assert_eq!(fast_md.version(), &FixVersion::Fix42);
    assert_eq!(fast_md.body(), rt_md.body());
}

#[test]
fn fast_validators_enforce_their_own_begin_string() {
    let auth = Auth::new("CLIENT".into(), "VENUE".into());
    let wire42 = fix42::Heartbeat::new().encode(&auth, 1);
    let wire44 = fix44::Heartbeat::new().encode(&auth, 1);

    let v42 = fix42::FastValidator::new();
    let v44 = fix44::FastValidator::new();
    let default_v = FastValidator::new();

    assert!(v42.decode(&wire42).is_ok());
    assert!(v44.decode(&wire44).is_ok());
    assert!(default_v.decode(&wire44).is_ok());

    assert_eq!(
        v42.decode(&wire44).unwrap_err(),
        ValidationError::VersionMismatch {
            expected: "FIX.4.2".into(),
            actual: "FIX.4.4".into(),
        }
    );
    assert_eq!(
        v44.decode(&wire42).unwrap_err(),
        ValidationError::VersionMismatch {
            expected: "FIX.4.4".into(),
            actual: "FIX.4.2".into(),
        }
    );
    assert_eq!(
        default_v.decode(&wire42).unwrap_err(),
        ValidationError::VersionMismatch {
            expected: "FIX.4.4".into(),
            actual: "FIX.4.2".into(),
        }
    );
}
