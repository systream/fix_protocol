use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use fix_protocol::fix44::{
    CL_ORD_ID, COUNTRY_OF_ISSUE, CURRENCY, EXEC_INST, ExecInst, Heartbeat, NO_PARTY_IDS,
    NO_PARTY_SUB_IDS, NewOrderSingle, NoPartyIDsEntry, NoPartySubIDsEntry, ORD_TYPE, ORDER_QTY,
    OrdType, PARTY_ID, PARTY_ID_SOURCE, PARTY_ROLE, PARTY_SUB_ID, PARTY_SUB_ID_TYPE, PRICE,
    PartyIDSource, PartyRole, PartySubIDType, SECURITY_EXCHANGE, SIDE, SYMBOL, Side, TEST_REQ_ID,
    TRANSACT_TIME,
};
use fix_protocol::{Auth, DecodeScratch, Dictionary, FastValidator, Message, ValidationConfig, Validator};

fn bench(label: &str, iters: usize, mut f: impl FnMut()) {
    // Warmup
    for _ in 0..10_000 {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let ns_per_msg = elapsed.as_secs_f64() * 1e9 / iters as f64;
    let msgs_per_sec = iters as f64 / elapsed.as_secs_f64();
    println!("{label:<42} {ns_per_msg:>7.1} ns/msg   {:>10.0} msg/sec", msgs_per_sec);
}

fn main() {
    let iters = 1_000_000;
    let auth = Auth::new("BUYER_FIRM".into(), "EXCHANGE_01".into());

    let hb_wire = Heartbeat::new()
        .with(TEST_REQ_ID, "PING-1")
        .into_message(&auth, 1)
        .encode();

    let order_wire = NewOrderSingle::new()
        .with(CL_ORD_ID, "ORD-20261219-00001")
        .with(SIDE, Side::Buy)
        .with(TRANSACT_TIME, "20261219-12:00:00.123")
        .with(ORD_TYPE, OrdType::Limit)
        .with(SYMBOL, "AAPL")
        .with(ORDER_QTY, 250)
        .with(PRICE, 185.25)
        .with(CURRENCY, "USD")
        .with(SECURITY_EXCHANGE, "XNAS")
        .with(COUNTRY_OF_ISSUE, "US")
        .with(EXEC_INST, [ExecInst::NotHeld, ExecInst::Work])
        .add(
            NO_PARTY_IDS,
            NoPartyIDsEntry::new()
                .with(PARTY_ID, "TRADER1")
                .with(PARTY_ID_SOURCE, PartyIDSource::Proprietary)
                .with(PARTY_ROLE, PartyRole::ExecutingTrader)
                .add(
                    NO_PARTY_SUB_IDS,
                    NoPartySubIDsEntry::new()
                        .with(PARTY_SUB_ID, "SUB1")
                        .with(PARTY_SUB_ID_TYPE, PartySubIDType::Firm),
                ),
        )
        .into_message(&auth, 42)
        .encode();

    let cfg = ValidationConfig::default().with_strict_section_order(true);
    let dict = Arc::new(Dictionary::from_file("specs/FIX44.xml").expect("load FIX44.xml"));
    let rt_validator = Validator::with_config(dict, cfg.clone());
    let fast_validator = FastValidator::with_config(cfg);
    let mut scratch = DecodeScratch::with_capacity(64);

    println!("=== Heartbeat ({} bytes, {iters} iterations) ===", hb_wire.len());
    bench("Message::decode (unvalidated)", iters, || {
        black_box(Message::decode(black_box(&hb_wire)).unwrap());
    });
    bench("Validator::decode (runtime XML)", iters, || {
        black_box(rt_validator.decode(black_box(&hb_wire)).unwrap());
    });
    bench("FastValidator::decode (owned)", iters, || {
        black_box(fast_validator.decode(black_box(&hb_wire)).unwrap());
    });
    bench("FastValidator::decode_ref (zero-copy)", iters, || {
        let m = fast_validator
            .decode_ref(black_box(&hb_wire), &mut scratch)
            .unwrap();
        black_box(m.msg_seq_num());
    });

    println!(
        "\n=== NewOrderSingle + nested groups ({} bytes, {iters} iterations) ===",
        order_wire.len()
    );
    bench("Message::decode (unvalidated)", iters, || {
        black_box(Message::decode(black_box(&order_wire)).unwrap());
    });
    bench("Validator::decode (runtime XML)", iters, || {
        black_box(rt_validator.decode(black_box(&order_wire)).unwrap());
    });
    bench("FastValidator::decode (owned)", iters, || {
        black_box(fast_validator.decode(black_box(&order_wire)).unwrap());
    });
    bench("FastValidator::decode_ref (zero-copy)", iters, || {
        let m = fast_validator
            .decode_ref(black_box(&order_wire), &mut scratch)
            .unwrap();
        black_box(m.get_str(55));
    });
}
