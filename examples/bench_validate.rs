use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use fix_protocol::fix44::{
    ExecInst, Heartbeat, NewOrderSingle, NewOrderSingleRequired, NoPartyIDsEntry,
    NoPartySubIDsEntry, OrdType, PartyIDSource, PartyRole, PartySubIDType, Side,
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
        .with_test_req_id("PING-1")
        .into_message(&auth, 1)
        .encode();

    let order_wire = NewOrderSingle::new(NewOrderSingleRequired {
        cl_ord_id: "ORD-20261219-00001".into(),
        side: Side::Buy,
        transact_time: "20261219-12:00:00.123".into(),
        ord_type: OrdType::Limit,
    })
    .with_symbol("AAPL")
    .with_order_qty(250)
    .with_price(185.25)
    .with_currency("USD")
    .with_security_exchange("XNAS")
    .with_country_of_issue("US")
    .with_exec_inst([ExecInst::NotHeld, ExecInst::Work])
    .add_no_party_ids(
        NoPartyIDsEntry::new()
            .with_party_id("TRADER1")
            .with_party_id_source(PartyIDSource::Proprietary)
            .with_party_role(PartyRole::ExecutingTrader)
            .add_no_party_sub_ids(
                NoPartySubIDsEntry::new()
                    .with_party_sub_id("SUB1")
                    .with_party_sub_id_type(PartySubIDType::Firm),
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
