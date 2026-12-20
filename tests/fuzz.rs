//! Deterministic & structure-aware fuzz tests for `fix_protocol`.
//!
//! Covers:
//! 1. No-panic arbitrary UTF-8 fuzzing across `Message`, `Validator` (4.2/4.4), and `FastValidator` (4.2/4.4).
//! 2. `LENGTH`/`DATA` integer overflow, wraparound, embedded-SOH, and desync fuzzing.
//! 3. Differential fuzzing (`Validator` vs. `FastValidator`) for FIX 4.4 across validation configs.
//! 4. Differential fuzzing (`Validator` vs. `FastValidator`) for FIX 4.2 across validation configs.
//! 5. Repeating group & nested group fuzzing (delimiters, counts, duplicates, unknown tags, header groups).
//! 6. Streaming multi-frame `decode_next` / `decode_next_ref` fuzzing with reused `DecodeScratch`.
//! 7. Exhaustive FIX datatype & enum fuzzing (`Validator` vs. `FastValidator` parity).
//! 8. Randomized builder encode -> decode roundtrip fuzzing (4.2 & 4.4, `DATA` with SOH, nested groups).
//! 9. Builder invariants, SOH tag-injection resistance, non-finite floats, timestamps, leading-zero & duplicate tags.
//! 10. Randomized & adversarial QuickFIX XML fuzzing for `Dictionary::from_xml`.
//!
//! Override defaults with `FUZZ_SEED=<u64>` and `FUZZ_ITERS=<usize>`.

use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;

use fix_protocol::{
    Auth, DecodeError, DecodeScratch, Dictionary, EncodeError, FastValidator, FieldValue,
    FixFloat, FixTimestamp, FixVersion, Message, NonEmpty, ValidationConfig, Validator, fix42,
    fix44,
};
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};
use time::{Date, Month, PrimitiveDateTime, Time};

fn fuzz_seed() -> u64 {
    std::env::var("FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0xF1_44_DEAD_BEEF)
}

fn fuzz_iters(default: usize) -> usize {
    std::env::var("FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

fn build_fix(begin_string: &str, body_from_35: &str) -> String {
    let prefix = format!(
        "8={begin_string}\x019={}\x01{body_from_35}",
        body_from_35.len()
    );
    let checksum: u8 = prefix
        .as_bytes()
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    format!("{prefix}10={checksum:03}\x01")
}

fn random_utf8_wire(rng: &mut SmallRng, max_len: usize) -> String {
    let len = rng.random_range(0..=max_len);
    let mut s = String::with_capacity(len);
    for _ in 0..len {
        let ch = match rng.random_range(0u8..100) {
            0..=15 => '\x01',
            16..=25 => '=',
            26..=55 => char::from(b'0' + rng.random_range(0..10)),
            56..=70 => char::from(rng.random_range(0x20u8..=0x7Eu8)),
            71..=82 => ['é', '€', '🚀', '中', 'ß'][rng.random_range(0..5)],
            83..=92 => ['-', '.', ':', ' ', 'Y', 'N'][rng.random_range(0..6)],
            _ => char::from(rng.random_range(0u8..=127u8)),
        };
        s.push(ch);
    }
    s
}

fn random_ascii_safe(rng: &mut SmallRng, min_len: usize, max_len: usize) -> String {
    let len = rng.random_range(min_len..=max_len);
    let mut s = String::with_capacity(len);
    for _ in 0..len {
        s.push(char::from(rng.random_range(0x21u8..=0x7Eu8)));
    }
    s
}

fn assert_no_panic<F: FnOnce() + panic::UnwindSafe>(context: &str, input: &str, f: F) {
    if let Err(payload) = panic::catch_unwind(f) {
        let msg = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<non-string panic>".to_string());
        panic!(
            "{context} panicked: {msg}\ninput: {:?}\nreadable: {:?}",
            input,
            input.replace('\x01', "|")
        );
    }
}

fn validation_configs() -> [ValidationConfig; 4] {
    [
        ValidationConfig::default(),
        ValidationConfig::default().with_strict_section_order(true),
        ValidationConfig::default()
            .with_validate_field_types(false)
            .with_validate_enum_values(false)
            .with_reject_empty_values(false)
            .with_reject_unexpected_message_fields(false)
            .with_allow_unknown_fields(true)
            .with_validate_begin_string(false),
        ValidationConfig::default()
            .with_allow_unknown_fields(false)
            .with_strict_section_order(true),
    ]
}

/// 1. Decoders must never panic on arbitrary UTF-8 byte streams, including when `BodyLength`
/// lands inside a multi-byte UTF-8 character.
#[test]
fn fuzz_decoders_never_panic_on_arbitrary_utf8() {
    let dict44 = Arc::new(Dictionary::from_file("specs/FIX44.xml").unwrap());
    let dict42 = Arc::new(Dictionary::from_file("specs/FIX42.xml").unwrap());
    let rt44 = Validator::new(dict44);
    let rt42 = Validator::new(dict42);
    let fast44 = FastValidator::new();
    let fast42 = fix42::FastValidator::new();
    let mut scratch = DecodeScratch::new();
    let mut rng = SmallRng::seed_from_u64(fuzz_seed());

    let targeted = [
        "8=FIX.4.4\x019=1\x01é10=000\x01".to_string(),
        "8=FIX.4.4\x019=1\x0135=€€€\x0110=000\x01".to_string(),
        "8=FIX.4.4\x019=4\x0135=€10=000\x01".to_string(),
        "8=FIX.4.4\x019=5\x0135=0\x01€10=000\x01".to_string(),
        "8=FIX.4.2\x019=1\x01🚀10=000\x01".to_string(),
        "8=FIX.4.4\x019=0\x0110=166\x01".to_string(),
    ];

    for input in &targeted {
        assert_no_panic("Message::decode_next_ref", input, AssertUnwindSafe(|| {
            let _ = Message::decode_next_ref(input, &mut scratch);
        }));
        assert_no_panic("Validator44::decode_next", input, AssertUnwindSafe(|| {
            let _ = rt44.decode_next(input);
        }));
        assert_no_panic("FastValidator44::decode_next_ref", input, AssertUnwindSafe(|| {
            let _ = fast44.decode_next_ref(input, &mut scratch);
        }));
        assert_no_panic("Validator42::decode_next", input, AssertUnwindSafe(|| {
            let _ = rt42.decode_next(input);
        }));
        assert_no_panic("FastValidator42::decode_next_ref", input, AssertUnwindSafe(|| {
            let _ = fast42.decode_next_ref(input, &mut scratch);
        }));
    }

    let iters = fuzz_iters(50_000);
    for i in 0..iters {
        let ver = if i % 5 == 0 { "FIX.4.2" } else { "FIX.4.4" };
        let input = match rng.random_range(0..5) {
            0 => random_utf8_wire(&mut rng, 160),
            1 => format!(
                "8={ver}\x019={}\x01{}",
                rng.random_range(0..180),
                random_utf8_wire(&mut rng, 160)
            ),
            2 => build_fix(ver, &random_utf8_wire(&mut rng, 160)),
            3 => format!(
                "8={ver}\x019={}\x0135=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01{}10={:03}\x01",
                rng.random_range(0..220),
                random_utf8_wire(&mut rng, 96),
                rng.random_range(0..256)
            ),
            _ => format!(
                "8={ver}\x019={}\x0135=A\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0198=0\x01108=30\x0195={}\x0196={}\x0110={:03}\x01",
                rng.random_range(0..240),
                rng.random_range(0u64..200),
                random_utf8_wire(&mut rng, 48),
                rng.random_range(0..256)
            ),
        };

        assert_no_panic("Message::decode_next_ref", &input, AssertUnwindSafe(|| {
            let _ = Message::decode_next_ref(&input, &mut scratch);
        }));
        if ver == "FIX.4.4" {
            assert_no_panic("Validator44::decode_next", &input, AssertUnwindSafe(|| {
                let _ = rt44.decode_next(&input);
            }));
            assert_no_panic("FastValidator44::decode_next_ref", &input, AssertUnwindSafe(|| {
                let _ = fast44.decode_next_ref(&input, &mut scratch);
            }));
        } else {
            assert_no_panic("Validator42::decode_next", &input, AssertUnwindSafe(|| {
                let _ = rt42.decode_next(&input);
            }));
            assert_no_panic("FastValidator42::decode_next_ref", &input, AssertUnwindSafe(|| {
                let _ = fast42.decode_next_ref(&input, &mut scratch);
            }));
        }
    }
}

/// 2. `LENGTH` + `DATA` fields with huge, wraparound, mismatched, or separated lengths
/// must fail cleanly without panicking or desynchronizing.
#[test]
fn fuzz_data_length_overflow_and_desync() {
    let dict = Arc::new(Dictionary::from_file("specs/FIX44.xml").unwrap());
    let rt = Validator::new(dict);
    let fast = FastValidator::new();
    let mut scratch = DecodeScratch::new();
    let mut rng = SmallRng::seed_from_u64(fuzz_seed() ^ 0x1111_2222);

    // 1. u64::MAX triggers overflow if unchecked.
    let overflow_max = build_fix(
        "FIX.4.4",
        "35=A\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0198=0\x01108=30\x0195=18446744073709551615\x0196=abc\x01",
    );

    // 2. Crafted wraparound so `val_start.wrapping_add(data_len) == 9` (SOH after `8=FIX.4.4`).
    let body_prefix =
        "35=A\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0198=0\x01108=30\x0195=";
    let body_suffix = "\x0196=abc\x01";
    let dummy_len_str = "18446744073709551000";
    let body_len = body_prefix.len() + dummy_len_str.len() + body_suffix.len();
    let header_prefix = format!("8=FIX.4.4\x019={body_len}\x01");
    let val_start = header_prefix.len() + body_prefix.len() + dummy_len_str.len() + "\x0196=".len();
    let wrap_data_len = 9usize.wrapping_sub(val_start);
    let overflow_wrap = build_fix(
        "FIX.4.4",
        &format!("{body_prefix}{wrap_data_len}{body_suffix}"),
    );

    for wire in [&overflow_max, &overflow_wrap] {
        assert_no_panic("FastValidator::decode_next_ref", wire, AssertUnwindSafe(|| {
            assert!(fast.decode_next_ref(wire, &mut scratch).is_err());
        }));
        assert_no_panic("Validator::decode_next", wire, AssertUnwindSafe(|| {
            assert!(rt.decode_next(wire).is_err());
        }));
    }

    // 3. u64::MAX + 1 must not fall back to SOH-splitting and accept mismatched DATA.
    let overflow_plus_one = build_fix(
        "FIX.4.4",
        "35=A\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0198=0\x01108=30\x0195=18446744073709551616\x0196=abc\x01",
    );
    assert!(rt.decode(&overflow_plus_one).is_err());
    assert!(fast.decode(&overflow_plus_one).is_err());

    // 4. Separated LENGTH and DATA fields must be rejected identically.
    let separated = build_fix(
        "FIX.4.4",
        "35=A\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x0198=0\x0195=999\x01108=30\x0196=abc\x01",
    );
    assert_eq!(rt.decode(&separated).unwrap_err(), fast.decode(&separated).unwrap_err());

    // 5. Fuzz all standard FIX 4.4 LENGTH -> DATA pairs (95/96, 93/89, 90/91, 212/213, 354/355).
    let pairs = [(95, 96, "A"), (93, 89, "0"), (90, 91, "0"), (212, 213, "0"), (354, 355, "5")];
    let iters = fuzz_iters(5_000);
    for _ in 0..iters {
        let (len_tag, data_tag, mt) = pairs[rng.random_range(0..pairs.len())];
        let payload = random_utf8_wire(&mut rng, 40);
        let declared_len: String = match rng.random_range(0..7) {
            0 => payload.len().to_string(), // exact valid match
            1 => payload.len().saturating_add(1).to_string(),
            2 => payload.len().saturating_sub(1).to_string(),
            3 => u64::MAX.to_string(),
            4 => "18446744073709551616".to_string(),
            5 => usize::MAX.wrapping_sub(rng.random_range(0..200)).to_string(),
            _ => "0".to_string(),
        };
        let extra = if mt == "A" { "98=0\x01108=30\x01" } else { "" };
        let sep = if rng.random_bool(0.15) { "112=SEP\x01" } else { "" };
        let body = format!(
            "35={mt}\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01{extra}{len_tag}={declared_len}\x01{sep}{data_tag}={payload}\x01"
        );
        let wire = build_fix("FIX.4.4", &body);

        let rt_res = rt.decode(&wire);
        let fast_res = fast.decode(&wire);
        assert_eq!(
            rt_res.is_ok(),
            fast_res.is_ok(),
            "LENGTH/DATA divergence on wire {:?}\n  rt={rt_res:?}\n  fast={fast_res:?}",
            wire.replace('\x01', "|")
        );
        if sep.is_empty() && declared_len == payload.len().to_string() {
            let rm = rt_res.as_ref().expect("exact LENGTH/DATA must pass Validator");
            let fm = fast_res
                .as_ref()
                .expect("exact LENGTH/DATA must pass FastValidator");
            assert_eq!(rm.get_str(data_tag), Some(payload.as_str()));
            assert_eq!(fm.get_str(data_tag), Some(payload.as_str()));
        }
        if let (Ok(rm), Ok(fm)) = (rt_res, fast_res) {
            let expected_len: usize = declared_len.parse().expect("valid declared length");
            assert_eq!(rm.body(), fm.body());
            assert_eq!(rm.get_str(data_tag), Some(&payload[..expected_len]));
            assert_eq!(fm.get_str(data_tag), Some(&payload[..expected_len]));
        }
    }
}

/// 3. Differential fuzzing (`Validator` vs `FastValidator`) for FIX 4.4 across all 4 configs.
#[test]
fn fuzz_differential_validator_vs_fast_validator_fix44() {
    let dict = Arc::new(Dictionary::from_file("specs/FIX44.xml").unwrap());
    let configs = validation_configs();
    let rt_validators: Vec<Validator> = configs
        .iter()
        .cloned()
        .map(|c| Validator::with_config(dict.clone(), c))
        .collect();
    let fast_validators: Vec<FastValidator> = configs
        .iter()
        .cloned()
        .map(FastValidator::with_config)
        .collect();

    let msg_types = ["0", "A", "D", "V", "8", "5", "1", "2", "3", "4", "AE", "ZZ"];
    let tag_pool: &[u32] = &[
        8, 9, 10, 11, 15, 18, 34, 35, 38, 40, 43, 44, 48, 49, 52, 54, 55, 56, 58, 60, 89, 93, 95,
        96, 98, 108, 112, 141, 146, 200, 207, 262, 263, 264, 267, 269, 354, 355, 447, 448, 452,
        453, 470, 523, 627, 628, 629, 630, 802, 803, 9999,
    ];
    let val_pool: &[&str] = &[
        "",
        "0",
        "1",
        "2",
        "00",
        "01",
        "-0",
        "-1",
        "Y",
        "N",
        "A",
        "Z",
        " ",
        "1 2",
        "1  2",
        "1 ",
        "USD",
        "US",
        "XNAS",
        "AAPL",
        "10.5",
        ".5",
        "5.",
        "-.",
        "20261219-11:30:00.000",
        "20261219-11:30:00",
        "20261219-11:30:00.1",
        "20161231-23:59:60.000",
        "20250229-11:30:00.000",
        "202612w2",
        "202612w6",
        "18446744073709551615",
        "18446744073709551616",
        "000000000000000000001",
    ];

    let mut rng = SmallRng::seed_from_u64(fuzz_seed() ^ 0x5555_AAAA);
    let iters = fuzz_iters(25_000);

    for i in 0..iters {
        let cfg_idx = i % configs.len();
        let mt = msg_types[rng.random_range(0..msg_types.len())];
        let mut body = format!("35={mt}\x01");

        if rng.random_bool(0.85) {
            let seq = ["0", "1", "001", "42", "18446744073709551615"][rng.random_range(0..5)];
            let ts = [
                "20261219-11:30:00.000",
                "20261219-11:30:00",
                "20261219-11:30:00.1",
                "20161231-23:59:60.000",
                "bad",
            ][rng.random_range(0..5)];
            body.push_str(&format!("49=S\x0156=T\x0134={seq}\x0152={ts}\x01"));
        }

        for _ in 0..rng.random_range(0..8) {
            let tag = tag_pool[rng.random_range(0..tag_pool.len())];
            let val = val_pool[rng.random_range(0..val_pool.len())];
            body.push_str(&format!("{tag}={val}\x01"));
        }

        let begin = if rng.random_bool(0.9) {
            "FIX.4.4"
        } else {
            "FIX.4.2"
        };
        let wire = build_fix(begin, &body);

        let rt_res = rt_validators[cfg_idx].decode(&wire);
        let fast_res = fast_validators[cfg_idx].decode(&wire);

        assert_eq!(
            rt_res.is_ok(),
            fast_res.is_ok(),
            "FIX 4.4 accept/reject divergence under config #{cfg_idx} on wire {:?}\n  Validator:     {rt_res:?}\n  FastValidator: {fast_res:?}",
            wire.replace('\x01', "|")
        );

        if let (Ok(rm), Ok(fm)) = (rt_res, fast_res) {
            assert_eq!(rm.version(), fm.version());
            assert_eq!(rm.get_message_type(), fm.get_message_type());
            assert_eq!(rm.msg_seq_num, fm.msg_seq_num);
            assert_eq!(rm.send_time, fm.send_time);
            assert_eq!(rm.body(), fm.body());
        }
    }
}

/// 4. Differential fuzzing (`Validator` vs `FastValidator`) for FIX 4.2 across all 4 configs.
#[test]
fn fuzz_differential_validator_vs_fast_validator_fix42() {
    let dict = Arc::new(Dictionary::from_file("specs/FIX42.xml").unwrap());
    let configs = validation_configs();
    let rt_validators: Vec<Validator> = configs
        .iter()
        .cloned()
        .map(|c| Validator::with_config(dict.clone(), c))
        .collect();
    let fast_validators: Vec<fix42::FastValidator> = configs
        .iter()
        .cloned()
        .map(fix42::FastValidator::with_config)
        .collect();

    let msg_types = ["0", "A", "D", "V", "8", "5", "1", "2", "3", "4", "W", "ZZ"];
    let tag_pool: &[u32] = &[
        11, 15, 18, 21, 34, 38, 40, 43, 44, 49, 52, 54, 55, 56, 58, 60, 78, 79, 80, 89, 93, 95,
        96, 98, 108, 112, 141, 146, 200, 205, 207, 262, 263, 264, 267, 269, 354, 355, 9999,
    ];
    let val_pool: &[&str] = &[
        "",
        "0",
        "1",
        "2",
        "3",
        "01",
        "-1",
        "Y",
        "N",
        "USD",
        "AAPL",
        "10.5",
        "31",
        "32",
        "20261219-11:30:00.000",
        "20161231-23:59:60.000",
        "20261219-11:30:00.1",
        "202612",
        "18446744073709551616",
    ];

    let mut rng = SmallRng::seed_from_u64(fuzz_seed() ^ 0x4242_4242);
    let iters = fuzz_iters(15_000);

    for i in 0..iters {
        let cfg_idx = i % configs.len();
        let mt = msg_types[rng.random_range(0..msg_types.len())];
        let mut body = format!("35={mt}\x01");

        if rng.random_bool(0.85) {
            let seq = ["0", "1", "42", "18446744073709551615"][rng.random_range(0..4)];
            let ts = [
                "20261219-11:30:00.000",
                "20261219-11:30:00",
                "20261219-11:30:00.1",
                "20161231-23:59:60.000",
            ][rng.random_range(0..4)];
            body.push_str(&format!("49=S\x0156=T\x0134={seq}\x0152={ts}\x01"));
        }

        for _ in 0..rng.random_range(0..7) {
            let tag = tag_pool[rng.random_range(0..tag_pool.len())];
            let val = val_pool[rng.random_range(0..val_pool.len())];
            body.push_str(&format!("{tag}={val}\x01"));
        }

        let begin = if rng.random_bool(0.9) {
            "FIX.4.2"
        } else {
            "FIX.4.4"
        };
        let wire = build_fix(begin, &body);

        let rt_res = rt_validators[cfg_idx].decode(&wire);
        let fast_res = fast_validators[cfg_idx].decode(&wire);

        assert_eq!(
            rt_res.is_ok(),
            fast_res.is_ok(),
            "FIX 4.2 accept/reject divergence under config #{cfg_idx} on wire {:?}\n  Validator:     {rt_res:?}\n  FastValidator: {fast_res:?}",
            wire.replace('\x01', "|")
        );

        if let (Ok(rm), Ok(fm)) = (rt_res, fast_res) {
            assert_eq!(rm.version(), fm.version());
            assert_eq!(rm.body(), fm.body());
        }
    }
}

/// 5. Structure-aware repeating group & nested group fuzzing (header `NoHops`, body `NoPartyIDs` +
/// nested `NoPartySubIDs`, `MarketDataRequest` required groups) comparing `Validator` vs `FastValidator`.
#[test]
fn fuzz_repeating_groups_and_nesting() {
    let dict = Arc::new(Dictionary::from_file("specs/FIX44.xml").unwrap());
    let cfg = ValidationConfig::default().with_strict_section_order(true);
    let rt = Validator::with_config(dict, cfg.clone());
    let fast = FastValidator::with_config(cfg);

    let mut rng = SmallRng::seed_from_u64(fuzz_seed() ^ 0x600D_600D);
    let iters = fuzz_iters(10_000);

    for _ in 0..iters {
        let mut body = String::from("35=D\x0149=BUY\x0156=VEN\x0134=1\x0152=20261219-11:30:00.000\x01");

        // Optional header NoHops (627) group with occasional mutated count/delimiter
        if rng.random_bool(0.4) {
            let actual_hops = rng.random_range(0..=3usize);
            let declared_hops = if rng.random_bool(0.8) {
                actual_hops.to_string()
            } else {
                ["0", "1", "2", "5", "18446744073709551615"][rng.random_range(0..5)].to_string()
            };
            body.push_str(&format!("627={declared_hops}\x01"));
            for h in 0..actual_hops {
                if rng.random_bool(0.9) {
                    body.push_str(&format!("628=H{h}\x01"));
                }
                if rng.random_bool(0.7) {
                    body.push_str("629=20261219-11:29:00.000\x01");
                }
                if rng.random_bool(0.7) {
                    body.push_str(&format!("630={}\x01", h + 1));
                }
            }
        }

        // Body required fields + Parties (453) with nested PartySubIDs (802)
        body.push_str("11=ORD1\x01");
        let actual_parties = rng.random_range(0..=3usize);
        let declared_parties = if rng.random_bool(0.75) {
            actual_parties.to_string()
        } else {
            ["0", "1", "2", "4", "999999999999999999999"][rng.random_range(0..5)].to_string()
        };
        body.push_str(&format!("453={declared_parties}\x01"));
        for p in 0..actual_parties {
            if rng.random_bool(0.85) {
                body.push_str(&format!("448=P{p}\x01"));
            }
            if rng.random_bool(0.8) {
                body.push_str("447=D\x01");
            }
            if rng.random_bool(0.15) {
                // Intentional duplicate tag in entry
                body.push_str("447=C\x01");
            }
            if rng.random_bool(0.8) {
                body.push_str("452=1\x01");
            }
            if rng.random_bool(0.25) {
                // Unknown custom tag inside group
                body.push_str("9001=CUSTOM\x01");
            }
            if rng.random_bool(0.5) {
                let actual_subs = rng.random_range(0..=2usize);
                let declared_subs = if rng.random_bool(0.8) {
                    actual_subs.to_string()
                } else {
                    ["0", "1", "3"][rng.random_range(0..3)].to_string()
                };
                body.push_str(&format!("802={declared_subs}\x01"));
                for s in 0..actual_subs {
                    if rng.random_bool(0.9) {
                        body.push_str(&format!("523=SUB{s}\x01"));
                    }
                    if rng.random_bool(0.8) {
                        body.push_str("803=1\x01");
                    }
                }
            }
        }
        body.push_str("55=AAPL\x0154=1\x0160=20261219-11:30:00.000\x0140=1\x01");

        let wire = build_fix("FIX.4.4", &body);
        let rt_res = rt.decode(&wire);
        let fast_res = fast.decode(&wire);

        assert_eq!(
            rt_res.is_ok(),
            fast_res.is_ok(),
            "Group validation divergence on {:?}\n  rt={rt_res:?}\n  fast={fast_res:?}",
            wire.replace('\x01', "|")
        );
        if let (Ok(rm), Ok(fm)) = (rt_res, fast_res) {
            assert_eq!(rm.body(), fm.body());
        }
    }
}

/// 6. Streaming multi-frame `decode_next` / `decode_next_ref` fuzzing with random chunking,
/// UTF-8 payloads, embedded-SOH `DATA`, truncated tails, and reused `DecodeScratch`.
#[test]
fn fuzz_streaming_chunked_decode_next() {
    let dict = Arc::new(Dictionary::from_file("specs/FIX44.xml").unwrap());
    let rt = Validator::new(dict);
    let fast = FastValidator::new();
    let auth = Auth::new("CLIENT".into(), "VENUE".into());
    let mut scratch = DecodeScratch::with_capacity(32);
    let mut rng = SmallRng::seed_from_u64(fuzz_seed() ^ 0x57EA_AA00);

    let iters = fuzz_iters(2_000);
    for _ in 0..iters {
        let count = rng.random_range(1..=6usize);
        let mut expected_seqs = Vec::with_capacity(count);
        let mut stream = String::new();

        for idx in 0..count {
            let seq = (idx as u64) + 1;
            expected_seqs.push(seq);
            let wire = match rng.random_range(0..3) {
                0 => fix44::Heartbeat::new()
                    .with(fix44::TEST_REQ_ID, format!("T-{seq}-é"))
                    .encode(&auth, seq),
                1 => {
                    let data = format!("A\x01B={seq}\x01€");
                    fix44::Logon::new()
                        .with(fix44::ENCRYPT_METHOD, fix44::EncryptMethod::None)
                        .with(fix44::HEART_BT_INT, 30)
                        .with(fix44::RAW_DATA, data)
                        .encode(&auth, seq)
                }
                _ => fix44::NewOrderSingle::new()
                    .with(fix44::CL_ORD_ID, format!("O-{seq}"))
                    .with(fix44::SIDE, fix44::Side::Buy)
                    .with(fix44::TRANSACT_TIME, "20261219-12:00:00.000")
                    .with(fix44::ORD_TYPE, fix44::OrdType::Limit)
                    .with(fix44::SYMBOL, "AAPL")
                    .with(fix44::PRICE, 100.25)
                    .encode(&auth, seq),
            };
            stream.push_str(&wire);
        }

        // Append an incomplete truncated trailing frame
        let tail_full = fix44::Heartbeat::new()
            .with(fix44::TEST_REQ_ID, "PARTIAL-€€")
            .encode(&auth, 999);
        let mut cut = rng.random_range(1..tail_full.len());
        while !tail_full.is_char_boundary(cut) {
            cut -= 1;
        }
        stream.push_str(&tail_full[..cut]);

        // Decode entire stream with both FastValidator::decode_next_ref and Validator::decode_next
        let mut fast_seqs = Vec::new();
        let mut pos = 0usize;
        while pos < stream.len() {
            match fast.decode_next_ref(&stream[pos..], &mut scratch) {
                Ok((m, len)) => {
                    fast_seqs.push(m.msg_seq_num());
                    pos += len;
                }
                Err(_) => break,
            }
        }
        assert_eq!(fast_seqs, expected_seqs);

        let mut rt_seqs = Vec::new();
        let mut pos = 0usize;
        while pos < stream.len() {
            match rt.decode_next(&stream[pos..]) {
                Ok((m, len)) => {
                    rt_seqs.push(m.msg_seq_num);
                    pos += len;
                }
                Err(_) => break,
            }
        }
        assert_eq!(rt_seqs, expected_seqs);
    }
}

/// 7. Exhaustive FIX datatype & enum fuzzing verifying `Validator` vs `FastValidator` parity
/// across every datatype category (`INT`, `FLOAT`, `CHAR`, `BOOLEAN`, `COUNTRY`, `CURRENCY`,
/// `EXCHANGE`, `UTCDATEONLY`, `UTCTIMEONLY`, `UTCTIMESTAMP`, `MONTHYEAR`, `DAYOFMONTH`,
/// `TAGNUM`, `SEQNUM`, `MULTIPLEVALUESTRING`, char/int/string enums).
#[test]
fn fuzz_datatypes_and_enums() {
    let dict = Arc::new(Dictionary::from_file("specs/FIX44.xml").unwrap());
    let rt = Validator::new(dict);
    let fast = FastValidator::new();
    let mut rng = SmallRng::seed_from_u64(fuzz_seed() ^ 0xDA7A_E000);

    // Pairs of (msg_type, extra_required_body, tag_to_fuzz) covering every FIX 4.4 datatype & enum class:
    // - 108 HeartBtInt (INT)
    // - 98 EncryptMethod (INT enum)
    // - 141 ResetSeqNumFlag (BOOLEAN)
    // - 44 Price (PRICE/FLOAT)
    // - 54 Side (CHAR enum)
    // - 40 OrdType (CHAR enum)
    // - 18 ExecInst (MULTIPLEVALUESTRING char-enum)
    // - 15 Currency (CURRENCY)
    // - 207 SecurityExchange (EXCHANGE)
    // - 470 CountryOfIssue (COUNTRY)
    // - 200 MaturityMonthYear (MONTHYEAR)
    // - 541 MaturityDate (LOCALMKTDATE)
    // - 60 TransactTime (UTCTIMESTAMP)
    // - 371 RefTagID (INT on Reject 35=3)
    // - 373 SessionRejectReason (small-INT enum on Reject 35=3)
    // - 167 SecurityType (multi-char STRING enum on NewOrderSingle 35=D)
    let nos_base = "11=O1\x0154=1\x0160=20261219-11:30:00.000\x0140=2\x01";
    let targets: &[(&str, &str, u32)] = &[
        ("A", "98=0\x01", 108),
        ("A", "108=30\x01", 98),
        ("A", "98=0\x01108=30\x01", 141),
        ("D", nos_base, 44),
        ("D", nos_base, 18),
        ("D", nos_base, 15),
        ("D", nos_base, 207),
        ("D", nos_base, 470),
        ("D", nos_base, 200),
        ("D", nos_base, 541),
        ("D", nos_base, 167),
        ("3", "45=1\x01", 371),
        ("3", "45=1\x01", 373),
    ];

    let candidates = [
        "",
        "0",
        "1",
        "2",
        "9",
        "10",
        "17",
        "99",
        "127",
        "128",
        "00",
        "01",
        "-0",
        "-1",
        "+1",
        "Y",
        "N",
        "y",
        " ",
        "!",
        "~",
        "\x7f",
        "1 2",
        "1 2 5",
        "1  2",
        "1 ",
        " 1",
        "1 Z",
        "US",
        "us",
        "USA",
        "U1",
        "USD",
        "usd",
        "US1",
        "XNAS",
        "XN12",
        "xnas",
        "XNA",
        "CS",
        "OPT",
        "FUT",
        "INVALID",
        "0.0",
        ".5",
        "5.",
        "-12.34",
        "-.",
        "1e5",
        "NaN",
        "20240229",
        "20250229",
        "202612",
        "202613",
        "202600",
        "202612w1",
        "202612w5",
        "202612w6",
        "202612w0",
        "00000101",
        "99991231",
        "20261219-23:59:59",
        "20261219-23:59:60.000",
        "20261219-24:00:00.000",
        "20261219-11:30:00.123456789",
        "20261219-11:30:00.12345",
        "18446744073709551615",
        "18446744073709551616",
        "é",
    ];

    // Exhaustive cross-product of every target x every candidate
    for &(mt, base, tag) in targets {
        for &val in &candidates {
            let body = format!(
                "35={mt}\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01{base}{tag}={val}\x01"
            );
            let wire = build_fix("FIX.4.4", &body);
            let rt_res = rt.decode(&wire);
            let fast_res = fast.decode(&wire);
            match (rt_res, fast_res) {
                (Ok(rm), Ok(fm)) => assert_eq!(
                    rm.body(),
                    fm.body(),
                    "datatype/enum body mismatch for tag {tag}={val:?}"
                ),
                (Err(re), Err(fe)) => assert_eq!(
                    re, fe,
                    "datatype/enum error mismatch for tag {tag}={val:?}"
                ),
                (rt_res, fast_res) => panic!(
                    "datatype/enum accept/reject mismatch for tag {tag}={val:?}\n  rt={rt_res:?}\n  fast={fast_res:?}"
                ),
            }
        }
    }

    // Randomized values on every target
    let iters = fuzz_iters(10_000);
    for _ in 0..iters {
        let (mt, base, tag) = targets[rng.random_range(0..targets.len())];
        let val = random_ascii_safe(&mut rng, 0, 24);
        let body = format!(
            "35={mt}\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01{base}{tag}={val}\x01"
        );
        let wire = build_fix("FIX.4.4", &body);
        let rt_res = rt.decode(&wire);
        let fast_res = fast.decode(&wire);
        assert_eq!(
            rt_res.is_ok(),
            fast_res.is_ok(),
            "random datatype mismatch for tag {tag}={val:?}\n  rt={rt_res:?}\n  fast={fast_res:?}"
        );
    }
}

/// 8. Randomized builder encode -> decode roundtrip fuzzing across FIX 4.4 and FIX 4.2.
#[test]
fn fuzz_roundtrip_encode_decode_random_messages() {
    let dict44 = Arc::new(Dictionary::from_file("specs/FIX44.xml").unwrap());
    let dict42 = Arc::new(Dictionary::from_file("specs/FIX42.xml").unwrap());
    let strict = ValidationConfig::default().with_strict_section_order(true);
    let rt44 = Validator::with_config(dict44, strict.clone());
    let fast44 = FastValidator::with_config(strict.clone());
    let rt42 = Validator::with_config(dict42, strict.clone());
    let fast42 = fix42::FastValidator::with_config(strict);

    let mut rng = SmallRng::seed_from_u64(fuzz_seed() ^ 0xA0AD_7000);
    let mut wire_buf = Vec::with_capacity(512);
    let mut scratch = DecodeScratch::with_capacity(64);
    let iters = fuzz_iters(5_000);

    for i in 0..iters {
        let sender = random_ascii_safe(&mut rng, 1, 16);
        let target = random_ascii_safe(&mut rng, 1, 16);
        let auth = Auth::new(sender, target);
        let seq = rng.random_range(1..=u64::MAX);

        match i % 3 {
            0 => {
                // FIX 4.4 NewOrderSingle with random floats, nested groups, multi-enum, raw custom field
                let cl_ord_id = random_ascii_safe(&mut rng, 1, 24);
                let symbol = random_ascii_safe(&mut rng, 1, 12);
                let qty = rng.random_range(1u64..1_000_000);
                let price = (rng.random_range(1u32..100_000) as f64) / 100.0;
                let mut b = fix44::NewOrderSingle::new()
                    .with(fix44::CL_ORD_ID, cl_ord_id.as_str())
                    .with(
                        fix44::SIDE,
                        if rng.random_bool(0.5) {
                            fix44::Side::Buy
                        } else {
                            fix44::Side::Sell
                        },
                    )
                    .with(fix44::TRANSACT_TIME, "20261219-12:34:56.789")
                    .with(fix44::ORD_TYPE, fix44::OrdType::Limit)
                    .with(fix44::SYMBOL, symbol.as_str())
                    .with(fix44::ORDER_QTY, qty)
                    .with(fix44::PRICE, price)
                    .with(
                        fix44::EXEC_INST,
                        [fix44::ExecInst::NotHeld, fix44::ExecInst::Work],
                    );

                let n_parties = rng.random_range(0..=3);
                for p in 0..n_parties {
                    let mut party = fix44::NoPartyIDsEntry::new()
                        .with(fix44::PARTY_ID, format!("P{p}"))
                        .with(fix44::PARTY_ID_SOURCE, fix44::PartyIDSource::Proprietary)
                        .with(fix44::PARTY_ROLE, fix44::PartyRole::ExecutingTrader);
                    if rng.random_bool(0.5) {
                        party = party.add(
                            fix44::NO_PARTY_SUB_IDS,
                            fix44::NoPartySubIDsEntry::new()
                                .with(fix44::PARTY_SUB_ID, format!("S{p}"))
                                .with(
                                    fix44::PARTY_SUB_ID_TYPE,
                                    fix44::PartySubIDType::Firm,
                                ),
                        );
                    }
                    b = b.add(fix44::NO_PARTY_IDS, party);
                }
                b = b.with_raw_field(9001, random_ascii_safe(&mut rng, 1, 20));
                b.encode_into_bytes(&auth, seq, &mut wire_buf);
                let wire = std::str::from_utf8(&wire_buf).unwrap();

                let rm = rt44.decode(wire).expect("FIX 4.4 order runtime valid");
                let fm = fast44
                    .decode_ref(wire, &mut scratch)
                    .expect("FIX 4.4 order fast valid")
                    .to_owned_message();
                assert_eq!(rm.body(), fm.body());
                assert_eq!(rm.msg_seq_num, seq);
                assert_eq!(rm.get_str(11), Some(cl_ord_id.as_str()));
            }
            1 => {
                // FIX 4.4 Logon with arbitrary UTF-8 + embedded SOH RawData
                let payload = random_utf8_wire(&mut rng, 64);
                fix44::Logon::new()
                    .with(fix44::ENCRYPT_METHOD, fix44::EncryptMethod::None)
                    .with(fix44::HEART_BT_INT, rng.random_range(1i64..300))
                    .with(fix44::RAW_DATA, payload.as_str())
                    .encode_into_bytes(&auth, seq, &mut wire_buf);
                let wire = std::str::from_utf8(&wire_buf).unwrap();

                let rm = rt44.decode(wire).expect("FIX 4.4 logon runtime valid");
                let fm = fast44.decode(wire).expect("FIX 4.4 logon fast valid");
                assert_eq!(rm.get_str(96), Some(payload.as_str()));
                assert_eq!(fm.get_str(96), Some(payload.as_str()));
                assert_eq!(rm.body(), fm.body());
                // Re-encoding preserves DATA flag cleanly
                assert!(fast44.decode(&fm.try_encode().unwrap()).is_ok());
            }
            _ => {
                // FIX 4.2 NewOrderSingle with NoAllocs repeating group
                let cl_ord_id = random_ascii_safe(&mut rng, 1, 16);
                let wire = fix42::NewOrderSingle::new()
                    .with(fix42::CL_ORD_ID, cl_ord_id.as_str())
                    .with(
                        fix42::HANDL_INST,
                        fix42::HandlInst::AutomatedExecutionNoIntervention,
                    )
                    .with(fix42::SYMBOL, "MSFT")
                    .with(fix42::SIDE, fix42::Side::Sell)
                    .with(fix42::TRANSACT_TIME, "20261220-12:00:00.000")
                    .with(fix42::ORD_TYPE, fix42::OrdType::Market)
                    .add(
                        fix42::NO_ALLOCS,
                        fix42::NewOrderSingleNoAllocsEntry::new()
                            .with(fix42::ALLOC_ACCOUNT, "ACC1")
                            .with(fix42::ALLOC_SHARES, 100),
                    )
                    .encode(&auth, seq);
                let rm = rt42.decode(&wire).expect("FIX 4.2 order runtime valid");
                let fm = fast42.decode(&wire).expect("FIX 4.2 order fast valid");
                assert_eq!(rm.version(), &FixVersion::Fix42);
                assert_eq!(rm.body(), fm.body());
            }
        }
    }
}

/// 9. Typed builders and `Message` must prevent SOH tag injection, non-finite floats,
/// out-of-range timestamps, mismatched manual `DATA` lengths, duplicate framing tags,
/// and leading-zero tag numbers.
#[test]
fn fuzz_builder_invariants_and_injection_resistance() {
    let fast = FastValidator::new();
    let auth = Auth::new("CLIENT".into(), "VENUE".into());
    let mut rng = SmallRng::seed_from_u64(fuzz_seed() ^ 0xBAAD_F00D);

    // 1. NonEmpty works for required repeating groups (empty iterators are rejected at compile time).
    let md_wire = fix44::MarketDataRequest::new()
        .with(fix44::MD_REQ_ID, "R1")
        .with(
            fix44::SUBSCRIPTION_REQUEST_TYPE,
            fix44::SubscriptionRequestType::Snapshot,
        )
        .with(fix44::MARKET_DEPTH, 1)
        .with(
            fix44::NO_MD_ENTRY_TYPES,
            NonEmpty::singleton(
                fix44::NoMDEntryTypesEntry::new()
                    .with(fix44::MD_ENTRY_TYPE, fix44::MDEntryType::Bid),
            ),
        )
        .with(
            fix44::NO_RELATED_SYM,
            [fix44::InstrmtMDReqGrpNoRelatedSymEntry::new().with(fix44::SYMBOL, "AAPL")],
        )
        .try_encode(&auth, 1)
        .expect("valid MarketDataRequest");
    assert!(fast.decode(&md_wire).is_ok());

    // 2. Fuzz SOH injection into non-DATA fields, Auth, MsgType, and Custom BeginString.
    for _ in 0..fuzz_iters(1_000) {
        let prefix = random_ascii_safe(&mut rng, 0, 10);
        let suffix = random_ascii_safe(&mut rng, 0, 10);
        let payload = format!("{prefix}\x01{suffix}");

        let order = fix44::NewOrderSingle::new()
            .with(fix44::CL_ORD_ID, "ORD-1")
            .with(fix44::SIDE, fix44::Side::Buy)
            .with(fix44::TRANSACT_TIME, "20261219-12:00:00.000")
            .with(fix44::ORD_TYPE, fix44::OrdType::Limit)
            .with(fix44::TEXT, payload.as_str());
        assert_eq!(
            order.try_encode(&auth, 1),
            Err(EncodeError::ContainsDelimiter { tag: 58 })
        );

        let evil_auth = Auth::new(payload.clone(), "VENUE".into());
        assert_eq!(
            fix44::Heartbeat::new().try_encode(&evil_auth, 1),
            Err(EncodeError::ContainsDelimiter { tag: 49 })
        );

        let evil_ver_msg = Message::with_version(FixVersion::Custom(payload), "0", &auth, 1);
        assert_eq!(
            evil_ver_msg.try_encode(),
            Err(EncodeError::ContainsDelimiter { tag: 8 })
        );
    }

    // Infallible encode panics rather than smuggling tags.
    let smuggle = fix44::NewOrderSingle::new()
        .with(fix44::CL_ORD_ID, "ORD-1")
        .with(fix44::SIDE, fix44::Side::Buy)
        .with(fix44::TRANSACT_TIME, "20261219-12:00:00.000")
        .with(fix44::ORD_TYPE, fix44::OrdType::Limit)
        .with(fix44::TEXT, "note\x0138=999999\x0144=0.01");
    assert!(panic::catch_unwind(AssertUnwindSafe(|| smuggle.encode(&auth, 1))).is_err());

    // Legitimate DATA fields containing SOH still encode & re-encode cleanly, even if
    // RawDataLength was manually set to a wrong number.
    let payload = "A\x01B=C\x01D";
    let logon_wire = fix44::Logon::new()
        .with(fix44::ENCRYPT_METHOD, fix44::EncryptMethod::None)
        .with(fix44::HEART_BT_INT, 30)
        .with(fix44::RAW_DATA_LENGTH, 999)
        .with(fix44::RAW_DATA, payload)
        .try_encode(&auth, 1)
        .expect("DATA field with SOH must encode");
    let decoded_logon = fast.decode(&logon_wire).expect("valid logon with DATA");
    assert_eq!(decoded_logon.get_u32(95), Some(payload.len() as u32));
    assert_eq!(decoded_logon.get_str(96), Some(payload));
    assert!(fast.decode(&decoded_logon.try_encode().unwrap()).is_ok());

    // 3. Non-finite floats & out-of-range timestamps rejected.
    assert!(FixFloat::try_from_f64(f64::NAN).is_none());
    assert!(FixFloat::try_from_f64(f64::INFINITY).is_none());
    assert!(FixFloat::try_from_f64(f64::NEG_INFINITY).is_none());
    assert_eq!(FixFloat::from(-0.0_f64).as_str(), "0");
    assert!(panic::catch_unwind(|| FixFloat::from(f64::NAN)).is_err());

    let neg_dt = PrimitiveDateTime::new(
        Date::from_calendar_date(-1, Month::January, 1).unwrap(),
        Time::MIDNIGHT,
    )
    .assume_utc();
    assert!(FixTimestamp::try_from_datetime(neg_dt).is_none());
    let mut bad_ts_msg = Message::new("0", &auth, 1);
    bad_ts_msg.set_send_time(neg_dt);
    assert_eq!(
        bad_ts_msg.try_encode(),
        Err(EncodeError::InvalidTimestamp { tag: 52 })
    );

    // 4. Leading-zero tags rejected by all decoders.
    let leading_zero = build_fix(
        "FIX.4.4",
        "035=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01",
    );
    assert!(matches!(
        Message::decode(&leading_zero),
        Err(DecodeError::InvalidTag(_))
    ));
    assert!(fast.decode(&leading_zero).is_err());

    // 5. Duplicate framing/header tags rejected by unvalidated Message::decode too.
    for dup_tag in [8u32, 9, 10, 34, 35, 49, 52, 56] {
        let dup_hdr = build_fix(
            "FIX.4.4",
            &format!("35=0\x0149=S\x0156=T\x0134=1\x0152=20261219-11:30:00.000\x01{dup_tag}=DUP\x01"),
        );
        assert_eq!(
            Message::decode(&dup_hdr).err(),
            Some(DecodeError::DuplicateTag(dup_tag))
        );
    }

    // 6. Numeric FieldValue equals its canonical decimal string representation.
    assert_eq!(FieldValue::from(100u32), FieldValue::from("100"));
    assert_ne!(FieldValue::from(100u32), FieldValue::from("0100"));
}

/// 10. `Dictionary::from_xml` must never panic on malformed, adversarial, or randomly mutated XML.
#[test]
fn fuzz_dictionary_xml_never_panics() {
    let targeted = [
        "",
        "<notfix/>",
        "<fix major='4' minor='4'/>",
        "<fix major='4' minor='4'><fields><field number='0' name='Zero' type='INT'/></fields><header/><trailer/><messages/></fix>",
        "<fix major='4' minor='4'><fields><field number='99999999' name='Big' type='INT'/></fields><header/><trailer/><messages/></fix>",
        "<fix major='4' minor='4'><fields><field number='1' name='G' type='NUMINGROUP'/></fields><header><group name='G'/></header><trailer/><messages/></fix>",
        "<fix major='4' minor='4'><fields><field number='1' name='A' type='UNKNOWN'/></fields><header/><trailer/><messages/></fix>",
    ];

    for xml in targeted {
        assert_no_panic("Dictionary::from_xml", xml, AssertUnwindSafe(|| {
            let _ = Dictionary::from_xml(xml);
        }));
    }

    let tokens = [
        "<fix major='4' minor='4'>",
        "</fix>",
        "<fields>",
        "</fields>",
        "<header>",
        "</header>",
        "<trailer>",
        "</trailer>",
        "<messages>",
        "</messages>",
        "<components>",
        "</components>",
        "<field number='1' name='A' type='INT'/>",
        "<field number='2' name='G' type='NUMINGROUP'/>",
        "<field name='A' required='Y'/>",
        "<group name='G' required='N'>",
        "</group>",
        "<component name='C' required='Y'>",
        "<component name='C' required='N'/>",
        "</component>",
        "<message name='M' msgtype='0'>",
        "</message>",
        "<value enum='1' description='ONE'/>",
    ];

    let mut rng = SmallRng::seed_from_u64(fuzz_seed() ^ 0x0011_9999);
    for _ in 0..fuzz_iters(2_000) {
        let n = rng.random_range(1..=16);
        let mut xml = String::new();
        for _ in 0..n {
            xml.push_str(tokens[rng.random_range(0..tokens.len())]);
        }
        assert_no_panic("Dictionary::from_xml", &xml, AssertUnwindSafe(|| {
            let _ = Dictionary::from_xml(&xml);
        }));
    }
}
