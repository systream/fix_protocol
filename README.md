# `fix_protocol`

A Rust FIX protocol library combining:
- **Compile-time typed FIX message builders** generated automatically by `build.rs` from every QuickFIX XML dictionary in `specs/` (e.g. `specs/FIX42.xml` → `fix_protocol::fix42`, `specs/FIX44.xml` → `fix_protocol::fix44`) — catching missing required fields, wrong value types, and invalid enum values at compile time.
- **High-performance compile-time validation & zero-copy decoding** (per-spec `FastValidator` such as `fix42::FastValidator` and `fix44::FastValidator`, `MessageRef`, `DecodeScratch`) backed by static L1-cache-resident tables and a shared low-level wire scanner (`src/wire.rs`).
- **Runtime QuickFIX XML validation** (`Dictionary` + `Validator`) integrated with message decoding — supporting unknown/custom tags, configurable section ordering, repeating groups, and raw `DATA` fields.

---

## How `build.rs` Works

At compile time, `build.rs` scans `specs/` for all `*.xml` files (QuickFIX XML format), parses each with `roxmltree`, generates `$OUT_DIR/<spec>_generated.rs` per specification, and emits `$OUT_DIR/specs_generated.rs` (included in `src/lib.rs`) to expose every spec as a top-level module named after its lowercase filename:

- `specs/FIX42.xml` → `fix_protocol::fix42`
- `specs/FIX44.xml` → `fix_protocol::fix44`
- Any additional `specs/<NAME>.xml` → `fix_protocol::<name>`

Cargo automatically re-runs code generation whenever any of the following change:
- The `specs/` directory (files added or removed)
- Any `specs/*.xml` file
- `build.rs`

### What `build.rs` Generates

For each discovered spec `<spec>` (e.g. `fix42`, `fix44`), everything is available under `fix_protocol::<spec>` (with enums, field constants, groups, and messages re-exported at the module root):

| Item / Module | Contents |
| :--- | :--- |
| `<spec>::BEGIN_STRING` | Wire `BeginString` constant from the XML header (e.g. `"FIX.4.2"`, `"FIX.4.4"`) |
| `<spec>::FastValidator` | Compile-time-backed `SpecFastValidator` specialized for that spec's static tables |
| `<spec>::tags` | All numeric tag constants (`u32`, e.g. `CL_ORD_ID`, `SIDE`, `PRICE`) |
| `<spec>::fields` | Typed zero-sized field constants for `.with(TAG, value)` / `.add(GROUP_TAG, entry)` (re-exported at `<spec>::*`) |
| `<spec>::markers` | Zero-sized marker types backing typestate tracking (`Missing<F>` / `Set<F>`) |
| `<spec>::msg_types` | All `MsgType` constants (e.g. `HEARTBEAT`, `LOGON`, `NEW_ORDER_SINGLE`) |
| `<spec>::enums` | Strongly-typed Rust enums for `<value enum='...'/>` fields with `.as_str()` and `::from_fix(&str)` |
| `<spec>::groups` | Typestate repeating group entry builders (e.g. `NoPartyIDsEntry`, `NoMDEntryTypesEntry`) |
| `<spec>::messages` | Typestate message builders (e.g. `Heartbeat`, `Logon`, `NewOrderSingle`) |

For backwards compatibility, `fix_protocol::FastValidator` is also exported at the crate root as an alias to `fix44::FastValidator` (or the first discovered spec if `FIX44.xml` is not present).

### Design Rules

- **Compile-time typestate required fields (no `*Required` structs):** Every message and group entry starts with `::new()`, and fields are set in any order via `.with(TAG, value)` (or `.add(GROUP_TAG, entry)` for repeating groups). `into_message()` / `to_message()` / `encode()` are only available once every `required='Y'` field has been set; omitting a required field, passing an invalid tag for that message, or passing the wrong value type is a compile-time error.
- **Spec-accurate `BeginString` framing:** Each spec's builders automatically frame messages with that spec's `BEGIN_STRING` (e.g. `fix42::Logon` emits `8=FIX.4.2`, `fix44::Logon` emits `8=FIX.4.4`).
- **XML-order serialization:** Calling `.with(...)` in any order still emits tags in XML specification order — ensuring repeating group delimiter tags are always emitted first.
- **Auto `LENGTH` → `DATA` framing:** Setting a `DATA` field (e.g. `.with(RAW_DATA, ...)`) automatically emits its paired `LENGTH` tag (e.g. `95 RawDataLength`) unless you set it explicitly.
- **Custom/unknown tags:** Every message and group entry provides `.with_raw_field(tag, value)` for broker-specific tags (e.g. `5000+`).

### Adding or Customizing Specs

To add a new FIX version or broker-customized dictionary:
1. Drop a QuickFIX XML file into `specs/` (e.g. `specs/FIX43.xml`) or edit an existing file such as `specs/FIX44.xml`.
2. Run `cargo build` or `cargo test` — `build.rs` automatically discovers all `specs/*.xml` files and generates or removes the corresponding top-level modules with no manual edits to `build.rs` or `src/lib.rs`.

---

## Examples

### 1. Heartbeat (No Required Body Fields)

```rust
use fix_protocol::Auth;
use fix_protocol::fix44::{Heartbeat, TEST_REQ_ID};

let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());

let msg = Heartbeat::new()
    .with(TEST_REQ_ID, "PING-1")
    .into_message(&auth, 1);

let wire = msg.encode(); // 8=FIX.4.4\x019=...\x0135=0\x01...
```

### 2. Logon (Compile-Time Required Fields + Auto `RawDataLength`)

`Logon` requires `ENCRYPT_METHOD` (tag 98) and `HEART_BT_INT` (tag 108), settable in any order:

```rust
use fix_protocol::Auth;
use fix_protocol::fix44::{
    ENCRYPT_METHOD, EncryptMethod, HEART_BT_INT, Logon, RAW_DATA, RESET_SEQ_NUM_FLAG,
};

let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());

let msg = Logon::new()
    .with(HEART_BT_INT, 30)
    .with(ENCRYPT_METHOD, EncryptMethod::None)
    .with(RESET_SEQ_NUM_FLAG, true)
    .with(RAW_DATA, "A\x01B=C") // automatically emits 95=5 before 96=A\x01B=C
    .into_message(&auth, 2);

let wire = msg.encode();
```

If a required field is omitted, the code **will not compile**:

```rust,compile_fail
use fix_protocol::Auth;
use fix_protocol::fix44::{ENCRYPT_METHOD, EncryptMethod, Logon};

let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());
// Compile error: `into_message` is not available while `Missing<HeartBtInt>` remains
let _msg = Logon::new()
    .with(ENCRYPT_METHOD, EncryptMethod::None)
    .into_message(&auth, 2);
```

### 3. NewOrderSingle (Nested Repeating Groups, Multi-Value Enums & Custom Tags)

```rust
use time::OffsetDateTime;
use fix_protocol::Auth;
use fix_protocol::fix44::*;

let auth = Auth::new("BUYER".into(), "VENUE".into());

// Even if `.with(...)` calls are out of order, delimiter tag 448 (PartyID) is emitted first.
let party = NoPartyIDsEntry::new()
    .with(PARTY_ROLE, PartyRole::ExecutingTrader)
    .with(PARTY_ID_SOURCE, PartyIDSource::Proprietary)
    .with(PARTY_ID, "TRADER1")
    .add(
        NO_PARTY_SUB_IDS,
        NoPartySubIDsEntry::new()
            .with(PARTY_SUB_ID, "SUB-A")
            .with(PARTY_SUB_ID_TYPE, PartySubIDType::Firm),
    );

let order = NewOrderSingle::new()
    .with(CL_ORD_ID, "ORD-001")
    .with(SIDE, Side::Buy)
    .with(TRANSACT_TIME, OffsetDateTime::now_utc())
    .with(ORD_TYPE, OrdType::Limit)
    .with(SYMBOL, "AAPL")
    .with(ORDER_QTY, 100)       // FixFloat accepts ints, floats, or exact decimal strings
    .with(PRICE, 185.25)
    .with(CURRENCY, "USD")
    .with(EXEC_INST, [ExecInst::NotHeld, ExecInst::Work]) // emitted as "18=1 2"
    .add(NO_PARTY_IDS, party)
    .with_raw_field(9001, "BROKER_CUSTOM")
    .into_message(&auth, 3);

let wire = order.encode();
```

### 4. MarketDataRequest (Required Repeating Groups)

```rust
use fix_protocol::Auth;
use fix_protocol::fix44::*;

let auth = Auth::new("SUBSCRIBER".into(), "FEED".into());

let md_req = MarketDataRequest::new()
    .with(MD_REQ_ID, "MD-1")
    .with(SUBSCRIPTION_REQUEST_TYPE, SubscriptionRequestType::SnapshotAndUpdates)
    .with(MARKET_DEPTH, 0)
    .with(
        NO_MD_ENTRY_TYPES,
        [
            NoMDEntryTypesEntry::new().with(MD_ENTRY_TYPE, MDEntryType::Bid),
            NoMDEntryTypesEntry::new().with(MD_ENTRY_TYPE, MDEntryType::Offer),
        ],
    )
    .add(NO_RELATED_SYM, InstrmtMDReqGrpNoRelatedSymEntry::new().with(SYMBOL, "AAPL"))
    .add(NO_RELATED_SYM, InstrmtMDReqGrpNoRelatedSymEntry::new().with(SYMBOL, "MSFT"))
    .into_message(&auth, 4);
```

### 5. Fast Compile-Time Validated & Zero-Copy Decoding (`FastValidator`)

`build.rs` emits L1-cache-resident static validation tables for every spec in `specs/`, powering per-spec `FastValidator` types (`fix42::FastValidator`, `fix44::FastValidator`, etc., with `fix_protocol::FastValidator` aliasing `fix44::FastValidator`):

- **Zero startup cost** (no runtime XML parsing)
- **O(1) lookup & bitmask validation**: dense 4-byte `FIELD_META` table, 128-entry `MSG_BY_ASCII` `MsgType` table, `u128` `ENUM_MASKS` bitmasks for single-ASCII and small-integer enums (with a compact fallback match for multi-char string enums), `required_word0` bitmasks, and static repeating-group specs
- **Fast byte-level wire scanning (`src/wire.rs`)**: shared by both `FastValidator` and `Message::decode_ref` / `Message::decode_next_ref`, with SWAR 8-byte `SOH` scanning, a spec-specific `BeginString` prefix fast path, a canonical header prefix fast path (`49=... 56=... 34=... 52=...`), 16-byte chunked checksum validation, and pure-integer timestamp validation with **lazy** `OffsetDateTime` construction on `msg_ref.send_time()` / `to_owned_message()`
- **Zero heap allocations per message** via reusable `DecodeScratch` + `MessageRef<'a>` (owned `decode` / `decode_next` reuse a per-thread scratch buffer)

```rust
use fix_protocol::{DecodeScratch, Message, ValidationConfig, fix42, fix44};

let validator44 = fix44::FastValidator::with_config(
    ValidationConfig::default()
        .with_strict_section_order(true)
        .with_allow_unknown_fields(true),
);
let validator42 = fix42::FastValidator::new();

// Allocate once per thread or TCP connection and reuse indefinitely:
let mut scratch = DecodeScratch::with_capacity(64);

// Zero-copy validated streaming loop (0 heap allocations per message):
let (msg_ref, bytes_consumed) = validator44.decode_next_ref(&buffer, &mut scratch)?;
let symbol = msg_ref.get_str(55);
let send_time = msg_ref.send_time(); // lazily constructs OffsetDateTime on demand

// Or unvalidated zero-copy decoding with the same scratch buffer:
let (raw_ref, consumed) = Message::decode_next_ref(&buffer, &mut scratch)?;

// Materialize an owned `Message` only when needed:
let owned_msg = msg_ref.to_owned_message();
```

### 6. Runtime Decoding & Validation Against Any QuickFIX XML (`Validator`)

If you need to load arbitrary or broker-customized QuickFIX XML dictionaries at runtime, load `Dictionary` once at startup and use `Validator`:

```rust
use std::sync::Arc;
use fix_protocol::{Dictionary, Message, ValidationConfig, Validator};

let dict = Arc::new(Dictionary::from_file("specs/FIX44.xml")?);
let validator = Validator::with_config(
    dict,
    ValidationConfig::default()
        .with_strict_section_order(true)   // enforce Header -> Body -> Trailer order (default: false)
        .with_allow_unknown_fields(true),  // decode unknown/custom tags without failing (default: true)
);

// Single complete message:
let msg = Message::decode_with_validator(&wire, &validator)?;

// Or streaming buffer (e.g. TCP socket):
let (msg, bytes_consumed) = Message::decode_next_with_validator(&buffer, &validator)?;
```

---

## Running Tests & Benchmarks

```bash
cargo test
cargo run --release --example bench_validate
```

`cargo test` runs:
- Core framing/codec unit tests (`src/lib.rs`)
- Runtime QuickFIX XML validation tests (`tests/validation.rs`)
- Compile-time `FastValidator` parity & streaming tests (`tests/fast_validator.rs`)
- Generated FIX 4.4 builder round-trip tests (`tests/fix44_builders.rs`)
- Multi-spec FIX 4.2 + FIX 4.4 builder & `FastValidator` tests (`tests/multi_spec.rs`)
- Doc-tests, including `compile_fail` checks verifying missing required fields fail at compile time (`src/lib.rs`)
