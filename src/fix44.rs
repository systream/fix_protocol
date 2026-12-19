//! Compile-time generated FIX 4.4 types, enums, repeating group entries, and message builders.
//!
//! Generated automatically by `build.rs` from `specs/FIX44.xml`.
//!
//! # Examples
//!
//! Constructing a valid FIX 4.4 `Logon` message (required fields enforced at compile time):
//! ```
//! use fix_protocol::Auth;
//! use fix_protocol::fix44::{EncryptMethod, Logon, LogonRequired};
//!
//! let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());
//! let msg = Logon::new(LogonRequired {
//!     encrypt_method: EncryptMethod::None,
//!     heart_bt_int: 30,
//! })
//! .with_reset_seq_num_flag(true)
//! .into_message(&auth, 1);
//!
//! assert_eq!(msg.begin_string(), "FIX.4.4");
//! assert_eq!(msg.get_message_type(), "A");
//! ```
//!
//! Omitting a required field (`heart_bt_int`) is a compile-time error:
//! ```compile_fail
//! use fix_protocol::fix44::{EncryptMethod, Logon, LogonRequired};
//!
//! let _logon = Logon::new(LogonRequired {
//!     encrypt_method: EncryptMethod::None,
//! });
//! ```
//!
//! Omitting a required field (`side`) on `NewOrderSingle` is also a compile-time error:
//! ```compile_fail
//! use fix_protocol::fix44::{NewOrderSingle, NewOrderSingleRequired, OrdType};
//!
//! let _order = NewOrderSingle::new(NewOrderSingleRequired {
//!     cl_ord_id: "ORD-1".into(),
//!     transact_time: "20261219-11:30:00.000".into(),
//!     ord_type: OrdType::Limit,
//! });
//! ```

#![allow(clippy::all)]

include!(concat!(env!("OUT_DIR"), "/fix44_generated.rs"));
