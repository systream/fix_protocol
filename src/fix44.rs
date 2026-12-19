//! Compile-time generated FIX 4.4 types, enums, repeating group entries, and typestate message builders.
//!
//! Generated automatically by `build.rs` from `specs/FIX44.xml`.
//!
//! # Examples
//!
//! Constructing a valid FIX 4.4 `Logon` message (required fields enforced at compile time via typestate):
//! ```
//! use fix_protocol::Auth;
//! use fix_protocol::fix44::{
//!     ENCRYPT_METHOD, EncryptMethod, HEART_BT_INT, Logon, RESET_SEQ_NUM_FLAG,
//! };
//!
//! let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());
//! let msg = Logon::new()
//!     .with(HEART_BT_INT, 30)
//!     .with(ENCRYPT_METHOD, EncryptMethod::None)
//!     .with(RESET_SEQ_NUM_FLAG, true)
//!     .into_message(&auth, 1);
//!
//! assert_eq!(msg.begin_string(), "FIX.4.4");
//! assert_eq!(msg.get_message_type(), "A");
//! ```
//!
//! Omitting a required field (`HEART_BT_INT`) is a compile-time error:
//! ```compile_fail
//! use fix_protocol::Auth;
//! use fix_protocol::fix44::{ENCRYPT_METHOD, EncryptMethod, Logon};
//!
//! let auth = Auth::new("CLIENT".into(), "EXCHANGE".into());
//! let _msg = Logon::new()
//!     .with(ENCRYPT_METHOD, EncryptMethod::None)
//!     .into_message(&auth, 1);
//! ```
//!
//! Passing a field that does not belong to `Logon` (`SIDE`) is also a compile-time error:
//! ```compile_fail
//! use fix_protocol::fix44::{ENCRYPT_METHOD, EncryptMethod, HEART_BT_INT, Logon, SIDE, Side};
//!
//! let _logon = Logon::new()
//!     .with(ENCRYPT_METHOD, EncryptMethod::None)
//!     .with(HEART_BT_INT, 30)
//!     .with(SIDE, Side::Buy);
//! ```
//!
//! Omitting a required field (`SIDE`) on `NewOrderSingle` is also a compile-time error:
//! ```compile_fail
//! use fix_protocol::Auth;
//! use fix_protocol::fix44::{CL_ORD_ID, NewOrderSingle, ORD_TYPE, OrdType, TRANSACT_TIME};
//!
//! let auth = Auth::new("BUYER".into(), "VENUE".into());
//! let _msg = NewOrderSingle::new()
//!     .with(CL_ORD_ID, "ORD-1")
//!     .with(TRANSACT_TIME, "20261219-11:30:00.000")
//!     .with(ORD_TYPE, OrdType::Limit)
//!     .into_message(&auth, 1);
//! ```

#![allow(clippy::all)]

include!(concat!(env!("OUT_DIR"), "/fix44_generated.rs"));
