pub mod tags;
pub mod msg_types;
use std::fmt;
use std::fmt::Write;
use std::sync::Arc;
use crate::tags::*;
use crate::field::*;
use chrono::{DateTime, NaiveDateTime, Utc};
pub use field::{Field, FieldValue};
pub mod field;


pub enum FixVersion {
    Fix42,
    Fix44
}


struct InnerAuth {
    sender_comp_id: String,
    target_comp_id: String
}

#[derive(Clone)]
pub struct Auth {
    inner: Arc<InnerAuth>
}


impl Auth {
    pub fn new(sender_comp_id: String, target_comp_id: String) -> Self {
        Self { inner: Arc::new(InnerAuth{ sender_comp_id, target_comp_id })}
    }
}

pub struct Message {
    msg_type: FieldValue,
    auth: Auth,
    msg_seq_num: u64,
    body: Vec<Field>,
    send_time: Option<DateTime<Utc>>
}

impl Message {
    pub fn new(msg_type: FieldValue, auth: &Auth, msg_seq_num: u64) -> Self {
        Self { 
            msg_type,
            auth: auth.clone(),
            msg_seq_num,
            body: Vec::new(),
            send_time: Option::None
        }
    }

    pub fn set_send_time(&mut self, send_time: DateTime<Utc>) {
        self.send_time = Option::Some(send_time);
    }

    //pub fn decode(message: String) -> (Self, Session) {
    //    let sender = String::from("noimpl");
    //    let target = String::from("noimpl");
    //    let mut session: Session = Session::new(sender, target);
    //    let mut message = Self::new(&mut session, "0".into());
    //    return (message, session);
    //}

    pub fn push(&mut self, field: Field) {
        self.body.push(field);
    }

    pub fn add(&mut self, tag: u32, value: FieldValue) {
        self.push(Field::new(tag, value));
    }

    /// Encodes the fix message
    /// # Example 
    /// ```
    /// use fix_protocol::{Field, Message, Auth};
    /// use fix_protocol::tags::*;
    /// use fix_protocol::msg_types::*;
    /// 
    /// let sender = String::from("sender");
    /// let target = String::from("target");
    /// let auth: Auth = Auth::new(sender, target);
    /// let mut seq_num: u64 = 1;
    /// let mut msg = Message::new(HEARTBEAT.into(), &auth, seq_num);
    /// msg.add(TEST_REQ_ID, "TEST001".into());
    /// let wire_msg = msg.encode();
    /// ```
    pub fn encode(&self) -> String {
        let mut message: String = String::with_capacity(128);

        Self::add_tag(&mut message, MSG_TYPE, &self.msg_type);

        // auth
        Self::add_tag(&mut message, SENDER_COMP_ID, &self.auth.inner.sender_comp_id);
        Self::add_tag(&mut message, TARGET_COMP_ID, &self.auth.inner.target_comp_id);

        // seq num
        Self::add_tag(&mut message, MSG_SEQ_NUM, &self.msg_seq_num);

        // current time
        let current_time = self.get_current_time();
        Self::add_tag(&mut message, SENDING_TIME, current_time);

        for i in &self.body {
            Self::add_tag(&mut message, i.tag, &i.value);
        }

        let size: usize = message.len();
        let mut full_message: String = String::with_capacity(size + 32);

        Self::add_tag(&mut full_message, BEGIN_STRING, "FIX.4.2");
        Self::add_tag(&mut full_message, BODY_LENGTH, &size);

        full_message.push_str(&message);

        let mut checksum: u8 = 0;
        for byte in full_message.as_bytes() {
            checksum = checksum.wrapping_add(*byte);
        }
        let _ = write!(full_message, "{}={:03}{}", CHECK_SUM, checksum, SEPARATOR);
        full_message
    }

    fn add_tag(message: &mut String, field: u32, value: impl fmt::Display) {
        let _ = write!(message, "{}={}{}", field, value, SEPARATOR);
    }

    fn get_current_time(&self) -> impl fmt::Display {
        let time = self.send_time.unwrap_or_else(Utc::now);
        time.format("%Y%m%d-%H:%M:%S%.3f").to_string()
    }


}

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.encode().replace(SEPARATOR, "|"))
    }
}


#[cfg(test)]
mod tests {
    use crate::msg_types::HEARTBEAT;

use super::*;

    #[test]
    fn proper_length_calculation() {
        let sender = String::from("sender");
        let target = String::from("target");
        let auth: Auth = Auth::new(sender, target);
        let seq_number: u64 = 0;
        let mut msg = Message::new(HEARTBEAT.into(), &auth, seq_number);

    
        let send_time: DateTime<Utc> = NaiveDateTime::parse_from_str("20270101-01:01:01.000","%Y%m%d-%H:%M:%S%.3f",).unwrap().and_utc();
        msg.set_send_time(send_time);

        // empty
        assert_encode("8=FIX.4.2\u{1}9=55\u{1}35=0\u{1}49=sender\u{1}56=target\u{1}34=0\u{1}52=20270101-01:01:01.000\u{1}10=187\u{1}", &msg);
        msg.add(TEST_REQ_ID, "TEST001".into());

        assert_encode("8=FIX.4.2\u{1}9=67\u{1}35=0\u{1}49=sender\u{1}56=target\u{1}34=0\u{1}52=20270101-01:01:01.000\u{1}112=TEST001\u{1}10=097\u{1}", &msg);
        assert_eq!(msg.to_string(), "8=FIX.4.2|9=67|35=0|49=sender|56=target|34=0|52=20270101-01:01:01.000|112=TEST001|10=097|");
    }

    fn assert_encode(expected: &str, msg: &Message) {
        let encoded: String = msg.encode();
        assert_eq!(encoded, expected);
    }

    //fn assert_encode_decode(msg: &Message, field: Field, expectedValue: FieldValue) {
    //    let encoded: String = msg.encode();
    //    //let decodedMsg: Message = Msg::decode(encoded);
        
    //}
}