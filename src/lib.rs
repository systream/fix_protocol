pub mod tags;
use std::fmt;
use std::fmt::Write;
use crate::tags::*;
use crate::field::*;
pub use field::{Field, FieldValue};
pub mod field;
use chrono::Utc;

pub enum FixVersion {
    Fix42,
    Fix44
}

pub struct Message<'a> {
    session: &'a mut Session,
    msg_type: FieldValue,
    body: Vec<Field>
}

impl<'a> Message<'a> {
    pub fn new(session: &'a mut Session, msg_type: FieldValue) -> Self {
        Self { 
            session,
            msg_type,
            body: Vec::new(),
        }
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

    pub fn set_seq_num(&mut self, msg_seq_num: u128) {
        self.session.set_seq_num(msg_seq_num);
    }

    pub fn increase_seq_num(&mut self) {
        self.session.increase_seq_num();
    }

    /// Encodes the fix message
    /// # Example 
    /// ```
    /// use fix_protocol::{Field, Message, Session};
    /// use fix_protocol::tags::*;
    /// 
    /// let sender = String::from("sender");
    /// let target = String::from("target");
    /// let mut session: Session = Session::new(sender, target);
    /// let mut msg = Message::new(&mut session, "0".into());
    /// msg.add(TEST_REQ_ID, "TEST001".into());
    /// let wire_msg = msg.encode();
    /// ```
    pub fn encode(&self) -> String {
        let mut message: String = String::with_capacity(128);

        Self::add_tag(&mut message, MSG_TYPE, &self.msg_type);

        // auth
        Self::add_tag(&mut message, SENDER_COMP_ID, &self.session.sender_comp_id);
        Self::add_tag(&mut message, TARGET_COMP_ID, &self.session.target_comp_id);

        // seq num
        Self::add_tag(&mut message, MSG_SEQ_NUM, &self.session.msg_seq_num);

        // current time
        let current_time = Utc::now().format("%Y%m%d-%H:%M:%S%.3f");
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
        return full_message;
    }

    fn add_tag(message: &mut String, field: u32, value: impl fmt::Display) {
        let _ = write!(message, "{}={}{}", field, value, SEPARATOR);
    }
}

impl<'a> fmt::Display for Message<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.encode().replace(SEPARATOR, "|"))
    }
}


pub struct Session {
    sender_comp_id: String,
    target_comp_id: String,
    msg_seq_num: u128,
}

impl Session {
    pub fn new(sender_comp_id: String, target_comp_id: String) -> Self {
        let session: Session = Session{
            sender_comp_id: sender_comp_id,
            target_comp_id: target_comp_id,
            msg_seq_num: 0
        };
        return session;
    }

    pub fn set_seq_num(&mut self, seq_num: u128) {
        self.msg_seq_num = seq_num;
    }

    pub fn increase_seq_num(&mut self) {
        self.msg_seq_num += 1;
    }
}



#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proper_length_calculation() {
        let sender = String::from("sender");
        let target = String::from("target");
        let mut session: Session = Session::new(sender, target);
        let mut msg = Message::new(&mut session, "0".into());

        // empty
        assert_encode("8=FIX.4.2\x019=0\x0110=198\x01", &msg);
        msg.add(TEST_REQ_ID, "TEST001".into());

        //assert_encode("8=FIX.4.2\x019=5\x0135=0\x0110=161\x01", &msg);
        //assert_eq!(msg.to_string(), "8=FIX.4.2|9=5|35=0|10=161|");
    }

    fn assert_encode(expected: &str, msg: &Message) {
        let encoded: String = msg.encode();
        assert_eq!(encoded, expected);
    }

    fn assert_encode_decode(msg: &Message, field: Field, expectedValue: FieldValue) {
        let encoded: String = msg.encode();
        //let decodedMsg: Message = Msg::decode(encoded);
        
    }
}