pub mod tags;
pub mod msg_types;
use std::borrow::Cow;
use std::fmt;
use std::fmt::Write;
use std::sync::Arc;
use crate::msg_types::*;
use crate::tags::*;
use crate::field::*;
use chrono::{DateTime, Utc};
pub use field::{Field, FieldValue};
pub mod field;
use std::collections::HashMap;

const MSG_EXTRA_SIZE: usize = 32; // number of extra bytes of the msg_len
const CHECKSUM_LEN: usize = 7; // the checksum tag length


pub enum FixVersion {
    Fix42,
    Fix44
}

struct InnerAuth {
    sender_comp_id: String,
    target_comp_id: String,
}

#[derive(Clone)]
pub struct Auth {
    inner: Arc<InnerAuth>
}


impl Auth {
    pub fn new(sender_comp_id: String, target_comp_id: String) -> Self {
        Self { inner: Arc::new(InnerAuth{ sender_comp_id, target_comp_id })}
    }

    pub fn sender(&self) -> &str {
        &self.inner.sender_comp_id
    }

    pub fn target(&self) -> &str {
        &self.inner.target_comp_id
    }
}

pub struct Message {
    msg_type: Cow<'static, str>,
    auth: Auth,
    pub msg_seq_num: u64,
    body: Vec<Field>,
    pub send_time: Option<DateTime<Utc>>
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    MalformedField(String),
    InvalidTag(String),
    InvalidValue { tag: u32, value: String },
    MissingTag(u32),
    InvalidChecksum { expected: u8, actual: u8 },
    InvalidBodyLength { expected: usize, actual: usize },
}

impl Message {
    pub fn new(msg_type: impl Into<Cow<'static, str>>, auth: &Auth, msg_seq_num: u64) -> Self {
        Self { 
            msg_type: msg_type.into(),
            auth: auth.clone(),
            msg_seq_num,
            body: Vec::new(),
            send_time: Option::None
        }
    }

    pub fn push(&mut self, field: Field) {
        self.body.push(field);
    }

    pub fn add(&mut self, tag: u32, value: impl Into<FieldValue>) {
        self.push(Field::new(tag, value));
    }

    pub fn set_send_time(&mut self, send_time: DateTime<Utc>) {
        self.send_time = Option::Some(send_time);
    }

    pub fn decode(raw: &str) -> Result<Message, DecodeError> {

        // first part should be the version
        // than the length there should be a length check,
        // if the message is not long enought than stop with error
        // @todo version checj
        let (_version_tag, _version_value, rest) = Self::parse_next(raw);
        // @todo msg tag check
        let (_msg_len_tag, msg_len_str, rest) = Self::parse_next(rest);

        let msg_len: usize = msg_len_str.parse().unwrap();

        let expected_msg_len: usize = rest.len() - CHECKSUM_LEN;

        if msg_len != expected_msg_len {
            return Result::Err(DecodeError::InvalidBodyLength { expected: expected_msg_len - MSG_EXTRA_SIZE, actual: msg_len });
        }

        let (_msg_type_tag, msg_type, rest) = Self::parse_next(rest);

        let mut body: Vec<Field> = Vec::new();
        let mut special_fields: HashMap<u32, String> = HashMap::new();
        Self::parse_into(rest, &mut body, &mut special_fields);

        // validate checksum
        let checksum_field: Field = body.pop().unwrap();
        if checksum_field.tag == CHECK_SUM {
            let checksum_field_value = match checksum_field.value {
                FieldValue::Text(s) => s,
                FieldValue::Number(_) => return Result::Err(DecodeError::InvalidValue { tag: CHECK_SUM, value: String::from("number!?")}),
            }.parse::<u8>().unwrap();
            let raw_len = raw.len() - CHECKSUM_LEN;
            let checksum: u8 = Self::calculate_checksum(&raw[0..raw_len]);
            if checksum != checksum_field_value {
                return Result::Err(DecodeError::InvalidChecksum { expected: checksum, actual: checksum_field_value });
            }
        } else {
            return Result::Err(DecodeError::MissingTag(CHECK_SUM));
        }
    
        let sender_comp_id = special_fields.get(&SENDER_COMP_ID).unwrap().clone();
        let target_comp_id = special_fields.get(&TARGET_COMP_ID).unwrap().clone();

        let auth: Auth = Auth::new(sender_comp_id, target_comp_id);

        let msg_type = match msg_type {
            HEARTBEAT => Cow::Borrowed(HEARTBEAT),
            LOGON => Cow::Borrowed(LOGON),
            other => Cow::Owned(other.to_string()),
        };

        let message: Message = Message { 
            msg_type,
            auth,
            msg_seq_num: 1, 
            body,
            send_time: Option::None 
        };

        Result::Ok(message)
    }

    fn parse_tag(field: &str) -> (&str, &str) {
        field.split_once('=').unwrap()
    }

    fn parse_next(raw: &str) -> (u32, &str, &str) {
        let (field, rest) = raw.split_once(SEPARATOR).unwrap();
        let (tag, value) = Self::parse_tag(field);
        let tag_num: u32 = tag.parse().unwrap();
        (tag_num, value, rest)
    }


    fn parse_into(raw: &str, body: &mut Vec<Field>, special_fields: &mut HashMap<u32, String>) {
        let (tag, value, rest) = Self::parse_next(raw);
        match tag {
            TARGET_COMP_ID | SENDER_COMP_ID => {
                special_fields.insert(tag, value.to_string());
            },
            _ =>  {
                body.push(Field::new(tag, value));
            }
        }
        if !rest.is_empty() {
            Self::parse_into(rest, body, special_fields)
        }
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
    /// let mut msg = Message::new(HEARTBEAT, &auth, seq_num);
    /// msg.add(TEST_REQ_ID, "TEST001");
    /// let wire_msg = msg.encode();
    /// ```
    pub fn encode(&self) -> String {
        let mut message: String = String::with_capacity(128);

        Self::add_tag(&mut message, MSG_TYPE, &self.msg_type);

        // auth
        Self::add_tag(&mut message, SENDER_COMP_ID, &self.auth.inner.sender_comp_id);
        Self::add_tag(&mut message, TARGET_COMP_ID, &self.auth.inner.target_comp_id);

        // seq num
        Self::add_tag(&mut message, MSG_SEQ_NUM, self.msg_seq_num);

        // current time
        let current_time = self.get_current_time();
        Self::add_tag(&mut message, SENDING_TIME, current_time);

        for i in &self.body {
            Self::add_tag(&mut message, i.tag, &i.value);
        }

        let size: usize = message.len();
        let mut full_message: String = String::with_capacity(size + MSG_EXTRA_SIZE);

        Self::add_tag(&mut full_message, BEGIN_STRING, "FIX.4.2");
        Self::add_tag(&mut full_message, BODY_LENGTH, size);

        full_message.push_str(&message);

        let checksum: u8 = Self::calculate_checksum(&full_message);
        let _ = write!(full_message, "{}={:03}{}", CHECK_SUM, checksum, SEPARATOR);
        full_message
    }

    fn calculate_checksum(msg: &str) -> u8 {
        let mut checksum: u8 = 0;
        for byte in msg.as_bytes() {
            checksum = checksum.wrapping_add(*byte);
        }
        checksum
    }

    fn add_tag(message: &mut String, field: u32, value: impl fmt::Display) {
        let _ = write!(message, "{}={}{}", field, value, SEPARATOR);
    }

    fn get_current_time(&self) -> impl fmt::Display {
        let time = self.send_time.unwrap_or_else(Utc::now);
        time.format("%Y%m%d-%H:%M:%S%.3f").to_string()
    }

    pub fn get_message_type(&self) -> &str {
        &self.msg_type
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
    fn deode_test_happy() {
                      //"8=FIX.4.2|9=55|35=0|49=sender|56=target|34=0|52=20270101-01:01:01.000|10=187|";
        let msg = "8=FIX.4.2\u{1}9=55\u{1}35=0\u{1}49=sender\u{1}56=target\u{1}34=0\u{1}52=20270101-01:01:01.000\u{1}10=187\u{1}";
        let m = Message::decode(msg).unwrap();
        println!("msg: {0}", m);
        assert!(m.msg_seq_num == 1);
        assert!(m.get_message_type() == "0");
        assert!(m.auth.sender() == "sender");
        assert!(m.auth.target() == "target");
    }

    #[test]
    fn encode_test() {
        let sender = String::from("sender");
        let target = String::from("target");
        let auth: Auth = Auth::new(sender, target);
        let seq_number: u64 = 0;
        let mut msg = Message::new(HEARTBEAT, &auth, seq_number);

    
        let send_time: DateTime<Utc> = chrono::NaiveDateTime::parse_from_str("20270101-01:01:01.000","%Y%m%d-%H:%M:%S%.3f",).unwrap().and_utc();
        msg.set_send_time(send_time);

        // empty
        assert_encode("8=FIX.4.2\u{1}9=55\u{1}35=0\u{1}49=sender\u{1}56=target\u{1}34=0\u{1}52=20270101-01:01:01.000\u{1}10=187\u{1}", &msg);
        msg.add(TEST_REQ_ID, "TEST001");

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