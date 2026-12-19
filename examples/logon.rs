use fix_protocol::fix44::*;
use fix_protocol::msg_types::LOGON;
use fix_protocol::{Auth, Message};

fn main() {
    let sender = String::from("SenderId");
    let target = String::from("TargetId");
    let auth = Auth::new(sender, target);

    let msg_seq_num: u64 = 0;

    let msg = Logon::new()
        .with(HEART_BT_INT, 10)
        .with(ENCRYPT_METHOD, EncryptMethod::None)
        .into_message(&auth, msg_seq_num);

    let encoded = msg.encode();
    println!("msg1: {}", encoded);
    let decoded_msg = Message::decode(&encoded).unwrap();
    match decoded_msg.get_message_type() {
        LOGON => println!("decoded message is a logon message"),
        _ => println!("decoded message is not a logon message"),
    }
}
