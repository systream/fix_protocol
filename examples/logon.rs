use fix_protocol::msg_types::LOGON;
use fix_protocol::{Auth, Message};
use fix_protocol::tags::{ENCRYP_METHOD, HEART_BT_INT};

fn main() { 
    let sender: String = String::from("SenderId");
    let target: String = String::from("TargetId");
    let auth = Auth::new(sender, target);

    let msq_seq_num: u64 = 0;
    let mut msg = Message::new(LOGON, &auth, msq_seq_num);
    msg.add(ENCRYP_METHOD, 0); // unencrypted
    msg.add(HEART_BT_INT, 10); // 10 sec heartbear time
    
    let encoded = msg.encode();
    println!("msg1: {}", encoded);
    let decoded_msg = Message::decode(&encoded).unwrap();
    match decoded_msg.get_message_type() {
        LOGON => println!("decoded message is a logon message"),
        _ => println!("decoded message is not a logon message")
    }
}