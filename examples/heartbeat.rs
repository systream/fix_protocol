use fix_protocol::fix42::{Heartbeat, TEST_REQ_ID};
use fix_protocol::msg_types::HEARTBEAT;
use fix_protocol::{Auth, Message};

fn main() {
    let sender = String::from("SenderId");
    let target = String::from("TargetId");
    let auth = Auth::new(sender, target);

    let mut msg_seq_num: u64 = 115;

    let msg = Heartbeat::new()
        .with(TEST_REQ_ID, "abc")
        .into_message(&auth, msg_seq_num);

    println!("msg1: {}", msg.encode());

    msg_seq_num += 1;
    let mut msg2 = Message::with_version(fix_protocol::FixVersion::Fix42, HEARTBEAT, &auth, msg_seq_num);

    msg2.add(fix_protocol::tags::TEST_REQ_ID, "DEF");
    println!("msg2: {}", msg2.encode());

    let encoded = msg2.encode();
    let _ = Message::decode(&encoded);
}
