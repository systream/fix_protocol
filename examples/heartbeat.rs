use fix_protocol::msg_types::HEARTBEAT;
use fix_protocol::{Auth, Message};
use fix_protocol::tags::TEST_REQ_ID;
use fix_protocol::fix44::Heartbeat;

fn main() { 
    let sender: String = String::from("SenderId");
    let target: String = String::from("TargetId");
    let auth = Auth::new(sender, target);

    let mut msq_seq_num: u64 = 0;

    let msg = Heartbeat::new()
                        .with_test_req_id("abc")
                        .into_message(&auth, 1);

    //let mut msg = Message::new(HEARTBEAT, &auth, msq_seq_num);
    println!("msg1: {}", msg.encode());
    msq_seq_num += 1;
    println!("msg2: {}", msg.encode());

    msq_seq_num += 1;
    let mut msg2 = Message::new(HEARTBEAT, &auth, msq_seq_num); // logon
    
    msg2.add(TEST_REQ_ID, "DEF");
    println!("msg2: {}", msg2.encode());

    let encoded = msg2.encode();
    let _ = Message::decode(&encoded);
}