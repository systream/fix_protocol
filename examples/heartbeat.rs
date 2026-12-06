use fix_protocol::Message;
use fix_protocol::Session;
use fix_protocol::tags::TEST_REQ_ID;

fn main() { 
    let sender: String = String::from("SenderId");
    let target: String = String::from("target");
    let mut session: Session = Session::new(sender, target);
    session.set_seq_num(18);
    let mut msg = Message::new(&mut session, "A".into()); // logon
    msg.add(TEST_REQ_ID, "abc".into());

    println!("msg1: {}", msg.encode());
    msg.increase_seq_num();
    println!("msg2: {}", msg.encode());

    let mut msg2 = Message::new(&mut session, "B".into()); // logon
    msg2.increase_seq_num();
    msg2.add(TEST_REQ_ID, "DEF".into());
    println!("msg2: {}", msg2.encode());
}