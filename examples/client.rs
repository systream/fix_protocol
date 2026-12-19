use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use rand::RngExt;
use fix_protocol::{Message, Auth, Field};
use fix_protocol::msg_types::*;

use rand::distr::{Alphanumeric, SampleString};


#[tokio::main]
async fn main() -> std::io::Result<()> { 
    let mut threads = Vec::new();
    for _ in 0..1000 {
        threads.push(
            tokio::spawn(async move {
                let mut stream = TcpStream::connect("127.0.0.1:9878").unwrap();
                // Prevents hanging forever if the server doesn't reply yet
                stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

                println!("Connected to FIX server!");

                let auth = fix_protocol::Auth::new("SenderId".to_string(), "TargetId".to_string());
                let seq_num: u64 = 0;

                for i in 1..=5000 {
                    let msg = generate_msg(auth.clone(), seq_num + i);
                    send_msg(&mut stream, &msg).unwrap();
                }
            })
        );
    }
    for t in threads {
        t.await.unwrap();
    }
    Ok(())
}

fn generate_msg(auth: Auth, seq_num: u64) -> Message {
    let mut rng:rand::prelude::ThreadRng = rand::rng();
    let mut msg = Message::new(LOGON, &auth, seq_num);
    for _ in 0..200 {
        add_rand_msg(&mut msg, &mut rng);
    }
    msg
}

fn add_rand_msg(msg: &mut Message, rng: &mut rand::prelude::ThreadRng) {
    let field: u32 = rng.random_range(1..=3);
    let s: String = Alphanumeric.sample_string(rng, 12);

    msg.push(Field::new(field, s));
}

fn send_msg(stream: &mut TcpStream, msg: &Message) -> std::io::Result<()> {
    let encoded = msg.encode();
    stream.write_all(encoded.as_bytes())?;
    //println!("Sent message: {}", encoded);
    //print!(".");
    Ok(())
}
