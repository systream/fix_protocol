use std::time::Instant;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use fix_protocol::{DecodeError, DecodeScratch, FastValidator, ValidationError};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:9878").await?;
    println!("FIX server listening on 127.0.0.1:9878");
    loop {
        let (stream, _addr) = listener.accept().await?;
        tokio::spawn(async move {
            if let Err(e) = handle_client(stream).await {
                eprintln!("client error: {e}");
            }
        });
    }
}

async fn handle_client(mut stream: TcpStream) -> std::io::Result<()> {
    let validator = FastValidator::new();
    let mut scratch = DecodeScratch::with_capacity(64);
    let mut buffer: [u8; 4096] = [0u8; 4096];
    let mut acc = String::new();
    let mut messages_received: u64 = 0;
    let start_load = Instant::now();
    let mut expected_msg_num = 1;
    loop {
        let bytes_read = stream.read(&mut buffer).await?;
        if bytes_read == 0 {
            let elapsed = start_load.elapsed();

            println!("");
            println!("*** Load test completed ***");
            if messages_received > 0 {
                let msgs_per_sec = messages_received as f64 / elapsed.as_secs_f64();
                println!("Validated {} messages in {:?}", messages_received, elapsed);
                println!("Latency:    {:?}/msg", elapsed / messages_received as u32);
                println!("Throughput: {:.0} msg/sec", msgs_per_sec);
            }
            println!("messages received: {messages_received}");
            break; // connection closed
        }

        let received = str::from_utf8(&buffer[..bytes_read])
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        acc.push_str(received);
        //println!("Received: {}", received.replace('\x01', "|"));
        while !acc.is_empty() {
            match validator.decode_next_ref(&acc, &mut scratch) {
                Ok((message, mlen)) => {
                    let msg_seq_num = message.msg_seq_num();
                    acc.drain(..mlen);
                    if expected_msg_num != msg_seq_num {
                        println!("Got {msg_seq_num} expected: {expected_msg_num}");
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "Not expected seq num",
                        ));
                    }
                    expected_msg_num = msg_seq_num + 1;
                    messages_received += 1;
                }
                Err(ValidationError::Decode(
                    DecodeError::InvalidBodyLength { .. } | DecodeError::MalformedField(_),
                )) => {
                    // Partial frame on the wire; wait for more bytes.
                    break;
                }
                Err(e) => {
                    eprintln!("Validation error: {e}");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e.to_string(),
                    ));
                }
            }
        }
    }
    Ok(())
}
