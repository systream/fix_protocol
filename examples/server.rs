use tokio::net::{TcpListener, TcpStream};

use fix_protocol::{DecodeError, Message};
use std::time::Instant;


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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buffer: [u8; 4096] = [0u8; 4096];
    let mut acc = String::new();
    let mut messages_received: u64 = 0;
    let start_load = Instant::now();
    let mut expected_msg_num = 1;
    loop {
        let bytes_read = stream.read(&mut buffer).await?;
        if bytes_read == 0 {
            let elapsed = start_load.elapsed();
            let msgs_per_sec = messages_received as f64 / elapsed.as_secs_f64();

            println!("");
            println!("*** Load test completed ***");
            println!("Encoded {} messages in {:?}", messages_received, elapsed);
            println!("Latency:    {:?}/msg", elapsed / messages_received as u32);
            println!("Throughput: {:.0} msg/sec", msgs_per_sec);
            println!("messages received: {messages_received}");
            break; // connection closed
        }

        let received = str::from_utf8(&buffer[..bytes_read]).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        acc.push_str(received);
        //println!("Received: {}", received.replace('\x01', "|"));
        while !acc.is_empty() {
            //stream.write_all(&buffer[..bytes_read])?;
            match Message::decode_next(&acc) {
                Ok((message, mlen)) => {
                    acc.drain(..mlen);
                    //println!("!* Decoded message: {0}", message);
                    //println!("");
                    //print!(".");
                    if expected_msg_num != message.msg_seq_num {
                        println!("Got {0} expected: {1}", message.msg_seq_num, expected_msg_num);
                        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Not expected seq num"));
                    }
                    expected_msg_num = message.msg_seq_num+1;
                    messages_received += 1;
                },
                Err(e) => { 
                    match e {
                         DecodeError::InvalidBodyLength {expected: _, actual: _} => {
                            // need to gather more data from the wire
                            break;
                        },
                         DecodeError::MalformedField(_field) => {
                            //eprintln!("Malformed field {field}");
                            // this could be because of missing data, need to gather more data from the wire
                            break;                        
                        },
                        DecodeError::MissingTag(tag) => {
                            eprintln!("Missing {tag} tag");
                        },
                        DecodeError::InvalidTag(tag) => {
                            eprintln!("Invalid field {tag}");
                        },
                        DecodeError::InvalidValue { tag, value }  => {
                            eprintln!("Invalid value for {tag}: {value}");
                        },
                        DecodeError::InvalidChecksum { expected, actual} => {
                            eprintln!("Invalid checksum! Expected {expected}, got {actual}");
                            // we terminate the connection
                            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid checksum"));
                        }
                         
                    }
                    break
                }
            };   
        }
    }
    Ok(())
}
