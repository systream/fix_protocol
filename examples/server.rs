use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use fix_protocol::{DecodeError, DecodeScratch, FastValidator, ValidationError};

const MAX_FRAME_BYTES: usize = 64 * 1024;
const SOH: u8 = 0x01;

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
    let mut buffer = [0u8; 4096];
    let mut acc: Vec<u8> = Vec::with_capacity(8192);
    let mut messages_received: u64 = 0;
    let start_load = Instant::now();
    let mut expected_msg_num: u64 = 1;

    loop {
        let bytes_read = stream.read(&mut buffer).await?;
        if bytes_read == 0 {
            if !acc.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed mid-frame",
                ));
            }
            let elapsed = start_load.elapsed();

            println!();
            println!("*** Load test completed ***");
            if messages_received > 0 {
                let msgs_per_sec = messages_received as f64 / elapsed.as_secs_f64();
                let avg_latency = Duration::from_secs_f64(
                    elapsed.as_secs_f64() / messages_received as f64,
                );
                println!("Validated {} messages in {:?}", messages_received, elapsed);
                println!("Latency:    {:?}/msg", avg_latency);
                println!("Throughput: {:.0} msg/sec", msgs_per_sec);
            }
            println!("messages received: {messages_received}");
            break;
        }

        if acc.len().saturating_add(bytes_read) > MAX_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "FIX frame exceeds maximum allowed buffer size",
            ));
        }
        acc.extend_from_slice(&buffer[..bytes_read]);

        let mut offset = 0usize;
        while offset < acc.len() {
            let slice = &acc[offset..];
            let valid_str = match std::str::from_utf8(slice) {
                Ok(s) => s,
                Err(e) if e.error_len().is_none() => {
                    // Multi-byte UTF-8 character split across TCP reads; try decoding any complete
                    // message preceding the trailing incomplete bytes, or wait for more bytes.
                    let prefix = &slice[..e.valid_up_to()];
                    if prefix.is_empty() {
                        break;
                    }
                    std::str::from_utf8(prefix).expect("valid UTF-8 prefix")
                }
                Err(e) => {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e));
                }
            };

            match validator.decode_next_ref(valid_str, &mut scratch) {
                Ok((message, mlen)) => {
                    let msg_seq_num = message.msg_seq_num();
                    offset += mlen;
                    if expected_msg_num != msg_seq_num {
                        println!("Got {msg_seq_num} expected: {expected_msg_num}");
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "Not expected seq num",
                        ));
                    }
                    expected_msg_num = msg_seq_num.checked_add(1).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "MsgSeqNum overflow",
                        )
                    })?;
                    messages_received += 1;
                }
                Err(ValidationError::Decode(DecodeError::InvalidBodyLength { actual, .. }))
                    if actual <= MAX_FRAME_BYTES =>
                {
                    // Partial frame on the wire; wait for more bytes.
                    break;
                }
                Err(ValidationError::Decode(DecodeError::MalformedField(_)))
                    if is_incomplete_frame_header(slice) =>
                {
                    // Still receiving the `8=...<SOH>9=...<SOH>` frame prefix.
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

        if offset > 0 {
            acc.drain(..offset);
        }
    }
    Ok(())
}

/// Returns `true` only when `buf` could still be an incomplete `8=<ver>\x019=<len>\x01` header
/// (fewer than two SOH delimiters and no already-terminated malformed field).
fn is_incomplete_frame_header(buf: &[u8]) -> bool {
    let mut soh_count = 0usize;
    let mut field_start = 0usize;
    for (i, &b) in buf.iter().enumerate() {
        if b == SOH {
            // A terminated field without `=` is permanently malformed, not incomplete.
            if !buf[field_start..i].contains(&b'=') {
                return false;
            }
            soh_count += 1;
            if soh_count >= 2 {
                return false;
            }
            field_start = i + 1;
        }
    }
    true
}
