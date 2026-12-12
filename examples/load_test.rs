use std::hint::black_box;
use std::time::Instant;

use fix_protocol::msg_types::HEARTBEAT;
use fix_protocol::{Auth, Field, Message};
use rand::RngExt;
use rand::distr::{Alphanumeric, SampleString};

use std::sync::mpsc;

// run N of threads which generates messages, and measue it. 

fn main() {
    let pool_size = 1_000_000;
    let num_threads = cpu_core();
    //let num_threads: usize = 4;
    let start_load = Instant::now();
    load2(num_threads, pool_size);
    let elapsed = start_load.elapsed();
    let msgs_per_sec = pool_size as f64 / elapsed.as_secs_f64();

    println!("Encoded {} messages in {:?}", pool_size, elapsed);
    println!("Latency:    {:?}/msg", elapsed / pool_size as u32);
    println!("Throughput: {:.0} msg/sec", msgs_per_sec);
}

fn gen_message_fields(msg: &mut Message, rng: &mut rand::prelude::ThreadRng) {
    let number_of_fields = rng.random_range(1..30);

    for _ in 1..number_of_fields {
        add_rand_msg(msg, rng);
    }

    let qty: u32 = rng.random_range(1..=10_000);
    let side: u32 = rng.random_range(1..=2);

    msg.push(Field::new(54, side));
    msg.push(Field::new(38, qty));
}

fn add_rand_msg(msg: &mut Message, rng: &mut rand::prelude::ThreadRng) {
    let field: u32 = rng.random_range(1..=1000);
    let s: String = Alphanumeric.sample_string(rng, 12);

    msg.push(Field::new(field, s));
}

fn cpu_core() -> usize {
    let num_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    return num_threads;
}

fn load2(threads: usize, n: usize) {
    let chunk_size = n.div_ceil(threads);
    println!("starting {threads} threads to load {chunk_size} data");
    let (tx , rx) = mpsc::channel();
    println!("Channels started");
    for thread_idx in 0..threads {
        println!("{thread_idx} has started");
        let tx_thread: mpsc::Sender<String> = tx.clone();
        std::thread::spawn(move || {
            println!("{thread_idx} has started working");
            let mut rng:rand::prelude::ThreadRng = rand::rng();
            let start = thread_idx * chunk_size;
            let end = start + chunk_size;
            println!("{thread_idx} should do the {start} to {end}");
            let sender: String = String::from("SenderId");
            let target: String = String::from("target");
            let auth = Auth::new(sender, target);
            let mut seq_num: u64 = start as u64;
            for _seq in start..end {
                let mut msg: Message = Message::new(HEARTBEAT.into(), &auth, seq_num);
                gen_message_fields(&mut msg, &mut rng);
                //println!("message {seq} generated in {thread_idx}");
                let wire_msg = msg.encode();
                seq_num += 1;
                tx_thread.send(wire_msg).unwrap();
            }
        });
    }
    drop(tx);

    println!("string to receive messages");
    //let mut messages: Vec<String> = Vec::with_capacity(n);
    for receiver in rx {
        //println!("message {receiver} received");
        let decoded_msg = Message::decode(&receiver.as_str()).unwrap();
        black_box(receiver);
        black_box(decoded_msg);
        //messages.push(receiver);
    }
}