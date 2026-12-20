use std::fmt::Write as _;

use fix_protocol::Auth;
use fix_protocol::fix44::{
    CL_ORD_ID, CURRENCY, ENCRYPT_METHOD, EncryptMethod, HEART_BT_INT, Logon, NewOrderSingle,
    ORD_TYPE, ORDER_QTY, OrdType, PRICE, RESET_SEQ_NUM_FLAG, SECURITY_EXCHANGE, SIDE, SYMBOL,
    Side, TEXT, TRANSACT_TIME,
};
use rand::distr::{Alphanumeric, SampleString};
use rand::rngs::SmallRng;
use rand::{Rng, RngExt, SeedableRng};
use time::OffsetDateTime;
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::net::TcpStream;

const SYMBOLS: &[&str] = &["AAPL", "MSFT", "GOOG", "AMZN", "NVDA", "META", "TSLA"];
const CURRENCIES: &[&str] = &["USD", "EUR", "GBP"];
const EXCHANGES: &[&str] = &["XNAS", "XNYS", "BATS", "ARCA"];

#[derive(Default)]
struct OrderScratch {
    cl_ord_id: String,
    price: String,
    note: String,
    wire: Vec<u8>,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut tasks = Vec::new();
    for _ in 0..100 {
        tasks.push(tokio::spawn(async move {
            let stream = TcpStream::connect("127.0.0.1:9878").await?;
            let mut writer = BufWriter::with_capacity(64 * 1024, stream);
            let auth = Auth::new("SenderId".to_string(), "TargetId".to_string());
            let mut scratch = OrderScratch {
                cl_ord_id: String::with_capacity(32),
                price: String::with_capacity(16),
                note: String::with_capacity(32),
                wire: Vec::with_capacity(512),
            };

            Logon::new()
                .with(ENCRYPT_METHOD, EncryptMethod::None)
                .with(HEART_BT_INT, 30)
                .with(RESET_SEQ_NUM_FLAG, true)
                .encode_into_bytes(&auth, 1, &mut scratch.wire);
            writer.write_all(&scratch.wire).await?;

            let mut rng = SmallRng::from_rng(&mut rand::rng());
            for seq_num in 2..=50_000 {
                encode_order(&auth, seq_num, &mut rng, &mut scratch);
                writer.write_all(&scratch.wire).await?;
            }
            writer.flush().await?;
            writer.shutdown().await?;
            Ok::<(), std::io::Error>(())
        }));
    }
    for task in tasks {
        task.await.unwrap()?;
    }
    Ok(())
}

fn encode_order(auth: &Auth, seq_num: u64, rng: &mut impl Rng, scratch: &mut OrderScratch) {
    scratch.cl_ord_id.clear();
    let _ = write!(&mut scratch.cl_ord_id, "ORD-{seq_num}-");
    Alphanumeric.append_string(rng, &mut scratch.cl_ord_id, 8);

    let symbol = SYMBOLS[rng.random_range(0..SYMBOLS.len())];
    let side = if rng.random_bool(0.5) {
        Side::Buy
    } else {
        Side::Sell
    };
    let qty: u32 = rng.random_range(1..=10_000);
    let dollars: u32 = rng.random_range(10..=1_000);
    let cents: u32 = rng.random_range(0..100);

    scratch.price.clear();
    let _ = write!(&mut scratch.price, "{dollars}.{cents:02}");

    let currency = CURRENCIES[rng.random_range(0..CURRENCIES.len())];
    let exchange = EXCHANGES[rng.random_range(0..EXCHANGES.len())];

    scratch.note.clear();
    Alphanumeric.append_string(rng, &mut scratch.note, 32);

    NewOrderSingle::new()
        .with(CL_ORD_ID, &scratch.cl_ord_id)
        .with(SIDE, side)
        .with(TRANSACT_TIME, OffsetDateTime::now_utc())
        .with(ORD_TYPE, OrdType::Limit)
        .with(SYMBOL, symbol)
        .with(ORDER_QTY, qty)
        .with(PRICE, scratch.price.as_str())
        .with(CURRENCY, currency)
        .with(SECURITY_EXCHANGE, exchange)
        .with(TEXT, &scratch.note)
        .encode_into_bytes(auth, seq_num, &mut scratch.wire);
}
