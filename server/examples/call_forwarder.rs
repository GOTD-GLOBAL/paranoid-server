//! The media forwarder of group calls alone, for the load test
//! (`scripts/check-call-load.py`): no database and no sessions.
//!
//! Usage: `call_forwarder ADDRESS RELAY_IP`. Each line of standard input is
//! a JSON object with `call`, `name` and `offer`; the answer is one line of
//! standard output with `answer`, or with `error`.
use paranoid_server::call_media::Forwarder;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

fn main() {
    let mut arguments = std::env::args().skip(1);
    let address = arguments.next().and_then(|a| a.parse().ok());
    let relay = arguments.next().and_then(|a| a.parse().ok());
    let (Some(address), Some(relay)) = (address, relay) else {
        eprintln!("usage: call_forwarder ADDRESS RELAY_IP");
        std::process::exit(2);
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let forwarder = runtime
        .block_on(Forwarder::start(address, &[relay]))
        .unwrap();
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let text = |name: &str| request[name].as_str().unwrap_or_default().to_owned();
        let joined = runtime.block_on(forwarder.join(&text("call"), &text("name"), &text("offer")));
        let answer = match joined {
            Ok(joined) => json!({"answer": joined.answer}),
            Err(error) => json!({"error": format!("{error:?}")}),
        };
        writeln!(out, "{answer}").unwrap();
        out.flush().unwrap();
    }
}
