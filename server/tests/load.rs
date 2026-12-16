//! How many people a host serves: the release server binary behind real TLS
//! and its socket limiter, and `PARANOID_LOAD_PEOPLE` simulated phones. Each
//! phone opens a signed session, holds a long poll, renews nothing else and
//! sends a message to another phone every `PARANOID_LOAD_INTERVAL` seconds
//! on average, for `PARANOID_LOAD_SECONDS`. The test prints one JSON line:
//! refusals by code, delivery and acceptance times, and the processor time
//! and memory of the server process.
//!
//! Ignored in the suites: it measures, it asserts only that people were
//! served. Run it through `scripts/check-load.py`.
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::{digest, transcript, Identity};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
mod common;

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn sign(i: &Identity, domain: &str, value: &Value, names: &[&str], suffix: &[&str]) -> String {
    let values: Vec<String> = names
        .iter()
        .map(|n| {
            value[n]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value[n].to_string())
        })
        .collect();
    let mut fields = vec![domain];
    fields.extend(values.iter().map(String::as_str));
    fields.extend_from_slice(suffix);
    vodozemac::Ed25519SecretKey::from_base64(&i.auth_secret)
        .unwrap()
        .sign(&transcript(&fields))
        .to_base64()
}

const SESSION_FIELDS: [&str; 8] = [
    "id",
    "epoch",
    "expires",
    "realm",
    "pin",
    "account",
    "device",
    "credential",
];

#[derive(Default)]
struct Tally {
    refusals: Mutex<BTreeMap<String, u64>>,
    delivery_ms: Mutex<Vec<u64>>,
    accept_ms: Mutex<Vec<u64>>,
    sent: AtomicU64,
    sessions: AtomicU64,
    /// Phones that never got a session before the end of the run.
    unserved: AtomicU64,
}
impl Tally {
    fn refuse(&self, what: &str, code: String) {
        *self
            .refusals
            .lock()
            .unwrap()
            .entry(format!("{what}:{code}"))
            .or_default() += 1;
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// The answer's JSON, or the refusal's `status code`.
async fn answer(response: reqwest::Result<reqwest::Response>) -> Result<Value, String> {
    let response = response.map_err(|error| {
        if error.is_timeout() {
            "timeout".to_owned()
        } else if error.is_connect() {
            "connect".to_owned()
        } else {
            "network".to_owned()
        }
    })?;
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if status == 200 {
        Ok(body)
    } else {
        Err(format!(
            "{status} {}",
            body["error"].as_str().unwrap_or_default()
        ))
    }
}

struct Phone {
    http: reqwest::Client,
    url: String,
    identity: Identity,
}
impl Phone {
    /// A signed session, asked until the server gives one or `until`
    /// passes (`None`).
    async fn session(&self, tally: &Tally, until: Instant) -> Option<Value> {
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            let request = json!({"credential":self.identity.credential.fingerprint(),
                "account":self.identity.credential.account,"device":self.identity.credential.device,
                "purpose":"session","method":"POST","path":"/v2/session","body":digest(b"{}")});
            let challenge = answer(
                self.http
                    .post(format!("{}/v2/auth/challenge", self.url))
                    .timeout(left)
                    .json(&request)
                    .send()
                    .await,
            )
            .await;
            let opened = match challenge {
                Ok(ch) => {
                    let mut names = vec!["id", "nonce"];
                    names.extend_from_slice(&SESSION_FIELDS[1..]);
                    names.extend_from_slice(&["purpose", "method", "path", "body"]);
                    let signature = sign(&self.identity, "paranoid-proof-v2", &ch, &names, &[]);
                    answer(
                        self.http
                            .post(format!("{}/v2/session", self.url))
                            .timeout(
                                until
                                    .saturating_duration_since(Instant::now())
                                    .max(Duration::from_millis(1)),
                            )
                            .header(
                                "Authorization",
                                format!("ParanoidV2 {}.{signature}", ch["id"].as_str().unwrap()),
                            )
                            .body("{}")
                            .send()
                            .await,
                    )
                    .await
                }
                Err(refused) => Err(refused),
            };
            match opened {
                Ok(session) => {
                    tally.sessions.fetch_add(1, Ordering::SeqCst);
                    return Some(session);
                }
                Err(code) => {
                    tally.refuse("session", code);
                    let pause = Duration::from_millis(1000 + now_ms() % 1000);
                    tokio::time::sleep(pause.min(until.saturating_duration_since(Instant::now())))
                        .await;
                }
            }
        }
    }

    async fn signed(
        &self,
        session: &Value,
        method: &str,
        path: &str,
        body: &str,
        patience: Duration,
    ) -> Result<Value, String> {
        let nonce = uuid::Uuid::new_v4().to_string();
        let signature = sign(
            &self.identity,
            "paranoid-session-request-v1",
            session,
            &SESSION_FIELDS,
            &[&nonce, method, path, &digest(body.as_bytes())],
        );
        answer(
            self.http
                .request(method.parse().unwrap(), format!("{}{path}", self.url))
                .header(
                    "Authorization",
                    format!(
                        "ParanoidSessionV2 {}.{nonce}.{signature}",
                        session["id"].as_str().unwrap()
                    ),
                )
                .timeout(patience)
                .body(body.to_owned())
                .send()
                .await,
        )
        .await
    }
}

/// Processor seconds (user and system) and resident memory in MiB of `pid`.
fn usage(pid: u32) -> (f64, f64) {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .map(|(_, rest)| rest.split_whitespace().collect())
        .unwrap_or_default();
    let ticks: f64 = [11, 12]
        .iter()
        .map(|&at| {
            fields
                .get(at)
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(0.0)
        })
        .sum();
    let pages: f64 = fields.get(21).and_then(|v| v.parse().ok()).unwrap_or(0.0);
    (ticks / 100.0, pages * 4096.0 / 1048576.0)
}

/// Parent process of `pid`.
fn parent(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// Processor seconds of this test's PostgreSQL cluster only: its postmaster,
/// with the time of the children it already reaped, and its live children.
/// Other clusters on the host do not count.
fn postgres_seconds(postmaster: u32) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{postmaster}/stat")).unwrap_or_default();
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .map(|(_, rest)| rest.split_whitespace().collect())
        .unwrap_or_default();
    // utime, stime, cutime, cstime.
    let mut total: f64 = [11, 12, 13, 14]
        .iter()
        .filter_map(|&at| fields.get(at).and_then(|v| v.parse::<f64>().ok()))
        .sum::<f64>()
        / 100.0;
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if parent(pid) == Some(postmaster) {
            total += usage(pid).0;
        }
    }
    total
}

fn percentile(sorted: &[u64], percent: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[(sorted.len() * percent / 100).min(sorted.len() - 1)]
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement, run through scripts/check-load.py"]
async fn people_a_host_serves() {
    let people = setting("PARANOID_LOAD_PEOPLE", 100) as usize;
    let seconds = setting("PARANOID_LOAD_SECONDS", 120);
    let interval = setting("PARANOID_LOAD_INTERVAL", 20);
    let binary = std::env::var("PARANOID_LOAD_SERVER").expect("the release server binary");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let (db, database_url) = common::database("load", &format!("https://{address}")).await;
    let dir = std::env::temp_dir().join(format!("paranoid-load-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    assert!(Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1"
        ])
        .args(["-nodes", "-days", "1", "-subj", "/CN=localhost"])
        .args(["-addext", "subjectAltName=IP:127.0.0.1", "-keyout"])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .unwrap()
        .status
        .success());
    let pin = String::from_utf8(
        Command::new("python3")
            .args(["-c", "import sys,hashlib;from cryptography import x509;from cryptography.hazmat.primitives import serialization;p=x509.load_pem_x509_certificate(open(sys.argv[1],'rb').read()).public_key();print(hashlib.sha256(p.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest())"])
            .arg(&cert)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    sqlx::query("UPDATE ss_meta SET realm=$1,pin=$2")
        .bind(format!("https://{address}"))
        .bind(&pin)
        .execute(&db)
        .await
        .unwrap();
    let mut identities = Vec::new();
    for _ in 0..people {
        let identity =
            Identity::create(&format!("https://{address}"), &pin, "curve", "prekey").unwrap();
        common::seed(&db, &identity).await;
        identities.push(identity);
    }

    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    // The server may be confined to some processors (`taskset`), as a small
    // host confines it.
    let mut command = match std::env::var("PARANOID_LOAD_SERVER_CPUS") {
        Ok(cpus) => {
            let mut command = Command::new("taskset");
            command.args(["-c", &cpus]).arg(&binary);
            command
        }
        Err(_) => Command::new(&binary),
    };
    // A number of people named for the run (`PARANOID_PEOPLE`) reaches the
    // server.
    let named = std::env::var("PARANOID_PEOPLE").ok();
    let child = Child(
        command
            .env_clear()
            .envs(named.iter().map(|people| ("PARANOID_PEOPLE", people)))
            .env("PARANOID_MODE", "identity-v3-local")
            .env("PARANOID_BIND", address.to_string())
            .env("PARANOID_DATABASE_URL", &database_url)
            .env("PARANOID_TLS_CERT", &cert)
            .env("PARANOID_TLS_KEY", &key)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut child = child;
    // What the running server takes itself for is what it says when it
    // starts, on the processors it is confined to: its `capacity:` line is
    // recorded with the load offered to it. Everything it says is passed on.
    let (said, capacity_line) = std::sync::mpsc::channel::<String>();
    let output = child.0.stderr.take().unwrap();
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(output)
            .lines()
            .map_while(Result::ok)
        {
            eprintln!("{line}");
            if let Some(capacity) = line.strip_prefix("capacity: ") {
                let _ = said.send(capacity.to_owned());
            }
        }
    });
    // The phones do not check the throwaway certificate: the handshake
    // costs the server the same.
    // The phones come from different loopback addresses, 200 from each, as
    // people come from different networks: the server limits the sockets of
    // one address.
    let client_from = |index: usize| {
        reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .local_address(std::net::IpAddr::from([127, 0, 1 + (index / 200) as u8, 1]))
            .http1_only()
            .pool_max_idle_per_host(2)
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap()
    };
    let client = || client_from(0);
    let url = format!("https://{address}");
    let probe = client();
    let mut ready = false;
    for _ in 0..100 {
        if probe
            .get(format!("{url}/health"))
            .send()
            .await
            .is_ok_and(|r| r.status() == 200)
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "the server answers /health");
    let taken = capacity_line
        .recv_timeout(Duration::from_secs(5))
        .expect("the server says its capacity when it starts");
    // The postmaster of this test's cluster: the parent of a backend.
    let backend: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&db)
        .await
        .unwrap();
    let postmaster = parent(backend as u32).expect("the cluster's postmaster");
    let pid = child.0.id();
    // Under `taskset` the child is taskset itself until it execs the server:
    // by the time /health answers it is the server.
    let (cpu_before, _) = usage(pid);
    let postgres_before = postgres_seconds(postmaster);

    let tally = Arc::new(Tally::default());
    let accounts: Arc<Vec<String>> = Arc::new(
        identities
            .iter()
            .map(|i| i.credential.account.clone())
            .collect(),
    );
    let began = Instant::now();
    let until = began + Duration::from_secs(seconds);
    let mut phones = Vec::new();
    for (index, identity) in identities.into_iter().enumerate() {
        let phone = Arc::new(Phone {
            http: client_from(index),
            url: url.clone(),
            identity,
        });
        let (tally, accounts) = (tally.clone(), accounts.clone());
        phones.push(tokio::spawn(async move {
            // Everyone arrives within the first ten seconds, as after a
            // restart of the server.
            tokio::time::sleep(Duration::from_millis((index as u64 * 7919) % 10_000)).await;
            let Some(session) = phone.session(&tally, until).await else {
                tally.unserved.fetch_add(1, Ordering::SeqCst);
                return;
            };
            let session = Arc::new(tokio::sync::RwLock::new(session));
            let receiver = {
                let (phone, tally, session) = (phone.clone(), tally.clone(), session.clone());
                tokio::spawn(async move {
                    let mut cursor = 0i64;
                    let mut waiting = false;
                    while Instant::now() < until {
                        let path = format!(
                            "/v2/{}?after={cursor}&limit=20",
                            if waiting { "events" } else { "messages" }
                        );
                        let current = session.read().await.clone();
                        match phone
                            .signed(&current, "GET", &path, "", Duration::from_secs(30))
                            .await
                        {
                            Ok(page) => {
                                let arrived = now_ms();
                                for message in page["messages"].as_array().into_iter().flatten() {
                                    let sent = message["ciphertext"]
                                        .as_str()
                                        .and_then(|c| STANDARD.decode(c).ok())
                                        .and_then(|b| String::from_utf8(b).ok())
                                        .and_then(|t| t.trim().parse::<u64>().ok())
                                        .unwrap_or(arrived);
                                    tally
                                        .delivery_ms
                                        .lock()
                                        .unwrap()
                                        .push(arrived.saturating_sub(sent));
                                }
                                cursor = page["cursor"].as_i64().unwrap_or(cursor);
                                waiting = true;
                            }
                            Err(code) => {
                                tally.refuse(if waiting { "wait" } else { "fetch" }, code.clone());
                                if code.starts_with("401") {
                                    match phone.session(&tally, until).await {
                                        Some(renewed) => *session.write().await = renewed,
                                        None => break,
                                    }
                                }
                                waiting = false;
                                tokio::time::sleep(Duration::from_millis(1000)).await;
                            }
                        }
                    }
                })
            };
            // A text every `interval` seconds on average, to someone else.
            let mut turn = index as u64;
            while Instant::now() < until {
                turn = turn
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let pause = (turn >> 33) % (2 * interval * 1000).max(1);
                tokio::time::sleep(Duration::from_millis(pause)).await;
                if Instant::now() >= until {
                    break;
                }
                let peer = &accounts[((turn >> 20) as usize + index + 1) % accounts.len()];
                if *peer == phone.identity.credential.account {
                    continue;
                }
                // The text carries its sending time, padded like a short message.
                let text = format!("{:<120}", now_ms());
                let body = json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":peer,
                    "ciphertext":STANDARD.encode(text)})
                .to_string();
                let started = Instant::now();
                let current = session.read().await.clone();
                match phone
                    .signed(
                        &current,
                        "POST",
                        "/v2/messages",
                        &body,
                        Duration::from_secs(15),
                    )
                    .await
                {
                    Ok(_) => {
                        tally.sent.fetch_add(1, Ordering::SeqCst);
                        tally
                            .accept_ms
                            .lock()
                            .unwrap()
                            .push(started.elapsed().as_millis() as u64);
                    }
                    Err(code) => tally.refuse("send", code),
                }
            }
            receiver.await.expect("the phone's receiver");
        }));
    }
    let mut memory_peak = 0f64;
    while Instant::now() < until {
        tokio::time::sleep(Duration::from_secs(1)).await;
        memory_peak = memory_peak.max(usage(pid).1);
    }
    // The load ends here: the processor time is taken now, before the
    // phones' last requests drain.
    let elapsed = began.elapsed().as_secs_f64();
    let (cpu_after, memory) = usage(pid);
    let postgres_after = postgres_seconds(postmaster);
    let draining = Instant::now();
    let mut failed = 0;
    for phone in phones {
        if phone.await.is_err() {
            failed += 1;
        }
    }
    let drain = draining.elapsed().as_secs_f64();
    let unserved = tally.unserved.load(Ordering::SeqCst);
    let mut delivery = tally.delivery_ms.lock().unwrap().clone();
    let mut accept = tally.accept_ms.lock().unwrap().clone();
    delivery.sort_unstable();
    accept.sort_unstable();
    let sent = tally.sent.load(Ordering::SeqCst);
    println!(
        "LOAD {}",
        json!({
            "people": people,
            "server_capacity": taken,
            "seconds": seconds,
            "interval": interval,
            "phones_completed": people as u64 - failed - unserved,
            "phones_failed": failed,
            "phones_unserved": unserved,
            "drain_seconds": (drain * 10.0).round() / 10.0,
            "sessions_opened": tally.sessions.load(Ordering::SeqCst),
            "sent": sent,
            "delivered": delivery.len(),
            "delivery_ms": {"p50": percentile(&delivery, 50), "p95": percentile(&delivery, 95), "p99": percentile(&delivery, 99), "max": delivery.last().copied().unwrap_or(0)},
            "accept_ms": {"p50": percentile(&accept, 50), "p95": percentile(&accept, 95), "p99": percentile(&accept, 99), "max": accept.last().copied().unwrap_or(0)},
            "refusals": *tally.refusals.lock().unwrap(),
            "server_cpu_percent_of_one_core": ((cpu_after - cpu_before) / elapsed * 100.0).round(),
            "postgres_cpu_percent_of_one_core": ((postgres_after - postgres_before) / elapsed * 100.0).round(),
            "server_memory_mib": memory.max(memory_peak).round(),
        })
    );
    assert_eq!(failed, 0, "every simulated phone ran to the end");
    assert!(sent > 0 && !delivery.is_empty(), "people were served");
    drop(child);
    db.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}
