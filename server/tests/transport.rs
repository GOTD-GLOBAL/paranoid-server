//! Transport tests: device proofs, messages, quotas and binding checks.
use paranoid_key_protocol::Identity;
use serde_json::{json, Value};
use sqlx::PgPool;
mod common;
const REALM: &str = "https://127.0.0.2:38443";
async fn database() -> PgPool {
    common::database("transport", REALM).await.0
}
async fn serve(db: &PgPool) -> (String, tokio::task::JoinHandle<()>) {
    common::serve(db, common::app(db, None, None).await).await
}
fn identity() -> Identity {
    Identity::create(REALM, &"a".repeat(64), "curve", "prekey").unwrap()
}
fn sign(i: &Identity, ch: &Value) -> String {
    let names = [
        "id",
        "nonce",
        "epoch",
        "expires",
        "realm",
        "pin",
        "account",
        "device",
        "credential",
        "purpose",
        "method",
        "path",
        "body",
    ];
    let fields: Vec<String> = names
        .iter()
        .map(|n| {
            ch[n]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| ch[n].to_string())
        })
        .collect();
    let mut parts = vec!["paranoid-proof-v2"];
    parts.extend(fields.iter().map(String::as_str));
    let sig = vodozemac::Ed25519SecretKey::from_base64(&i.auth_secret)
        .unwrap()
        .sign(&paranoid_key_protocol::transcript(&parts))
        .to_base64();
    format!("ParanoidV2 {}.{sig}", ch["id"].as_str().unwrap())
}
async fn challenge(
    http: &reqwest::Client,
    url: &str,
    i: &Identity,
    purpose: &str,
    method: &str,
    path: &str,
    body: &str,
) -> reqwest::Response {
    tokio::time::sleep(std::time::Duration::from_millis(550)).await;
    let request = json!({"credential":i.credential.fingerprint(),"account":i.credential.account,"device":i.credential.device,"purpose":purpose,"method":method,"path":path,"body":paranoid_key_protocol::digest(body.as_bytes())});
    http.post(format!("{url}/v2/auth/challenge"))
        .json(&request)
        .send()
        .await
        .unwrap()
}
async fn signed(
    http: &reqwest::Client,
    url: &str,
    i: &Identity,
    purpose: &str,
    method: &str,
    path: &str,
    body: &str,
) -> reqwest::Response {
    let response = challenge(http, url, i, purpose, method, path, body).await;
    assert_eq!(response.status(), 200, "challenge should succeed");
    let ch: Value = response.json().await.unwrap();
    http.request(method.parse().unwrap(), format!("{url}{path}"))
        .header("Authorization", sign(i, &ch))
        .body(body.to_owned())
        .send()
        .await
        .unwrap()
}
#[tokio::test]
async fn auth_status_is_bound_to_known_device_and_restart_invalidates_proofs() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let i = identity();
    assert_eq!(
        challenge(&http, &url, &i, "status", "POST", "/v2/auth/verify", "{}")
            .await
            .status(),
        401
    );
    common::seed(&db, &i).await;
    assert_eq!(
        signed(&http, &url, &i, "status", "POST", "/v2/auth/verify", "{}")
            .await
            .status(),
        200
    );
    let ch: Value = challenge(&http, &url, &i, "status", "POST", "/v2/auth/verify", "{}")
        .await
        .json()
        .await
        .unwrap();
    let mut other = identity();
    other.credential.account = i.credential.account.clone();
    assert_eq!(
        challenge(
            &http,
            &url,
            &other,
            "status",
            "POST",
            "/v2/auth/verify",
            "{}"
        )
        .await
        .status(),
        401
    );
    let proof = sign(&i, &ch);
    task.abort();
    let (url, task) = serve(&db).await;
    assert_eq!(
        http.post(format!("{url}/v2/auth/verify"))
            .header("Authorization", proof)
            .body("{}")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        signed(&http, &url, &i, "status", "POST", "/v2/auth/verify", "{}")
            .await
            .status(),
        200
    );
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn general_messaging_preserves_ciphertext_ids_and_inbox_history_across_restart() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let users = [identity(), identity(), identity()];
    for i in &users {
        common::seed(&db, i).await;
    }
    let mut saved = Vec::new();
    for (sender, recipient) in [(0, 1), (0, 2), (2, 1)] {
        let body=json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":users[recipient].credential.account,"ciphertext":"AAECAw=="}).to_string();
        let response = signed(
            &http,
            &url,
            &users[sender],
            "message",
            "POST",
            "/v2/messages",
            &body,
        )
        .await;
        assert_eq!(
            response.status(),
            200,
            "general message append must be available"
        );
        let accepted: Value = response.json().await.unwrap();
        saved.push((sender, body, accepted));
    }
    task.abort();
    let (url, task) = serve(&db).await;
    for (sender, body, accepted) in &saved {
        assert_eq!(
            signed(
                &http,
                &url,
                &users[*sender],
                "message",
                "POST",
                "/v2/messages",
                body
            )
            .await
            .json::<Value>()
            .await
            .unwrap(),
            *accepted
        );
        let mut altered: Value = serde_json::from_str(body).unwrap();
        altered["ciphertext"] = json!("BA==");
        assert_eq!(
            signed(
                &http,
                &url,
                &users[*sender],
                "message",
                "POST",
                "/v2/messages",
                &altered.to_string()
            )
            .await
            .status(),
            409
        );
    }
    let inbox: Value = signed(
        &http,
        &url,
        &users[1],
        "message",
        "GET",
        "/v2/messages?after=0&limit=1",
        "",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(inbox["messages"][0]["sender"], users[0].credential.account);
    assert_eq!(inbox["messages"][0]["ciphertext"], "AAECAw==");
    let next: Value = signed(
        &http,
        &url,
        &users[1],
        "message",
        "GET",
        &format!("/v2/messages?after={}&limit=100", inbox["cursor"]),
        "",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(next["messages"][0]["sender"], users[2].credential.account);
    let own: Value = signed(&http, &url, &users[0], "message", "GET", "/v2/messages", "")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(own["messages"], json!([]));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ss_messages")
            .fetch_one(&db)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ss_conversations")
            .fetch_one(&db)
            .await
            .unwrap(),
        3
    );
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn ciphertext_storage_quotas_reject_what_waits_and_retry_still_works() {
    for (rows, size, global) in [
        (1024i64, 16384i32, false),
        (10000, 1, false),
        (16384, 16384, true),
        (100000, 1, true),
    ] {
        let db = database().await;
        let http = reqwest::Client::new();
        let a = identity();
        let b = identity();
        for i in [&a, &b] {
            common::seed(&db, i).await;
        }
        let seed = if global {
            &b.credential.account
        } else {
            &a.credential.account
        };
        let recipient = if global {
            &a.credential.account
        } else {
            &b.credential.account
        };
        let (first, second) = if seed < recipient {
            (seed, recipient)
        } else {
            (recipient, seed)
        };
        sqlx::query("INSERT INTO ss_conversations VALUES($1,$2)")
            .bind(first)
            .bind(second)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO ss_messages SELECT n,$1,$2,('00000000-0000-4000-8000-'||lpad(n::text,12,'0')),decode(repeat('ab',$3),'hex'),$4,$5 FROM generate_series(1,$6) n").bind(seed).bind(recipient).bind(size).bind(first).bind(second).bind(rows).execute(&db).await.unwrap();
        sqlx::query("UPDATE ss_meta SET sequence=$1")
            .bind(rows)
            .execute(&db)
            .await
            .unwrap();
        // Started after the rows are written, so that it counts them.
        let (url, task) = serve(&db).await;
        let body=json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":b.credential.account,"ciphertext":"AA=="}).to_string();
        assert_eq!(
            signed(&http, &url, &a, "message", "POST", "/v2/messages", &body)
                .await
                .status(),
            507,
            "quota rows={rows} size={size} global={global}"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ss_messages")
                .fetch_one(&db)
                .await
                .unwrap(),
            rows
        );
        if !global {
            use base64::Engine;
            let retry=json!({"id":"00000000-0000-4000-8000-000000000001","recipient":b.credential.account,"ciphertext":base64::engine::general_purpose::STANDARD.encode(vec![0xab;size as usize])}).to_string();
            assert_eq!(
                signed(&http, &url, &a, "message", "POST", "/v2/messages", &retry)
                    .await
                    .status(),
                200
            );
        }
        task.abort();
        db.close().await;
    }
}
#[tokio::test]
async fn durable_device_binding_changes_between_issue_and_use_fail_closed() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let i = identity();
    common::seed(&db, &i).await;
    let ch: Value = challenge(&http, &url, &i, "status", "POST", "/v2/auth/verify", "{}")
        .await
        .json()
        .await
        .unwrap();
    sqlx::query("UPDATE ss_devices SET auth=$1")
        .bind(identity().credential.auth)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        http.post(format!("{url}/v2/auth/verify"))
            .header("Authorization", sign(&i, &ch))
            .body("{}")
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    task.abort();
    db.close().await;
}

/// Issue #405: what the recipient's phone acknowledged with `after` no longer
/// waits. Its ciphertext goes, it stops counting against the quotas, and its
/// record stays: an exact retry is answered with its sequence at any age.
#[tokio::test]
async fn acknowledged_messages_free_their_place_and_keep_answering_retries() {
    let db = database().await;
    let http = reqwest::Client::new();
    let a = identity();
    let b = identity();
    for i in [&a, &b] {
        common::seed(&db, i).await;
    }
    let (first, second) = if a.credential.account < b.credential.account {
        (&a.credential.account, &b.credential.account)
    } else {
        (&b.credential.account, &a.credential.account)
    };
    sqlx::query("INSERT INTO ss_conversations VALUES($1,$2)")
        .bind(first)
        .bind(second)
        .execute(&db)
        .await
        .unwrap();
    // The sender has reached its 10000 waiting messages.
    sqlx::query("INSERT INTO ss_messages SELECT n,$1,$2,('00000000-0000-4000-8000-'||lpad(n::text,12,'0')),'\\xab'::bytea,$3,$4 FROM generate_series(1,10000) n").bind(&a.credential.account).bind(&b.credential.account).bind(first).bind(second).execute(&db).await.unwrap();
    sqlx::query("UPDATE ss_meta SET sequence=10000")
        .execute(&db)
        .await
        .unwrap();
    let (url, task) = serve(&db).await;
    let send = |id: String, ciphertext: &str| {
        json!({"id":id,"recipient":b.credential.account,"ciphertext":ciphertext}).to_string()
    };
    let fresh = send(uuid::Uuid::new_v4().to_string(), "AA==");
    assert_eq!(
        signed(&http, &url, &a, "message", "POST", "/v2/messages", &fresh)
            .await
            .status(),
        507
    );
    // The phone stored the first 6000 and asks for what follows.
    let page: Value = signed(
        &http,
        &url,
        &b,
        "message",
        "GET",
        "/v2/messages?after=6000&limit=1",
        "",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(page["messages"][0]["sequence"], 6001);
    let waiting = |db: PgPool| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM ss_messages WHERE ciphertext IS NOT NULL",
        )
        .fetch_one(&db)
        .await
        .unwrap()
    };
    assert_eq!(waiting(db.clone()).await, 4000);
    let accepted: Value = signed(&http, &url, &a, "message", "POST", "/v2/messages", &fresh)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(accepted["sequence"], 10001);
    // An exact retry of a delivered message keeps its sequence; another
    // ciphertext under its id is still a conflict.
    let delivered = "00000000-0000-4000-8000-000000000001".to_owned();
    let retry: Value = signed(
        &http,
        &url,
        &a,
        "message",
        "POST",
        "/v2/messages",
        &send(delivered.clone(), "qw=="),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(retry["sequence"], 1);
    assert_eq!(
        signed(
            &http,
            &url,
            &a,
            "message",
            "POST",
            "/v2/messages",
            &send(delivered, "AA==")
        )
        .await
        .status(),
        409
    );
    // Nothing at or below the cursor is served again.
    let again: Value = signed(
        &http,
        &url,
        &b,
        "message",
        "GET",
        "/v2/messages?after=0&limit=1",
        "",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(again["messages"][0]["sequence"], 6001);
    // The totals agree with the table, also after a restart counts them anew.
    let totals = |db: PgPool| async move {
        sqlx::query_as::<_, (String, i64, i64, i64)>(
            "SELECT sender,rows,bytes,records FROM ss_message_totals ORDER BY sender",
        )
        .fetch_all(&db)
        .await
        .unwrap()
    };
    let before = totals(db.clone()).await;
    assert!(before.contains(&(a.credential.account.clone(), 4001, 4001, 10001)));
    assert!(before.contains(&("server".to_owned(), 4001, 4001, 10001)));
    task.abort();
    // Everything is delivered, and long ago. No record goes, whatever its
    // age and whatever was sent after it: nothing shows that the sender has
    // its answer, and a retry must get the same sequence, never a second one.
    let (url, task) = serve(&db).await;
    assert_eq!(totals(db.clone()).await, before);
    let rest: Value = signed(
        &http,
        &url,
        &b,
        "message",
        "GET",
        "/v2/messages?after=10001&limit=1",
        "",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(rest["messages"], json!([]));
    assert_eq!(waiting(db.clone()).await, 0);
    task.abort();
    sqlx::query("UPDATE ss_messages SET delivered=delivered-400*86400")
        .execute(&db)
        .await
        .unwrap();
    let (url, task) = serve(&db).await;
    let after = totals(db.clone()).await;
    assert!(after.contains(&(a.credential.account.clone(), 0, 0, 10001)));
    assert!(after.contains(&("server".to_owned(), 0, 0, 10001)));
    for (id, ciphertext, sequence) in [
        ("00000000-0000-4000-8000-000000000001".to_owned(), "qw==", 1),
        (
            "00000000-0000-4000-8000-000000006001".to_owned(),
            "qw==",
            6001,
        ),
    ] {
        let retried: Value = signed(
            &http,
            &url,
            &a,
            "message",
            "POST",
            "/v2/messages",
            &send(id, ciphertext),
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(retried["sequence"], sequence);
    }
    let late: Value = signed(&http, &url, &a, "message", "POST", "/v2/messages", &fresh)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(late["sequence"], 10001);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ss_messages")
            .fetch_one(&db)
            .await
            .unwrap(),
        10001
    );
    task.abort();
    db.close().await;
}

/// Records have a bound of their own: a sender whose every message was
/// delivered still has them counted (issue #405).
#[tokio::test]
async fn the_records_of_delivered_messages_are_bounded_per_sender() {
    let db = database().await;
    let http = reqwest::Client::new();
    let a = identity();
    let b = identity();
    for i in [&a, &b] {
        common::seed(&db, i).await;
    }
    let (first, second) = if a.credential.account < b.credential.account {
        (&a.credential.account, &b.credential.account)
    } else {
        (&b.credential.account, &a.credential.account)
    };
    sqlx::query("INSERT INTO ss_conversations VALUES($1,$2)")
        .bind(first)
        .bind(second)
        .execute(&db)
        .await
        .unwrap();
    // The first start brings the schema up to date.
    let (_url, task) = serve(&db).await;
    task.abort();
    for (records, status) in [(199_999i64, 200u16), (200_000, 507)] {
        sqlx::query("DELETE FROM ss_messages")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO ss_messages(sequence,sender,recipient,message_id,first_account,second_account,digest,size,delivered) SELECT n,$1,$2,('00000000-0000-4000-8000-'||lpad(n::text,12,'0')),$3,$4,sha256('\\xab'::bytea),1,1 FROM generate_series(1,$5) n")
            .bind(&a.credential.account)
            .bind(&b.credential.account)
            .bind(first)
            .bind(second)
            .bind(records)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("UPDATE ss_meta SET sequence=$1")
            .bind(records)
            .execute(&db)
            .await
            .unwrap();
        let (url, task) = serve(&db).await;
        let body = json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":b.credential.account,"ciphertext":"AA=="}).to_string();
        assert_eq!(
            signed(&http, &url, &a, "message", "POST", "/v2/messages", &body)
                .await
                .status(),
            status,
            "{records} records"
        );
        // The other member is not held back by this sender's records.
        let other = json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":a.credential.account,"ciphertext":"AA=="}).to_string();
        assert_eq!(
            signed(&http, &url, &b, "message", "POST", "/v2/messages", &other)
                .await
                .status(),
            200
        );
        task.abort();
    }
    db.close().await;
}
