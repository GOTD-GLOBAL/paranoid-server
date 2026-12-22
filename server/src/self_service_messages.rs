//! General account-pair conversations, serialized by the caller's ss_meta lock.
use crate::{invalid, Cursor, Failure, Submission};
use axum::{
    extract::Query,
    http::{StatusCode, Uri},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::{Postgres, Transaction};
/// Sequence, recipient, digest and size of a stored message.
type Stored = (i64, String, Option<Vec<u8>>, Option<i32>);

pub(crate) async fn messages(
    tx: &mut Transaction<'_, Postgres>,
    sender: &str,
    method: &str,
    uri: &Uri,
    body: &[u8],
    report_retired: bool,
    groups: bool,
) -> Result<(Value, bool), Failure> {
    if method == "GET" {
        let Query(c) = Query::<Cursor>::try_from_uri(uri).map_err(|_| invalid())?;
        let limit = c.limit.unwrap_or(50);
        if c.after < 0 || !(1..=100).contains(&limit) || !body.is_empty() || !c.valid_signals() {
            return Err(invalid());
        }
        // `after` says that the phone has stored everything up to it
        // (issue #405): what it stored no longer waits here.
        crate::message_store::acknowledge(tx, sender, c.after).await?;
        let rows:Vec<(String,i64,String,Vec<u8>)>=sqlx::query_as("SELECT message_id,sequence,sender,ciphertext FROM ss_messages WHERE recipient=$1 AND sequence>$2 AND ciphertext IS NOT NULL ORDER BY sequence LIMIT $3").bind(sender).bind(c.after).bind(limit).fetch_all(&mut **tx).await?;
        let mut page: Vec<(i64, Value)> = rows.into_iter().map(|(id,sequence,sender,bytes)|(sequence,json!({"id":id,"sequence":sequence,"sender":sender,"ciphertext":STANDARD.encode(bytes)}))).collect();
        // Group messages share the inbox and its sequence (ADR-0029); an
        // entry of a group names it. Only a phone whose app takes groups
        // is ever a member, so no other phone sees the extra field.
        if groups {
            for (id, sequence, account, bytes, group) in
                crate::groups::inbox(tx, sender, c.after, limit).await?
            {
                page.push((sequence, json!({"id":id,"sequence":sequence,"sender":account,"group":group,"ciphertext":STANDARD.encode(bytes)})));
            }
            page.sort_by_key(|entry| entry.0);
            page.truncate(limit as usize);
        }
        let cursor = page.last().map(|x| x.0).unwrap_or(c.after);
        let messages: Vec<Value> = page.into_iter().map(|entry| entry.1).collect();
        return Ok((json!({"messages":messages,"cursor":cursor}), false));
    }
    if method != "POST" || uri.query().is_some() {
        return Err(invalid());
    }
    let i: Submission = serde_json::from_slice(body).map_err(|_| invalid())?;
    i.hint()?;
    if !paranoid_key_protocol::hex32(&i.recipient)
        || i.recipient == sender
        || uuid::Uuid::parse_str(&i.id)
            .map(|u| u.to_string() != i.id)
            .unwrap_or(true)
    {
        return Err(invalid());
    }
    let bytes = STANDARD.decode(&i.ciphertext).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > 16384 || STANDARD.encode(&bytes) != i.ciphertext {
        return Err(invalid());
    }
    // A delivered message keeps only the digest and size of its ciphertext
    // (issue #405); an exact retry is told apart by them.
    let digest: Vec<u8> = sha2::Sha256::digest(&bytes).to_vec();
    let size = bytes.len() as i64;
    let old: Option<Stored> = sqlx::query_as(
        "SELECT sequence,recipient,digest,size FROM ss_messages WHERE sender=$1 AND message_id=$2",
    )
    .bind(sender)
    .bind(&i.id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((sequence, recipient, old_digest, old_size)) = old {
        if recipient != i.recipient
            || old_digest.as_deref() != Some(digest.as_slice())
            || old_size.map(i64::from) != Some(size)
        {
            return Err(Failure(StatusCode::CONFLICT, "idempotency_conflict"));
        }
        // An exact retry: stored before, so it wakes nobody again.
        return Ok((json!({"id":i.id,"sequence":sequence}), false));
    }
    // Only messages that wait count against the storage quotas; the
    // records of all messages have a bound of their own (issue #405).
    let (server, sent) = crate::message_store::totals(tx, sender).await?;
    if !crate::message_store::fits(server, sent, size) {
        return Err(Failure(StatusCode::INSUFFICIENT_STORAGE, "quota_exceeded"));
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM ss_accounts WHERE account=$1 AND mode='active')",
    )
    .bind(&i.recipient)
    .fetch_one(&mut **tx)
    .await?;
    if !exists {
        // RFC-0027: an identity-v3 replacement retires the old transport account.
        // Report it explicitly instead of a durable one-check acceptance that the
        // retired device can never read. v2 keeps its unchanged generic error.
        if report_retired {
            if crate::devices::of_a_removed_member(tx, &i.recipient).await? {
                return Err(Failure(StatusCode::CONFLICT, "recipient_removed"));
            }
            let retired: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM id_bindings WHERE account=$1 AND retired)",
            )
            .bind(&i.recipient)
            .fetch_one(&mut **tx)
            .await?;
            if retired {
                return Err(Failure(StatusCode::CONFLICT, "recipient_retired"));
            }
            // The account of a banned membership (a member the administrator removed,
            // ADR-0018) is as final, but it is not a phone that was replaced: nothing
            // will ever be delivered to it and there is no successor to look for. The
            // sender is told so for good and drops the envelope, instead of repeating
            // it in front of everything else it has to send.
            let removed: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM id_memberships WHERE account=$1 AND state='banned')",
            )
            .bind(&i.recipient)
            .fetch_one(&mut **tx)
            .await?;
            if removed {
                return Err(Failure(StatusCode::CONFLICT, "recipient_removed"));
            }
        }
        return Err(invalid());
    }
    let (a, b) = if sender < i.recipient.as_str() {
        (sender, i.recipient.as_str())
    } else {
        (i.recipient.as_str(), sender)
    };
    sqlx::query("INSERT INTO ss_conversations VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(a)
        .bind(b)
        .execute(&mut **tx)
        .await?;
    let sequence: i64 =
        sqlx::query_scalar("UPDATE ss_meta SET sequence=sequence+1 WHERE id=1 RETURNING sequence")
            .fetch_one(&mut **tx)
            .await?;
    sqlx::query("INSERT INTO ss_messages(sequence,sender,recipient,message_id,ciphertext,first_account,second_account,digest,size) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(sequence)
        .bind(sender)
        .bind(&i.recipient)
        .bind(&i.id)
        .bind(bytes)
        .bind(a)
        .bind(b)
        .bind(digest)
        .bind(size as i32)
        .execute(&mut **tx)
        .await?;
    crate::message_store::stored(tx, sender, size).await?;
    Ok((json!({"id":i.id,"sequence":sequence}), true))
}
