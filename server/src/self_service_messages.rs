//! General account-pair conversations, serialized by the caller's ss_meta lock.
use crate::{invalid, Cursor, Failure, Submission};
use axum::{
    extract::Query,
    http::{StatusCode, Uri},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::{group_v1::canonical_id, Credential};
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::{PgConnection, Postgres, Transaction};
/// Sequence, recipient, digest and size of a stored message, and the digest
/// of its submission when that was one for several devices.
type Stored = (i64, String, Option<Vec<u8>>, Option<i32>, Option<Vec<u8>>);

/// Largest body of `POST /v2/messages` without records of an archive; those
/// have `archive::BODY_LIMIT` beside it.
pub(crate) const BODY_LIMIT: usize = 24576;

/// Whose request it is, and what the server has for it.
pub(crate) struct Caller<'a> {
    pub credential: &'a Credential,
    /// An identity-v3 server: it has groups, and says of a recipient that
    /// it was replaced.
    pub v3: bool,
    /// The request is one of a session on such a server, so that records of
    /// the sender's archive may come with a message; whether the disk is too
    /// full to keep more.
    pub archive_disk: Option<crate::archive::DiskFull<'a>>,
}

pub(crate) async fn messages(
    tx: &mut Transaction<'_, Postgres>,
    caller: Caller<'_>,
    method: &str,
    uri: &Uri,
    body: &[u8],
) -> Result<(Value, bool), Failure> {
    let Caller {
        credential,
        v3,
        archive_disk,
    } = caller;
    let sender = credential.account.as_str();
    if method == "GET" {
        let Query(c) = Query::<Cursor>::try_from_uri(uri).map_err(|_| invalid())?;
        let limit = c.limit.unwrap_or(50);
        if c.after < 0 || !(1..=100).contains(&limit) || !body.is_empty() || !c.valid_signals() {
            return Err(invalid());
        }
        // `after` says that the phone has stored everything up to it
        // (issue #405): what it stored no longer waits here.
        crate::message_store::acknowledge(tx, sender, c.after).await?;
        // ADR-0077 point 3: the read says that the app passes repeats over.
        if c.repeats == Some(1) {
            crate::message_store::passes_repeats(tx, sender).await?;
        }
        let rows:Vec<(String,i64,String,Vec<u8>,i64)>=sqlx::query_as("SELECT message_id,sequence,sender,ciphertext,coalesce(greatest(floor(extract(epoch FROM now()))::bigint-accepted,0),0) FROM ss_messages WHERE recipient=$1 AND sequence>$2 AND ciphertext IS NOT NULL ORDER BY sequence LIMIT $3").bind(sender).bind(c.after).bind(limit).fetch_all(&mut **tx).await?;
        // With each, for how many seconds it has waited here, up to one
        // moment for the whole page: the start of the transaction.
        let mut page: Vec<(i64, i64, Value)> = rows.into_iter().map(|(id,sequence,sender,bytes,waited)|(sequence,waited,json!({"id":id,"sequence":sequence,"sender":sender,"ciphertext":STANDARD.encode(bytes)}))).collect();
        // Group messages share the inbox and its sequence (ADR-0029); an
        // entry of a group names it. Only a phone whose app takes groups
        // is ever a member, so no other phone sees the extra field.
        if v3 {
            for (id, sequence, account, bytes, group, waited) in
                crate::groups::inbox(tx, sender, c.after, limit).await?
            {
                page.push((sequence, waited, json!({"id":id,"sequence":sequence,"sender":account,"group":group,"ciphertext":STANDARD.encode(bytes)})));
            }
            page.sort_by_key(|entry| entry.0);
            page.truncate(limit as usize);
        }
        let cursor = page.last().map(|x| x.0).unwrap_or(c.after);
        // Beside the messages, not in them: a phone refuses a message with a
        // field it does not know, and passes over one of the answer.
        let (waited, messages): (Vec<i64>, Vec<Value>) =
            page.into_iter().map(|entry| (entry.1, entry.2)).unzip();
        return Ok((
            json!({"messages":messages,"waited":waited,"cursor":cursor}),
            false,
        ));
    }
    if method != "POST" || uri.query().is_some() {
        return Err(invalid());
    }
    let mut i: Submission = serde_json::from_slice(body).map_err(|_| invalid())?;
    if i.archive.is_some() {
        crate::archive::object(body)?;
    } else if body.len() > BODY_LIMIT {
        return Err(invalid());
    }
    i.hint()?;
    if !paranoid_key_protocol::hex32(&i.recipient) || i.recipient == sender || !canonical_id(&i.id)
    {
        return Err(invalid());
    }
    let bytes = crate::envelope(&i.ciphertext)?;
    let riding = match (i.archive.take(), archive_disk) {
        (None, _) => None,
        (Some(rider), Some(disk)) => Some((rider.checked()?, disk)),
        (Some(_), None) => return Err(invalid()),
    };
    let (sequence, new) = accept(tx, sender, &i, &bytes, v3).await?;
    let mut answer = json!({"id":i.id,"sequence":sequence});
    // ADR-0099: the message and its record, or neither.
    if let Some((riding, disk)) = riding {
        let message = crate::archive::Sent {
            group: None,
            id: &i.id,
            sequence,
        };
        answer["archive"] = crate::archive::ride(tx, disk, credential, riding, message).await?;
    }
    Ok((answer, new))
}

/// Stores the message and answers its sequence; `false` for an exact retry
/// of one that was stored before.
async fn accept(
    tx: &mut Transaction<'_, Postgres>,
    sender: &str,
    i: &Submission,
    bytes: &[u8],
    report_retired: bool,
) -> Result<(i64, bool), Failure> {
    // A delivered message keeps only the digest and size of its ciphertext
    // (issue #405); an exact retry is told apart by them.
    let digest: Vec<u8> = sha2::Sha256::digest(bytes).to_vec();
    let size = bytes.len() as i64;
    let old: Option<Stored> = sqlx::query_as(
        "SELECT sequence,recipient,digest,size,request FROM ss_messages WHERE sender=$1 AND message_id=$2",
    )
    .bind(sender)
    .bind(&i.id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((sequence, recipient, old_digest, old_size, request)) = old {
        if request.is_some()
            || recipient != i.recipient
            || old_digest.as_deref() != Some(digest.as_slice())
            || old_size.map(i64::from) != Some(size)
        {
            return Err(Failure(StatusCode::CONFLICT, "idempotency_conflict"));
        }
        // An exact retry: stored before, so it wakes nobody again.
        return Ok((sequence, false));
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM ss_accounts WHERE account=$1 AND mode='active')",
    )
    .bind(&i.recipient)
    .fetch_one(&mut **tx)
    .await?;
    if !exists {
        return Err(match report_retired {
            true => unreachable(tx, &i.recipient).await?,
            false => invalid(),
        });
    }
    if report_retired && !crate::devices::may_write(tx, sender, &i.recipient).await? {
        return Err(Failure(StatusCode::CONFLICT, "recipient_unsupported"));
    }
    let upload = crate::message_store::Upload {
        sender,
        id: &i.id,
        copies: vec![(&i.recipient, bytes, i.wake)],
        request: None,
    };
    let sequence = crate::message_store::store(tx, upload).await?;
    Ok((sequence, true))
}

/// Why nothing can be sent to `account`, which does not serve (identity-v3).
pub(crate) async fn unreachable(
    conn: &mut PgConnection,
    account: &str,
) -> Result<Failure, sqlx::Error> {
    if crate::devices::of_a_removed_member(conn, account).await? {
        return Ok(Failure(StatusCode::CONFLICT, "recipient_removed"));
    }
    // RFC-0027: an identity-v3 replacement retires the old transport account.
    // Report it explicitly instead of a durable one-check acceptance that the
    // retired device can never read. v2 keeps its unchanged generic error.
    let retired: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM id_bindings WHERE account=$1 AND retired)")
            .bind(account)
            .fetch_one(&mut *conn)
            .await?;
    if retired {
        return Ok(Failure(StatusCode::CONFLICT, "recipient_retired"));
    }
    // The account of a banned membership (a member the administrator removed,
    // ADR-0018) is as final, but it is not a phone that was replaced: nothing
    // will ever be delivered to it and there is no successor to look for. The
    // sender is told so for good and drops the envelope, instead of repeating
    // it in front of everything else it has to send.
    let removed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM id_memberships WHERE account=$1 AND state='banned')",
    )
    .bind(account)
    .fetch_one(&mut *conn)
    .await?;
    Ok(match removed {
        true => Failure(StatusCode::CONFLICT, "recipient_removed"),
        false => invalid(),
    })
}
