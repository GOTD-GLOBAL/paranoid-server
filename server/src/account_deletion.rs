//! Account deletion (identity-v3 mode only, issue #162).
//!
//! `POST /v3/account/delete` is reached ONLY through the signed v2 session path
//! (`self_service_http::session_query`), after the session proof, the `ss_meta FOR UPDATE`
//! lock and the exact active-binding check. The caller must be the CURRENT account of an
//! ACTIVE membership and must repeat its canonical name as confirmation.
//!
//! One transaction removes everything the server keeps about the member, for every
//! generation (every phone it ever enrolled): all stored messages sent or received, the
//! conversation index, push tokens, device credentials, the invitation that admitted it, the
//! membership row with its name,
//! owner, identity, owner proof, contact card and directory settings. What stays are
//! public-key tombstones without any link to the name: the revoked `ss_accounts` rows
//! (account id, root key) and the retired `id_bindings` rows with `membership = NULL`.
//! They keep the old transport keys and operations from ever being bound again.
//!
//! The nickname itself lives in the Solana registry and is not touched. The same owner may
//! enroll again later with a new phone key; that creates a new, empty membership.
use crate::Failure;
use axum::http::StatusCode;
use paranoid_key_protocol::Credential;
use serde_json::{json, Value};
use sqlx::PgConnection;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    name: String,
}

/// Delete the caller's membership. Returns the retired transport accounts so the caller
/// can drop their live sessions after commit.
pub(crate) async fn delete(
    conn: &mut PgConnection,
    credential: &Credential,
    body: &[u8],
) -> Result<(Value, Vec<String>), Failure> {
    let request: Request = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
    let found: Option<(String, String)> = sqlx::query_as("SELECT m.membership,m.name FROM id_memberships m JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.account=$1 AND m.state='active' AND NOT b.retired")
        .bind(&credential.account)
        .fetch_optional(&mut *conn)
        .await?;
    let Some((membership, name)) = found else {
        return Err(Failure(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    if request.name != name {
        return Err(Failure(StatusCode::CONFLICT, "name_mismatch"));
    }
    let accounts = erase(conn, &membership).await?;
    Ok((json!({"deleted": true}), accounts))
}

/// Whether reports and the names kept for them have their tables.
async fn subjects(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT to_regclass('public.ss_reports') IS NOT NULL AND to_regclass('public.ss_report_subjects') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await
}

/// The reports these accounts sent (ADR-0017) are their own data and go.
/// Reports about them stay for their 90 days: they are the reporters', kept
/// for the operator.
async fn forget_reports(conn: &mut PgConnection, accounts: &[String]) -> Result<(), sqlx::Error> {
    let reports: bool = sqlx::query_scalar("SELECT to_regclass('public.ss_reports') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if !reports {
        return Ok(());
    }
    sqlx::query("DELETE FROM ss_reports WHERE reporter=ANY($1)")
        .bind(accounts)
        .execute(&mut *conn)
        .await?;
    if !subjects(conn).await? {
        return Ok(());
    }
    // A name kept only for reports these accounts sent goes with them;
    // one kept for others too now lasts as long as those do.
    sqlx::query("DELETE FROM ss_report_subjects s WHERE NOT EXISTS(SELECT 1 FROM ss_reports r WHERE r.reported=s.account AND r.dismissed IS NULL)")
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE ss_report_subjects s SET until=g.until FROM (SELECT reported,max(created)+$1 AS until FROM ss_reports WHERE dismissed IS NULL GROUP BY reported) g WHERE g.reported=s.account")
        .bind(crate::reports::KEEP_SECONDS)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Erase what is stored for these transport accounts of one member and end
/// them, inside the caller's transaction, which must hold the `ss_meta` lock.
/// Their public keys stay as tombstones.
pub(crate) async fn forget(
    conn: &mut PgConnection,
    accounts: &[String],
) -> Result<(), sqlx::Error> {
    forget_some(conn, accounts, true).await
}

async fn forget_some(
    conn: &mut PgConnection,
    accounts: &[String],
    recount: bool,
) -> Result<(), sqlx::Error> {
    // Attachment objects the member sent or was sent (ADR-0019).
    crate::attachments::forget(&mut *conn, accounts).await?;
    forget_reports(&mut *conn, accounts).await?;
    crate::devices::forget(&mut *conn, accounts).await?;
    crate::message_store::forget_clients(&mut *conn, accounts).await?;
    // Last seen notes it sent or was sent (ADR-0039).
    // A caller that counts once forgets the signals of all its members
    // once too.
    if recount {
        crate::signals::forget(&mut *conn, accounts).await?;
    }
    sqlx::query("DELETE FROM ss_messages WHERE sender=ANY($1) OR recipient=ANY($1)")
        .bind(accounts)
        .execute(&mut *conn)
        .await?;
    // The quotas of the other senders lose what waited for the member.
    if recount {
        crate::message_store::recount(&mut *conn).await?;
    }
    sqlx::query(
        "DELETE FROM ss_conversations WHERE first_account=ANY($1) OR second_account=ANY($1)",
    )
    .bind(accounts)
    .execute(&mut *conn)
    .await?;
    let push: bool = sqlx::query_scalar("SELECT to_regclass('public.ss_push_tokens') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if push {
        sqlx::query("DELETE FROM ss_push_tokens WHERE account=ANY($1)")
            .bind(accounts)
            .execute(&mut *conn)
            .await?;
    }
    // Relay push registrations name the device: they go before it.
    let handles: bool =
        sqlx::query_scalar("SELECT to_regclass('public.ss_push_handles') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if handles {
        sqlx::query("DELETE FROM ss_push_handles WHERE account=ANY($1)")
            .bind(accounts)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query("DELETE FROM ss_devices WHERE account=ANY($1)")
        .bind(accounts)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=ANY($1)")
        .bind(accounts)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE id_bindings SET retired=true, membership=NULL WHERE account=ANY($1)")
        .bind(accounts)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Erase one membership and everything stored for it, inside the caller's
/// transaction, which must hold the `ss_meta` lock. Returns the transport
/// accounts of every generation.
async fn erase(conn: &mut PgConnection, membership: &str) -> Result<Vec<String>, sqlx::Error> {
    erase_some(conn, membership, true).await
}

/// `erase`, the totals of messages and signals counted again or left to the caller, who
/// erases several memberships in one transaction and counts once.
async fn erase_some(
    conn: &mut PgConnection,
    membership: &str,
    recount: bool,
) -> Result<Vec<String>, sqlx::Error> {
    // ADR-0089: a membership with an end leaves the address of its registry
    // record: the table keeps it when the row goes (`id_membership_spent`).
    // Every phone it ever had, and every device those linked (ADR-0069).
    let mut accounts: Vec<String> =
        sqlx::query_scalar("SELECT account FROM id_bindings WHERE membership=$1")
            .bind(membership)
            .fetch_all(&mut *conn)
            .await?;
    accounts.extend(crate::devices::accounts_of(&mut *conn, membership).await?);
    // Its profile photo (ADR-0034), with the bytes it took of the total.
    crate::avatars::forget(&mut *conn, membership).await?;
    // Group messages waiting for the member, and the content of its own
    // (ADR-0029).
    let identity: String =
        sqlx::query_scalar("SELECT identity FROM id_memberships WHERE membership=$1")
            .bind(membership)
            .fetch_one(&mut *conn)
            .await?;
    crate::groups::forget(&mut *conn, &accounts, &identity).await?;
    forget_some(&mut *conn, &accounts, recount).await?;
    // Reports about the member keep naming it for the operator while
    // they are kept (ADR-0017), so that a member who deletes and joins
    // again under the same nickname can still be told apart. Nothing is
    // banned by this; the link expires with the last report.
    if subjects(&mut *conn).await? {
        sqlx::query("INSERT INTO ss_report_subjects(account,name,until) SELECT r.reported,(SELECT name FROM id_memberships WHERE membership=$2),max(r.created)+$3 FROM ss_reports r WHERE r.reported=ANY($1) AND r.dismissed IS NULL GROUP BY r.reported ON CONFLICT(account) DO UPDATE SET name=EXCLUDED.name,until=greatest(ss_report_subjects.until,EXCLUDED.until)")
            .bind(&accounts)
            .bind(membership)
            .bind(crate::reports::KEEP_SECONDS)
            .execute(&mut *conn)
            .await?;
    }
    // The operations of the membership's renewals stay used for good, tied
    // to nothing: a database from before renewals has no such table.
    let renewals: bool =
        sqlx::query_scalar("SELECT to_regclass('public.id_operations') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if renewals {
        sqlx::query("UPDATE public.id_operations SET membership=NULL WHERE membership=$1")
            .bind(membership)
            .execute(&mut *conn)
            .await?;
    }
    // A deleted administrator's open invitations admit nobody any more (ADR-0018).
    sqlx::query("UPDATE id_invitations SET state='revoked' WHERE state='open' AND issuer=(SELECT identity FROM id_memberships WHERE membership=$1)")
        .bind(membership)
        .execute(&mut *conn)
        .await?;
    // The invitation that admitted the member names it (ADR-0018): it goes with it.
    sqlx::query("DELETE FROM id_invitations WHERE membership=$1")
        .bind(membership)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM id_memberships WHERE membership=$1")
        .bind(membership)
        .execute(&mut *conn)
        .await?;
    Ok(accounts)
}

/// ADR-0089: delete the accounts of members whose stay has ended, as their
/// own deletion does: up to 16 of them in one transaction, so that the
/// totals of messages and signals are counted once for all of them. The table keeps the
/// address of each one's registry record. Answers their transport accounts,
/// whose live sessions the caller ends before it asks again, or `None` when
/// no stay has ended. The statement's time, not the clock's, bounds the
/// index scan. One count for 16 members is what this pass adds to a
/// deletion's own cost; stays end spread over the days people joined on,
/// so a pass seldom has a second batch.
pub(crate) async fn end_stays(pool: &sqlx::PgPool) -> Result<Option<Vec<String>>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit=on")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let ended: Vec<String> = sqlx::query_scalar("SELECT membership FROM id_memberships WHERE state='active' AND leaves IS NOT NULL AND leaves <= floor(extract(epoch FROM statement_timestamp()))::bigint ORDER BY leaves LIMIT 16 FOR UPDATE")
        .fetch_all(&mut *tx)
        .await?;
    if ended.is_empty() {
        return Ok(None);
    }
    let mut retired = Vec::new();
    for membership in &ended {
        retired.extend(erase_some(&mut tx, membership, false).await?);
    }
    crate::message_store::recount(&mut tx).await?;
    crate::signals::forget(&mut tx, &retired).await?;
    tx.commit().await?;
    Ok(Some(retired))
}

/// Operator command `paranoid-server account-delete <nickname>` (a deletion
/// requested without the app, for example by email). Same erase as the
/// route, for a membership in any state; the running server's sessions of
/// it fail their next binding check. Prints whether anything was deleted.
pub async fn delete_cli(name: &str) -> Result<(), Box<dyn std::error::Error>> {
    paranoid_key_protocol::identity_v3::canonical_name(name)?;
    let options: sqlx::postgres::PgConnectOptions =
        std::env::var("PARANOID_DATABASE_URL")?.parse()?;
    if options.get_socket().is_none() || !crate::development_database_allowed(&options, false) {
        return Err("private local database required".into());
    }
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    let deleted = erased(&pool, name).await?;
    // The deletion is committed: its result is told whatever follows.
    println!("{}", json!({"name": name, "deleted": deleted.is_some()}));
    // ADR-0099: the records of the member's archive go with it; no running
    // server is told of a deletion made here. What fails here is left to
    // the server's next cleanup and is no failure of the deletion.
    let archives = deleted.unwrap_or_default();
    if archives.is_empty() {
        return Ok(());
    }
    if let Err(error) = crate::archive::purge(&pool, Some(&archives)).await {
        eprintln!(
            "the account is deleted; the records of its archive are left to the server's next cleanup: {}",
            crate::groups::failure(&error)
        );
    }
    Ok(())
}

/// The operator's deletion by nickname; `false` when no membership has it.
pub async fn delete_by_name(pool: &sqlx::PgPool, name: &str) -> Result<bool, sqlx::Error> {
    Ok(erased(pool, name).await?.is_some())
}

/// `delete_by_name`; the answer is the archives that went with the
/// membership, whose records are still there, or `None` without one.
async fn erased(pool: &sqlx::PgPool, name: &str) -> Result<Option<Vec<i64>>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit=on")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let membership: Option<String> =
        sqlx::query_scalar("SELECT membership FROM id_memberships WHERE name=$1")
            .bind(name)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(membership) = membership else {
        return Ok(None);
    };
    let archives = crate::archive::numbers(&mut tx, &membership).await?;
    erase(&mut tx, &membership).await?;
    tx.commit().await?;
    Ok(Some(archives))
}
