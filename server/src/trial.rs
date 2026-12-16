//! A trial server (#439): one that its operator runs for a time only, for
//! people who try the app before they have a server of their own. From its
//! end on nobody new is admitted; the members keep everything else.
//!
//! The end lives in the database. Its administrator sets, moves or ends it
//! (`POST /v3/admin/trial`); the operator's `PARANOID_TRIAL_UNTIL` replaces
//! it when the operator gives a new value.
use serde_json::{json, Value};
use sqlx::PgConnection;

/// The trial's end of a database: one row. `until` is null once the trial
/// was ended; `configured` is the operator's setting it last took.
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.id_trial(id smallint PRIMARY KEY CHECK (id=1), until bigint CHECK (until IS NULL OR until > 0), configured bigint)";

/// The end the database holds now. Every decision reads it in its own
/// transaction, so a change is in force the moment it is committed.
pub(crate) async fn current(conn: &mut PgConnection) -> Result<Option<i64>, sqlx::Error> {
    let until: Option<Option<i64>> =
        sqlx::query_scalar("SELECT until FROM public.id_trial WHERE id=1")
            .fetch_optional(conn)
            .await?;
    Ok(until.flatten())
}

/// Whether the trial's time to admit new members is over, by the
/// database's clock.
pub(crate) async fn over(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    let over: Option<bool> = sqlx::query_scalar("SELECT until IS NOT NULL AND until <= floor(extract(epoch FROM clock_timestamp()))::bigint FROM public.id_trial WHERE id=1")
        .fetch_optional(conn)
        .await?;
    Ok(over.unwrap_or(false))
}

/// The end the database holds. The operator's setting `configured` is taken
/// when it differs from the one taken last: a new value from the operator
/// replaces what the administrator set, the same value does not. `Some(0)`
/// is the operator's word that the trial is over (`PARANOID_TRIAL_UNTIL=off`).
pub(crate) async fn load(
    pool: &sqlx::PgPool,
    configured: Option<i64>,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::raw_sql(SCHEMA).execute(pool).await?;
    if let Some(until) = configured {
        sqlx::query("INSERT INTO public.id_trial(id,until,configured) VALUES(1,NULLIF($1,0),$1) ON CONFLICT(id) DO UPDATE SET until=EXCLUDED.until, configured=EXCLUDED.configured WHERE id_trial.configured IS DISTINCT FROM EXCLUDED.configured")
            .bind(until)
            .execute(pool)
            .await?;
    }
    current(&mut *pool.acquire().await?).await
}

/// No open invitation outlives the trial: its end is the one every check of
/// it reads (inspect, enrollment, list, revoke, the host's count). One made
/// in the trial's last second ends a second after it was made, as the table
/// wants an end after the creation. A later end does not lengthen them.
pub(crate) async fn shorten(conn: &mut PgConnection, until: i64) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE id_invitations SET expires=GREATEST($1, created + 1) WHERE state='open' AND expires > GREATEST($1, created + 1)")
        .bind(until)
        .execute(conn)
        .await?;
    Ok(())
}

/// `POST /v3/admin/trial` body: `{"until": <Unix seconds>}` sets or moves
/// the end, `{"until": null}` ends the trial; `until` must be there, once,
/// and nothing else. An end in the past is refused: ending is said with null.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default, deserialize_with = "present")]
    until: Option<Option<i64>>,
}

/// A field that is there, also as null: `Some(None)` for null.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Ok(Some(serde::Deserialize::deserialize(d)?))
}

fn parse(body: &[u8]) -> Option<Option<i64>> {
    // An object only: serde would also fill the struct from an array.
    if body.trim_ascii_start().first() != Some(&b'{') {
        return None;
    }
    let request: Request = serde_json::from_slice(body).ok()?;
    match request.until? {
        None => Some(None),
        Some(until) => (until > 0).then_some(Some(until)),
    }
}

/// Store the administrator's word on the trial, in the caller's transaction.
pub(crate) async fn change(
    conn: &mut PgConnection,
    body: &[u8],
    now: i64,
) -> Result<Value, crate::Failure> {
    let until = parse(body).ok_or_else(crate::invalid)?;
    if until.is_some_and(|until| until <= now) {
        return Err(crate::invalid());
    }
    sqlx::query("INSERT INTO public.id_trial(id,until) VALUES(1,$1) ON CONFLICT(id) DO UPDATE SET until=EXCLUDED.until")
        .bind(until)
        .execute(&mut *conn)
        .await?;
    if let Some(until) = until {
        shorten(conn, until).await?;
    }
    Ok(json!({"until": until}))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_request_names_an_end_or_null_and_nothing_else() {
        assert_eq!(
            super::parse(br#"{"until":1800000000}"#),
            Some(Some(1_800_000_000))
        );
        assert_eq!(super::parse(br#"{"until":null}"#), Some(None));
        for body in [
            &br#"{}"#[..],
            br#"{"until":0}"#,
            br#"{"until":-3}"#,
            br#"{"until":"1"}"#,
            br#"{"until":1.5}"#,
            br#"{"until":1,"x":1}"#,
            br#"{"until":1,"until":null}"#,
            br#"[]"#,
            br#"[null]"#,
            br#"[1800000000]"#,
            b"null",
        ] {
            assert_eq!(
                super::parse(body),
                None,
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }
}
