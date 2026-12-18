# Server

`paranoid-server`: Rust (axum, sqlx, rustls) over PostgreSQL 16.

- API and configuration: [docs/api/server.md](../docs/api/server.md)
- Protocols: [docs/protocol/](../docs/protocol/transport.md)
- Deployment: docs/operations/deploy.md

## Layout

| Path | Contents |
| --- | --- |
| `src/main.rs` | Mode selection, TLS, bind checks, startup |
| `src/self_service_http.rs`, `src/self_service_messages.rs` | Challenges, sessions, messages, long poll |
| `src/identity_v3.rs`, `src/identity_directory.rs`, `src/account_deletion.rs`, `src/sponsor.rs` | Identity-v3 membership, directory, account deletion, Devnet fee sponsor |
| `src/voice_turn.rs`, `src/push_fcm.rs`, `src/android_updates.rs` | TURN credentials, FCM wake, APK feed |
| `src/lib.rs`, `src/self_service.rs`, `src/limited_accept.rs` | Shared errors, database guard, worker lock, socket limits |
| `*.sql` | Database schemas per mode |
| `RELEASE`, `NEWS.json` | The build number, and what each build brings to an administrator: a change that raises the number adds its entry |
| `tests/` | HTTP and PostgreSQL integration tests |

## Tests

In the ParanoID development repository, run in the dev container:
`make test-server` (all) or `make suite S=server:rest` (one shard); the
container provides the private PostgreSQL the suites need. Elsewhere, such
as the public server repository, run `cargo test --locked -- --test-threads=1`
in this directory: some tests take fixed ports and file locks, so they run one
at a time. It needs what that container has: a throwaway PostgreSQL 16 cluster (the tests create databases and leave them)
reached over a Unix socket in a
directory of mode 0700 inside a `paranoid-*` directory of mode 0700 with the
same owner (`development_database_allowed` in `src/lib.rs`), named by
`PARANOID_TEST_DATABASE_URL` as its `postgres` database whose user may
create databases, for example
`postgresql://me@localhost/postgres?host=/tmp/paranoid-test/socket`; and
`openssl`, `curl`, `age` and Python 3 with the `cryptography` package, which some
tests call; PostgreSQL's programs are taken from `PG_BIN` (by default
`/usr/lib/postgresql/16/bin`).
