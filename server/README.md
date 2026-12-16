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
| `tests/` | HTTP and PostgreSQL integration tests |

## Tests

Run in the dev container: `make test-server` (all) or
`make suite S=server:rest` (one shard). The suites need a private
PostgreSQL, which the container provides.
