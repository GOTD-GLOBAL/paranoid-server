//! The nickname registrar as a program of its own (ADR-0049):
//! `paranoid_server::registrar_service`.

#[tokio::main]
async fn main() {
    if paranoid_server::registrar_service::run().await.is_err() {
        // Never print connection strings, keys, request payloads or raw errors.
        eprintln!("ParanoID registrar could not start or stopped with an error");
        std::process::exit(1);
    }
}
