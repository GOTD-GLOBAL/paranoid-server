//! The registry service of the project's own (ADR-0053):
//! `paranoid_server::registry_service`.

#[tokio::main]
async fn main() {
    if paranoid_server::registry_service::run().await.is_err() {
        // Never print provider URLs, addresses or raw errors.
        eprintln!("ParanoID registry service could not start or stopped with an error");
        std::process::exit(1);
    }
}
