//! A relay on the way to the registrar (ADR-0093):
//! `paranoid_server::registrar_relay`.

#[tokio::main]
async fn main() {
    if paranoid_server::registrar_relay::run().await.is_err() {
        // Never print addresses or raw errors.
        eprintln!("ParanoID registrar relay could not start or stopped with an error");
        std::process::exit(1);
    }
    // A stop does not wait for a name lookup the resolver never answers.
    std::process::exit(0);
}
