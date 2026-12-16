//! Shared transport configuration and the single-worker lock.
pub use crate::push_fcm::PushConfig;
pub use crate::push_relay::RelayConfig;
pub use crate::voice_turn::TurnConfig;

/// Exclusive lock file next to the private PostgreSQL socket: one server process
/// per database.
pub fn worker_guard(
    options: &sqlx::postgres::PgConnectOptions,
) -> Result<std::fs::File, Box<dyn std::error::Error>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let directory = options.get_socket().ok_or("private socket required")?;
    if directory.canonicalize()? != *directory
        || directory.metadata()?.permissions().mode() & 0o077 != 0
    {
        return Err("private canonical socket directory required".into());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(0x20000) // Linux O_NOFOLLOW
        .open(directory.join("paranoid-key-worker.lock"))?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != directory.metadata()?.uid()
    {
        return Err("private single-link worker lock required".into());
    }
    file.try_lock()?;
    Ok(file)
}
