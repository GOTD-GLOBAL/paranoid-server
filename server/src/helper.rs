//! ADR-0028: the root helper of a server's host, and the server's side of it.
//!
//! The server process is unprivileged and stays so. Restarting its services,
//! rebooting the machine and freeing disk space need root; `paranoid-server
//! maintain` does them. systemd starts one instance per connection to a Unix
//! socket that only root and the server's group can reach, with the
//! connection as standard input and output. The instance reads one signed
//! command, checks it itself (the administration key in the host's
//! root-owned configuration, the server's realm, the time, a nonce it has
//! not seen), answers, and then runs the one fixed action the command names.
//! It takes no arguments from the request and runs nothing else.
use paranoid_key_protocol::admin_command::{Command, Update, WINDOW};
use serde_json::{json, Value};
use std::{
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

/// A request is one line of JSON, far below this.
pub const REQUEST_LIMIT: usize = 4096;
/// Where the helper keeps the nonces it has seen and its last result.
pub const STATE: &str = "/var/lib/paranoid-helper";
/// The installer's state directory (`crates/engine/src/install/start.sh`):
/// its locks, and in `run` the payload its last job unpacked.
const VOLATILE: &str = "/run/paranoid-helper";
const INSTALL_STATE: &str = "/var/lib/paranoid-install";
/// A cleanup closes the journal's active files and cuts the archived ones
/// down to this. New entries go on being written after it.
const JOURNAL_KEEP: &str = "--vacuum-size=100M";
/// Where the installer puts the server's and the helper's binaries.
const BIN: &str = "/opt/paranoid/bin";
/// An update's payload has this long to arrive after its order: it comes
/// from the server on the same host, over the socket.
pub const PAYLOAD_TIME: Duration = Duration::from_secs(20);
/// How long the server waits for the helper's answer to an update: the
/// helper's whole budget to receive the order and the payload
/// (`REQUEST_TIME` and `PAYLOAD_TIME`) and five seconds to write the payload
/// to the disk and answer. The server's route and the application wait
/// longer than this, so that the helper's answer is the one that arrives.
pub const HANDOVER: Duration = Duration::from_secs(35);
const SERVICES: [&str; 3] = [
    "paranoid-postgres.service",
    "paranoid-turn.service",
    "paranoid-server.service",
];

/// What a helper instance works with.
pub struct Config {
    /// The public administration key from the host's configuration.
    pub key: String,
    /// The server's realm: a command signed for another server is refused.
    pub realm: String,
    pub state: PathBuf,
    /// The directory the system's programs are run from; `None` for the
    /// system's own. Tests put stand-ins there.
    pub tools: Option<PathBuf>,
    /// The filesystem whose free space a cleanup reports, and the
    /// installer's state directory, whose unpacked payload it removes.
    pub root: PathBuf,
    pub install_state: PathBuf,
    /// A directory the system empties at every boot (`/run/paranoid-helper`,
    /// where the helper's socket is): what is noted there is of this boot alone.
    pub volatile: PathBuf,
    /// Where the server's and the helper's binaries are; an update keeps the
    /// previous ones beside them until the new ones have proved themselves.
    pub bin: PathBuf,
}

impl Config {
    /// The helper as systemd starts it: the key and the realm from the
    /// environment file of the server, the state in its state directory.
    pub fn from_env() -> Result<Self, &'static str> {
        let key = std::env::var("PARANOID_ADMIN_KEY").map_err(|_| "helper_unconfigured")?;
        let realm = std::env::var("PARANOID_KEY_REALM").map_err(|_| "helper_unconfigured")?;
        if !paranoid_key_protocol::admin_command::key_valid(&key) {
            return Err("helper_unconfigured");
        }
        Ok(Self {
            key,
            realm,
            state: std::env::var_os("STATE_DIRECTORY")
                .map_or_else(|| PathBuf::from(STATE), PathBuf::from),
            tools: None,
            root: PathBuf::from("/"),
            install_state: PathBuf::from(INSTALL_STATE),
            volatile: PathBuf::from(VOLATILE),
            bin: PathBuf::from(BIN),
        })
    }

    fn tool(&self, name: &str) -> std::process::Command {
        let mut command = match &self.tools {
            Some(dir) => std::process::Command::new(dir.join(name)),
            None => std::process::Command::new(name),
        };
        // Nothing of the caller's environment reaches a program run as root.
        command
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        command
    }

    /// The helper as the administrator's SSH login starts it: the key and
    /// the realm read from the server's configuration `file` as it is now.
    /// sshd hands a forced command none of the host's configuration.
    pub fn from_file(file: &Path) -> Result<Self, &'static str> {
        let (key, realm) = configured(file)?;
        let (key, realm) = (
            key.ok_or("helper_unconfigured")?,
            realm.ok_or("helper_unconfigured")?,
        );
        if !paranoid_key_protocol::admin_command::key_valid(&key) {
            return Err("helper_unconfigured");
        }
        Ok(Self {
            key,
            realm,
            state: PathBuf::from(STATE),
            tools: None,
            root: PathBuf::from("/"),
            install_state: PathBuf::from(INSTALL_STATE),
            volatile: PathBuf::from(VOLATILE),
            bin: PathBuf::from(BIN),
        })
    }

    /// What `name` prints, whatever it exits with; `None` if it did not run.
    fn read(&self, name: &str, arguments: &[&str]) -> Option<String> {
        let output = self
            .tool(name)
            .args(arguments)
            .stdout(std::process::Stdio::piped())
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn run(&self, name: &str, arguments: &[&str]) -> bool {
        self.tool(name)
            .args(arguments)
            .status()
            .is_ok_and(|status| status.success())
    }
}

/// The administration key and the realm in the server's configuration
/// `file`, each `None` when the file does not name it. The file must be the
/// caller's own (root's), a plain file, and writable by nobody else.
fn configured(file: &Path) -> Result<(Option<String>, Option<String>), &'static str> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(file).map_err(|_| "helper_unconfigured")?;
    // SAFETY: geteuid touches no memory and cannot fail.
    let own = metadata.uid() == unsafe { libc::geteuid() };
    if !metadata.is_file() || !own || metadata.mode() & 0o022 != 0 {
        return Err("helper_unconfigured");
    }
    let text = std::fs::read_to_string(file).map_err(|_| "helper_unconfigured")?;
    let value = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .map(str::to_owned)
    };
    Ok((value("PARANOID_ADMIN_KEY"), value("PARANOID_KEY_REALM")))
}

/// `nonce` was claimed before and is not forgotten yet.
fn spent(state: &Path, nonce: &str) -> bool {
    state.join("used").join(nonce).exists()
}

/// Remember `nonce`; false if it was seen before. Nonces older than any
/// command the time check still accepts are forgotten.
fn claim(state: &Path, nonce: &str, now: i64) -> std::io::Result<bool> {
    let used = state.join("used");
    std::fs::create_dir_all(&used)?;
    std::fs::set_permissions(&used, std::fs::Permissions::from_mode(0o700))?;
    for entry in std::fs::read_dir(&used)?.flatten() {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
            .is_some_and(|at| now - at.as_secs() as i64 > 2 * WINDOW + 60);
        if old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(used.join(nonce))
    {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

/// Check one request line. `Ok` is a command that may run now, exactly once.
/// For tests of the checks alone: the helper itself takes a command with
/// what it holds while the command runs (`accept_held`).
#[cfg(test)]
pub fn accept(line: &str, config: &Config, now: i64) -> Result<Command, &'static str> {
    if line.len() > REQUEST_LIMIT {
        return Err("command_invalid");
    }
    accept_of(line, config, now, false)
}

/// `accept` for the helper the administrator's SSH login starts
/// (`paranoid-helper repair`): the same checks, and the commands of
/// `REPAIR_COMMANDS` as well.
#[cfg(test)]
pub fn accept_repair(line: &str, config: &Config, now: i64) -> Result<Command, &'static str> {
    accept_of(line, config, now, true)
}

#[cfg(test)]
fn accept_of(line: &str, config: &Config, now: i64, repair: bool) -> Result<Command, &'static str> {
    accept_held_of(line, config, now, repair).map(|(command, _)| command)
}

/// The commands that change the host under an installation: none of them
/// runs while an update is being received or installed.
const EXCLUSIVE: [&str; 3] = ["restart", "reboot", "cleanup"];

/// `accept` that also hands back what the caller holds until the command has
/// been performed: for a restart, a reboot or a cleanup, the lock an update
/// holds from before its payload is read until it is installed or given up.
/// So such a command is refused with `update_busy` while an update is under
/// way, without spending its nonce (a reboot would cut the installer short
/// before the new build is checked and rolled back), and an update that
/// arrives while the command runs is refused the same way. The phones keep
/// their buttons closed meanwhile, but only the helper knows at the moment
/// it matters.
pub fn accept_held(
    line: &str,
    config: &Config,
    now: i64,
) -> Result<(Command, Option<std::fs::File>), &'static str> {
    accept_held_of(line, config, now, false)
}

/// `accept_held` for the administrator's SSH login.
pub fn accept_repair_held(
    line: &str,
    config: &Config,
    now: i64,
) -> Result<(Command, Option<std::fs::File>), &'static str> {
    accept_held_of(line, config, now, true)
}

/// A command's share of the update's lock. An update holds the lock alone;
/// commands hold it together, so one does not keep another out (a reboot
/// over SSH is still taken while a restart hangs), and `update_busy` to a
/// command means an update and nothing else.
fn command_lock(config: &Config) -> Result<std::fs::File, &'static str> {
    let file = lock_file(config)?;
    if !lock(&file, false) {
        return Err("update_busy");
    }
    Ok(file)
}

fn lock_file(config: &Config) -> Result<std::fs::File, &'static str> {
    std::fs::create_dir_all(&config.state).map_err(|_| "helper_storage")?;
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(config.state.join("update.lock"))
        .map_err(|_| "helper_storage")
}

/// A reboot was asked of the system and the machine has not gone down
/// yet: `systemctl reboot` only queues it, and the helper that asked is gone
/// by then. Each asking leaves a mark of its own, named by its nonce, in a
/// directory the system empties at boot: so a mark is of this boot without
/// any clock or boot name, and of two reboots asked at once, one that the
/// system refused takes back its own mark and not the other's.
///
/// What cannot be read is told as pending: an update refused for nothing is
/// asked again, one begun under a reboot is cut short.
fn reboot_pending(volatile: &Path) -> bool {
    match std::fs::read_dir(volatile.join("reboot")) {
        Ok(mut marks) => marks.next().is_some(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// Mark the reboot about to be asked, under the lock the command holds: no
/// update begins between the mark and the going down.
fn mark_reboot(volatile: &Path, nonce: &str) -> std::io::Result<PathBuf> {
    let marks = volatile.join("reboot");
    std::fs::create_dir_all(&marks)?;
    // The marks are root's alone. The directory above is the helper socket's
    // as well, which the server must reach: its mode is not touched.
    std::fs::set_permissions(&marks, std::fs::Permissions::from_mode(0o700))?;
    let mark = marks.join(nonce);
    std::fs::write(&mark, b"")?;
    Ok(mark)
}

fn accept_held_of(
    line: &str,
    config: &Config,
    now: i64,
    repair: bool,
) -> Result<(Command, Option<std::fs::File>), &'static str> {
    if line.len() > REQUEST_LIMIT {
        return Err("command_invalid");
    }
    let command: Command = serde_json::from_str(line.trim_end()).map_err(|_| "command_invalid")?;
    command.verify(&config.key, &config.realm, now)?;
    // A look at the host is for the administrator's SSH login alone: the
    // server has no use for it and gets no answer through its socket.
    if !repair
        && !paranoid_key_protocol::admin_command::COMMANDS.contains(&command.command.as_str())
    {
        return Err("command_unknown");
    }
    // Before the nonce is spent: a command refused for an update under way
    // was not given, and the same signed request may be sent again.
    let held = if EXCLUSIVE.contains(&command.command.as_str()) {
        match command_lock(config) {
            Ok(held) => Some(held),
            // A request that was already taken, sent again while its command
            // still runs or an update followed it, is told so: its sender
            // waits for the command's end instead of taking it for refused.
            Err("update_busy") if spent(&config.state, &command.nonce) => {
                return Err("command_replayed")
            }
            Err(code) => return Err(code),
        }
    } else {
        None
    };
    match claim(&config.state, &command.nonce, now) {
        Ok(true) => Ok((command, held)),
        Ok(false) => Err("command_replayed"),
        Err(_) => Err("helper_storage"),
    }
}

/// The answer to a request line, as one line of JSON.
pub fn answer<T>(accepted: &Result<T, &'static str>) -> String {
    match accepted {
        Ok(_) => json!({"state":"accepted"}).to_string(),
        Err(code) => json!({"error":code}).to_string(),
    }
}

/// The whole request has this long to arrive, however it is cut into pieces.
pub const REQUEST_TIME: Duration = Duration::from_secs(10);

/// Where a request comes from: one read that waits at most `wait`.
pub trait RequestSource {
    fn read(&mut self, wait: Duration, buffer: &mut [u8]) -> std::io::Result<usize>;
}

/// The connection systemd hands the helper as descriptor 0.
pub struct Connection;

impl RequestSource for Connection {
    fn read(&mut self, wait: Duration, buffer: &mut [u8]) -> std::io::Result<usize> {
        // A zero timeout would mean «wait for ever».
        let wait = wait.max(Duration::from_millis(1));
        let limit = libc::timeval {
            tv_sec: wait.as_secs() as libc::time_t,
            tv_usec: wait.subsec_micros() as libc::suseconds_t,
        };
        // SAFETY: descriptor 0 is the socket systemd handed over; the option's
        // value is a timeval that lives through the call, and the buffer is
        // valid for its length.
        unsafe {
            if libc::setsockopt(
                0,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                std::ptr::addr_of!(limit).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            ) != 0
            {
                // No deadline can be set: nothing is read without one.
                return Err(std::io::Error::last_os_error());
            }
            let read = libc::read(0, buffer.as_mut_ptr().cast(), buffer.len());
            if read < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(read as usize)
        }
    }
}

/// Standard input of the helper an SSH login starts: a pipe or a socket,
/// whichever the SSH server uses.
pub struct Input;

impl RequestSource for Input {
    fn read(&mut self, wait: Duration, buffer: &mut [u8]) -> std::io::Result<usize> {
        let mut ready = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        let wait = wait.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: one descriptor entry that lives through the call, and a
        // buffer valid for its length.
        unsafe {
            match libc::poll(&mut ready, 1, wait) {
                0 => return Err(std::io::ErrorKind::TimedOut.into()),
                n if n < 0 => return Err(std::io::Error::last_os_error()),
                _ => {}
            }
            let read = libc::read(0, buffer.as_mut_ptr().cast(), buffer.len());
            if read < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(read as usize)
        }
    }
}

/// The server's configuration, as the installer writes it.
pub const CONFIGURATION: &str = "/etc/paranoid/identity.env";
/// What the administration key's SSH login runs, and nothing else.
pub const REPAIR: &str = "/opt/paranoid/bin/paranoid-helper repair";
/// How root's `authorized_keys` names the line of the administration key.
pub const AUTHORIZED_NAME: &str = "paranoid-administrator";
/// An update's payload over SSH comes from the administrator's phone, not
/// from the same host: it has this long.
pub const REPAIR_PAYLOAD_TIME: Duration = Duration::from_secs(900);

/// The line of root's `authorized_keys` that lets the holder of the
/// administration key `key` start the helper over SSH and do nothing else:
/// no shell, no terminal, no forwarding, and the helper still wants every
/// command signed. `None` for anything that is not such a key.
pub fn authorized_key(key: &str) -> Option<String> {
    let public = paranoid_key_protocol::admin_command::ssh_public(key)?;
    Some(format!(
        "restrict,command=\"{REPAIR}\" {public} {AUTHORIZED_NAME}"
    ))
}

/// A report's lines of one log, and the length a line is cut to.
const REPORT_LINES: usize = 80;
const REPORT_LINE: usize = 300;
/// The file a report is left in for the server to hand to the administrator.
const REPORT_FILE: &str = "report.json";
/// A report is never longer than this as it is written: the oldest lines of
/// its logs give way. A report file larger than this is not one the helper
/// wrote.
const REPORT_LIMIT: u64 = 256 * 1024;

/// The last `REPORT_LINES` lines of `text`, each cut to `REPORT_LINE`
/// characters.
fn tail(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(REPORT_LINES)..]
        .iter()
        .map(|line| line.chars().take(REPORT_LINE).collect())
        .collect()
}

/// How much of the end of the installer's log is read for a report.
const UPDATE_LOG_TAIL: u64 = 64 * 1024;

/// What the installer itself said at the end of the log of the last update:
/// its own lines, which begin with `[paranoid]` and name a step or the
/// reason it stopped. Everything else in that log is the output of the
/// programs the installer ran (the package manager among them), which may
/// name addresses and credentials of the host's own repositories: none of
/// it goes into a report. Only the end of the file is read, however large
/// the file is.
fn installer_said(log: &Path) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(log) else {
        return Vec::new();
    };
    let length = file.metadata().map_or(0, |meta| meta.len());
    let from = length.saturating_sub(UPDATE_LOG_TAIL);
    if file.seek(SeekFrom::Start(from)).is_err() {
        return Vec::new();
    }
    let mut bytes = Vec::new();
    if file.take(UPDATE_LOG_TAIL).read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    // A read that began inside a line drops what is left of that line.
    let text = match from {
        0 => &text[..],
        _ => text.split_once('\n').map_or("", |(_, rest)| rest),
    };
    let own: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("[paranoid] "))
        .collect();
    tail(&own.join("\n"))
}

/// A report for support: what `diagnose` finds, what systemd says of each
/// service, the last thing the helper did, and the last lines the server,
/// the helper and the last update wrote to their logs. It holds no message,
/// no key and no password: the server logs none, and the logs of the
/// database and the voice relay, which name addresses of people who call,
/// are not read. `nonce` is the command that asked, so that whoever reads
/// the report knows it is the one they asked for.
pub fn report(config: &Config, now: i64, nonce: &str) -> Value {
    let mut report = diagnose(config, now);
    let units: serde_json::Map<String, Value> = SERVICES
        .iter()
        .map(|unit| {
            let shown = config
                .read(
                    "systemctl",
                    &[
                        "show",
                        unit,
                        "-p",
                        "ActiveState,SubState,Result,NRestarts,ExecMainStatus",
                    ],
                )
                .unwrap_or_default();
            let fields: serde_json::Map<String, Value> = shown
                .lines()
                .filter_map(|line| line.split_once('='))
                .map(|(name, value)| {
                    (
                        name.to_owned(),
                        json!(value.chars().take(64).collect::<String>()),
                    )
                })
                .collect();
            ((*unit).to_owned(), Value::Object(fields))
        })
        .collect();
    let journal = |unit: &str| {
        json!(tail(
            &config
                .read(
                    "journalctl",
                    &["-u", unit, "-n", "80", "--no-pager", "-o", "short-iso"],
                )
                .unwrap_or_default()
        ))
    };
    let update = installer_said(&config.state.join("update.log"));
    let (action, updated) = last_both(&config.state);
    report["command"] = json!("report");
    report["for"] = json!(nonce);
    report["system"] = json!(std::fs::read_to_string(config.root.join("etc/os-release"))
        .map(|text| crate::status::parse_os(&text))
        .unwrap_or_default());
    report["units"] = Value::Object(units);
    report["action"] = action;
    report["update"] = updated;
    report["log"] = json!({
        "server": journal("paranoid-server.service"),
        "helper": journal("paranoid-helper@*.service"),
        "update": update,
    });
    // Lines are counted in characters, and a character may take several
    // bytes, more still once it is escaped: the oldest line of the log with
    // the most lines goes until the whole fits.
    let mut size = report.to_string().len() as u64;
    while size > REPORT_LIMIT {
        let longest = ["server", "helper", "update"]
            .into_iter()
            .max_by_key(|name| report["log"][name].as_array().map_or(0, Vec::len))
            .unwrap_or("server");
        match report["log"][longest].as_array_mut() {
            Some(lines) if !lines.is_empty() => {
                // The line as it is written, and the comma after it.
                size = size.saturating_sub(lines.remove(0).to_string().len() as u64 + 1);
            }
            _ => break,
        }
    }
    report
}

/// Leave `report` where the server reads it for the administrator: whole or
/// not at all, readable by root and by the group of the server's
/// configuration, which is the server's.
fn write_report(config: &Config, report: &Value) -> bool {
    use std::os::unix::fs::MetadataExt;
    let path = config.state.join(REPORT_FILE);
    let new = config
        .state
        .join(format!("report.{}.new", uuid::Uuid::new_v4().simple()));
    let group = std::fs::metadata(config.root.join("etc/paranoid/identity.env"))
        .map(|metadata| metadata.gid())
        .ok();
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)
        .and_then(|mut file| {
            file.write_all(report.to_string().as_bytes())?;
            if let Some(group) = group {
                std::os::unix::fs::fchown(&file, None, Some(group))?;
                file.set_permissions(std::fs::Permissions::from_mode(0o640))?;
            }
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&new, &path));
    if written.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    written.is_ok()
}

/// The report the helper last left in `state`, or null.
pub(crate) fn support(state: &Path) -> Value {
    let path = state.join(REPORT_FILE);
    match std::fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= REPORT_LIMIT => {}
        _ => return Value::Null,
    }
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .filter(|report| report["command"] == "report")
        .unwrap_or(Value::Null)
}

/// Root's `authorized_keys`.
pub const ROOT_KEYS: &str = "/root/.ssh/authorized_keys";

/// Whether `line` is a line `authorized_key` writes, whole: the options, an
/// Ed25519 key and the name. A line of the host's owner that merely ends in
/// the same name is not.
fn managed(line: &[u8]) -> bool {
    std::str::from_utf8(line)
        .ok()
        .and_then(|line| {
            line.strip_prefix(&format!("restrict,command=\"{REPAIR}\" ssh-ed25519 "))?
                .strip_suffix(&format!(" {AUTHORIZED_NAME}"))
        })
        .is_some_and(|blob| {
            !blob.is_empty()
                && blob
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        })
}

/// Make root's `keys` file agree with the server's `configuration`: exactly
/// one line of `authorized_key` for the administration key it names, none
/// when it names no key. Every other line stays byte for byte. The new file
/// is written whole beside the old one and moved over it, so any failure
/// leaves the old file, and with it a login that worked. A configuration
/// that cannot be trusted or names a bad key is a failure, never a removal.
/// A `keys` file or directory that is a link is somebody's own arrangement
/// and is left alone. `Ok` says what was done: `written`, `unchanged`,
/// `none` (no key and no file to change) or `linked`.
pub fn write_login(configuration: &Path, keys: &Path) -> Result<&'static str, &'static str> {
    let line = match configured(configuration)?.0 {
        Some(key) => Some(authorized_key(&key).ok_or("helper_unconfigured")?),
        None => None,
    };
    let dir = keys.parent().ok_or("login_storage")?;
    let link = |path: &Path| {
        std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
    };
    if link(dir) || link(keys) {
        return Ok("linked");
    }
    let (old, mode) = match std::fs::read(keys) {
        Ok(old) => (
            Some(old),
            std::fs::metadata(keys)
                .map_err(|_| "login_storage")?
                .permissions()
                .mode()
                & 0o644,
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, 0o600),
        Err(_) => return Err("login_storage"),
    };
    let mut new = Vec::new();
    for kept in old
        .as_deref()
        .unwrap_or_default()
        .split(|byte| *byte == b'\n')
        .filter(|kept| !managed(kept))
    {
        new.extend_from_slice(kept);
        new.push(b'\n');
    }
    // Splitting leaves one empty piece after a final newline, and one for an
    // empty file: that piece is no line.
    if old
        .as_deref()
        .is_none_or(|old| old.is_empty() || old.ends_with(b"\n"))
    {
        new.pop();
    }
    if let Some(line) = &line {
        new.extend_from_slice(line.as_bytes());
        new.push(b'\n');
    }
    match &old {
        Some(old) if *old == new => return Ok("unchanged"),
        None if line.is_none() => return Ok("none"),
        _ => {}
    }
    if !dir.is_dir() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| "login_storage")?;
    }
    let fresh = dir.join("authorized_keys.paranoid-new");
    let _ = std::fs::remove_file(&fresh);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&fresh)
        .and_then(|mut file| {
            file.write_all(&new)?;
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&fresh, keys));
    if written.is_err() {
        let _ = std::fs::remove_file(&fresh);
        return Err("login_storage");
    }
    Ok("written")
}

/// A look at the host that changes nothing, for an administrator whose
/// server does not answer: the build installed, whether each service runs,
/// the disk, the memory, whether the certificate has ended and whether
/// anything listens at the server's address.
pub fn diagnose(config: &Config, now: i64) -> Value {
    let services: serde_json::Map<String, Value> = SERVICES
        .iter()
        .map(|unit| {
            // `systemctl is-active` prints the state and exits non-zero for
            // anything but `active`.
            let state = config
                .read("systemctl", &["is-active", unit])
                .filter(|state| !state.is_empty() && state.bytes().all(|b| b.is_ascii_lowercase()))
                .unwrap_or_else(|| "unknown".into());
            ((*unit).to_owned(), json!(state))
        })
        .collect();
    let (total, free) = crate::status::filesystem(&config.root);
    let (memory, available) = std::fs::read_to_string("/proc/meminfo")
        .map(|text| crate::status::parse_meminfo(&text))
        .unwrap_or((0, 0));
    let certificate = config.root.join("etc/paranoid/tls/server.crt");
    let openssl = |arguments: &[&str]| {
        config
            .tool("openssl")
            .args(arguments)
            .arg(&certificate)
            .status()
            .ok()
            .and_then(|status| status.code())
    };
    // `-checkend` also exits with 1 for a file it cannot read as a
    // certificate: only one that parses can be said to have ended.
    let certificate = if !certificate.is_file() {
        "missing"
    } else if openssl(&["x509", "-noout", "-in"]) != Some(0) {
        "unknown"
    } else {
        match openssl(&["x509", "-checkend", "0", "-noout", "-in"]) {
            Some(0) => "valid",
            Some(1) => "ended",
            _ => "unknown",
        }
    };
    // The server on this machine, at the address it listens on: on a server
    // moved under its name the realm's address is another machine's.
    let listening = machine_address(config)
        .and_then(|address| {
            format!("{address}:38444")
                .parse::<std::net::SocketAddr>()
                .ok()
        })
        .is_some_and(|address| {
            std::net::TcpStream::connect_timeout(&address, Duration::from_secs(3)).is_ok()
        });
    json!({
        "command": "diagnose",
        "at": now,
        "state": "done",
        "release": installed_release(config),
        "services": services,
        "disk": {"free": free, "total": total},
        "memory": {"available": available, "total": memory},
        "certificate": certificate,
        "listening": listening,
    })
}

/// One request of the administrator's SSH login, from its first byte to the
/// end of what it asked for. The request is what the server would hand the
/// helper through its socket: one signed command, or the order of an update
/// followed by its payload. The helper answers with one line, `accepted` or
/// the refusal with the host's time (`at`), and after an accepted request
/// with a second line, `{"result": ...}`: what became of it, or what the
/// look at the host found. A reboot's result is written before the reboot.
/// Unlike the server, the phone outlives everything asked for here, so it
/// is told the end.
pub fn repair(
    source: &mut dyn RequestSource,
    out: &mut dyn Write,
    load: &dyn Fn() -> Result<Config, &'static str>,
    elapsed: &dyn Fn() -> Duration,
    clock: &dyn Fn() -> i64,
) -> std::io::Result<()> {
    let read = read_request_and_rest(source, elapsed, REQUEST_TIME);
    // The clock and the configuration are read once the whole request is
    // here: a request held back on an open login is as old as it is, and is
    // judged by the administration key the server has now, not by the one
    // it had when the login began.
    let now = clock();
    let mut say = |answer: Value| -> std::io::Result<()> {
        writeln!(out, "{answer}")?;
        out.flush()
    };
    let (line, rest, config) = match (read, load()) {
        (Ok((line, rest)), Ok(config)) => (line, rest, config),
        (Err(code), _) | (_, Err(code)) => return say(json!({"error": code, "at": now})),
    };
    if is_update(&line) {
        let accepted = update_lock(&config).and_then(|lock| {
            let update = accept_update(&line, &config, now)?;
            let payload = receive_payload(
                source,
                rest,
                &update,
                &config,
                elapsed,
                REQUEST_TIME + REPAIR_PAYLOAD_TIME,
            )?;
            Ok((update, payload, lock))
        });
        return match accepted {
            Ok((update, payload, lock)) => {
                // The payload is here and its nonce is spent: the update is
                // installed whatever becomes of the login, as a command is.
                let told = say(json!({"state": "accepted"}));
                // The payload may have been long on its way. Nothing is
                // installed for a key or a realm the server no longer has:
                // asked again under the installer's locks, which a handover
                // holds while it replaces the configuration.
                let current =
                    || load().is_ok_and(|now| now.key == config.key && now.realm == config.realm);
                let result = perform_update_if(&update, &payload, &config, now, &current);
                drop(lock);
                told?;
                say(json!({"result": result}))
            }
            // Said at once. Nothing more is read: unlike a socket, the login's
            // input can be left unread without losing the answer, and a phone
            // that keeps its side open must not wait for the refusal.
            Err(code) => say(json!({"error": code, "at": now})),
        };
    }
    // The lock of a command that changes the host is held until it is done.
    let (command, _held) = match accept_repair_held(&line, &config, now) {
        Ok(accepted) => accepted,
        Err(code) => return say(json!({"error": code, "at": now})),
    };
    // The action follows whatever becomes of the login: the nonce is spent,
    // and a phone that was sent `accepted` may or may not have read it.
    let told = say(json!({"state": "accepted"}));
    // A reboot is asked of systemd before its result is said, so the result
    // is what systemd answered; the login may end before the line arrives,
    // and then the server's status tells it later.
    let result = match command.command.as_str() {
        "diagnose" => diagnose(&config, now),
        // The login is the way the report travels: nothing is left on the host.
        "report" => json!({
            "command": "report", "at": now, "state": "done",
            "report": report(&config, now, &command.nonce),
        }),
        _ => perform(&command, &config, now),
    };
    told?;
    say(json!({"result": result}))
}

/// Read one request line within `budget`, measured by `elapsed` from the
/// moment the helper started. The budget is for the whole line: every read
/// waits only for what is left of it, and a line that is not complete when
/// it is spent is refused, however promptly its pieces came. `Err` is the
/// code to answer with; nothing is run for it.
pub fn read_request(
    source: &mut dyn RequestSource,
    elapsed: &dyn Fn() -> Duration,
    budget: Duration,
) -> Result<String, &'static str> {
    read_request_and_rest(source, elapsed, budget).map(|(line, _)| line)
}

/// `read_request` that also hands back the bytes that came after the line in
/// the same reads: the beginning of an update's payload.
pub fn read_request_and_rest(
    source: &mut dyn RequestSource,
    elapsed: &dyn Fn() -> Duration,
    budget: Duration,
) -> Result<(String, Vec<u8>), &'static str> {
    let mut rest = Vec::new();
    let mut line = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let spent = elapsed();
        if spent >= budget {
            return Err("request_timeout");
        }
        let read = match source.read(budget - spent, &mut chunk) {
            Ok(read) => read,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err("request_timeout")
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // The deadline could not be set, or the connection broke.
            Err(_) => return Err("request_unreadable"),
        };
        if read == 0 {
            break;
        }
        line.extend_from_slice(&chunk[..read]);
        if let Some(end) = line.iter().position(|byte| *byte == b'\n') {
            rest = line.split_off(end + 1);
            line.truncate(end);
            break;
        }
        if line.len() > REQUEST_LIMIT {
            return Err("command_invalid");
        }
    }
    // A read that came back at the very end of the budget is still late.
    if elapsed() > budget {
        return Err("request_timeout");
    }
    String::from_utf8(line)
        .map(|line| (line, rest))
        .map_err(|_| "command_invalid")
}

/// Close the connection the answer went out on. The one who asked has its
/// answer; what the helper does next is no longer its concern, and it may be
/// the one that gets restarted.
pub fn hang_up() {
    // SAFETY: shutting down and closing descriptor 1 touches no memory; the
    // helper writes nothing to its standard output afterwards.
    unsafe {
        libc::shutdown(1, libc::SHUT_RDWR);
        libc::close(1);
    }
}

/// Write the last result where the server can read it: whole, or not at all.
/// Every writer has a file of its own and only renames that one, so two
/// helpers that finish together leave one complete record, never a mix.
fn record(config: &Config, result: &Value) {
    let path = config.state.join("last.json");
    let new = config
        .state
        .join(format!("last.{}.new", uuid::Uuid::new_v4().simple()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&new)
        .and_then(|mut file| {
            file.write_all(result.to_string().as_bytes())?;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))
        })
        .and_then(|()| std::fs::rename(&new, &path));
    if written.is_err() {
        let _ = std::fs::remove_file(&new);
    }
}

/// An exclusive or shared lock on `file`, without waiting.
fn lock(file: &std::fs::File, exclusive: bool) -> bool {
    use std::os::fd::AsRawFd;
    let how = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    } | libc::LOCK_NB;
    // SAFETY: flock on a descriptor this function borrows touches no memory.
    unsafe { libc::flock(file.as_raw_fd(), how) == 0 }
}

/// What became of removing the installer's unpacked payload.
#[derive(Debug, PartialEq, Eq)]
enum Leftovers {
    /// Removed, or there was none.
    Gone,
    /// An installation is staging or running: its payload is in use and stays.
    Busy,
    Failed,
}

/// Remove the payload the installer's last job unpacked, under the
/// installer's own locks (`start.sh`, `clean.sh`): the stage lock is held
/// from before the check until after the removal, so no installation can
/// begin to stage in between, and a job that runs holds the job lock.
fn remove_install_leftovers(state: &Path) -> Leftovers {
    let run = state.join("run");
    if !run.exists() {
        return Leftovers::Gone;
    }
    let open = |name: &str| {
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(state.join(name))
    };
    let (Ok(stage), Ok(job)) = (open("stage.lock"), open("lock")) else {
        return Leftovers::Failed;
    };
    // Polls and host checks hold the stage lock for an instant; a start that
    // is staging holds it for longer than this.
    let mut staged = false;
    for _ in 0..30 {
        if lock(&stage, true) {
            staged = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !staged || !lock(&job, false) {
        return Leftovers::Busy;
    }
    match std::fs::remove_dir_all(&run) {
        Ok(()) => Leftovers::Gone,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Leftovers::Gone,
        Err(_) => Leftovers::Failed,
    }
    // Both locks are released when the files close, after the removal.
}

fn free(path: &Path) -> u64 {
    crate::status::filesystem(path).1
}

/// Run the action of an accepted command and record what became of it.
pub fn perform(command: &Command, config: &Config, now: i64) -> Value {
    // `at` is the host's clock when the helper accepted the command: the
    // administrator's page compares it with the server's own time, and a
    // phone's clock may be off.
    let result = |state: &str, freed: Option<u64>| json!({"command": command.command, "at": now, "state": state, "freed": freed});
    if command.command == "report" {
        // A report is no action on the host: the record of the last one,
        // which the status shows, stays as it is.
        let written = write_report(config, &report(config, now, &command.nonce));
        return result(if written { "done" } else { "failed" }, None);
    }
    // Recorded first: a reboot, and a restart of the server that asked, leave
    // nobody to hear the end.
    record(config, &result("running", None));
    let (done, freed) = match command.command.as_str() {
        "restart" => {
            let mut arguments = vec!["restart"];
            arguments.extend(SERVICES);
            (config.run("systemctl", &arguments), None)
        }
        "reboot" => {
            record(config, &result("done", None));
            // Marked before it is asked: once the system has taken a reboot
            // the mark is there, whatever becomes of this helper. Without
            // the mark nothing is asked (an update could begin under the
            // reboot); a `systemctl` that could not be started takes its own back.
            // A helper that died between the two leaves updates refused
            // until the next boot, which is what was being asked for.
            match mark_reboot(&config.volatile, &command.nonce) {
                Ok(mark) => {
                    // Only a program that never started takes the mark
                    // back. One that started may have been heard, whatever
                    // it answered and whatever became of waiting for it:
                    // its mark stays until the next boot.
                    match config.tool("systemctl").arg("reboot").spawn() {
                        Ok(mut asked) => (asked.wait().is_ok_and(|status| status.success()), None),
                        Err(_) => {
                            let _ = std::fs::remove_file(mark);
                            (false, None)
                        }
                    }
                }
                Err(_) => (false, None),
            }
        }
        "cleanup" => {
            let before = free(&config.root);
            // Each step is safe by itself and is tried whatever became of the
            // others; the cleanup is done only if every step it tried worked.
            // The journal's active files are closed first: vacuuming removes
            // archived files only.
            let journal = config.run("journalctl", &["--rotate", JOURNAL_KEEP]);
            let packages = config.run("apt-get", &["clean"]);
            // An installation in progress keeps its payload: that is no failure.
            let leftovers = remove_install_leftovers(&config.install_state) != Leftovers::Failed;
            (
                journal && packages && leftovers,
                Some(free(&config.root).saturating_sub(before)),
            )
        }
        _ => (false, None),
    };
    let result = result(if done { "done" } else { "failed" }, freed);
    record(config, &result);
    result
}

/// Check the order of an update. `Ok` is an order for a payload that may be
/// installed, once: signed by the administration key for this server, fresh,
/// and for a build that is not older than the one that runs.
pub fn accept_update(line: &str, config: &Config, now: i64) -> Result<Update, &'static str> {
    if line.len() > REQUEST_LIMIT {
        return Err("command_invalid");
    }
    let update: Update = serde_json::from_str(line.trim_end()).map_err(|_| "command_invalid")?;
    update.verify(&config.key, &config.realm, now)?;
    // Nobody is moved back to an older build than the one installed.
    if update.release < installed_release(config) {
        return Err("update_older");
    }
    match claim(&config.state, &update.nonce, now) {
        Ok(true) => Ok(update),
        Ok(false) => Err("command_replayed"),
        Err(_) => Err("helper_storage"),
    }
}

/// The build number of what is installed on this host: the greater of the
/// helper's own and the installed server's. They differ after an automatic
/// deployment, which replaces the server alone. The installed server is
/// asked itself (`paranoid-server release`), run without privileges and
/// without an environment, as the deployment receiver probes a binary: what
/// an automatic deployment brought never runs as root. A server that does
/// not answer with a number (one built before the question existed) counts
/// as the helper's build.
pub fn installed_release(config: &Config) -> u32 {
    let server = config.bin.join("paranoid-server");
    let reported = config
        .tool("runuser")
        .args(["-u", "paranoid", "--", "env", "-i"])
        .arg(&server)
        .arg("release")
        .stdout(std::process::Stdio::piped())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|text| {
            let text = text.trim();
            (!text.is_empty() && text.len() <= 9 && text.bytes().all(|b| b.is_ascii_digit()))
                .then(|| text.parse::<u32>().ok())
                .flatten()
        });
    reported.map_or(crate::RELEASE, |release| release.max(crate::RELEASE))
}

/// One update at a time on a host: the lock a helper holds from before it
/// reads an update's payload until that update is installed or given up.
/// The helper's socket takes several connections at once, and they share the
/// directory the payload is received into; without the lock a second order
/// could replace the file a first one has already verified. `update_busy`
/// when another update holds it.
///
/// A restart, a reboot and a cleanup hold a share of it while they run, so
/// an update does not begin under one of them either; and after a reboot
/// was asked of the system no update begins in this boot at all
/// (`reboot_pending`): the machine goes down a moment later, whoever asks.
pub fn update_lock(config: &Config) -> Result<std::fs::File, &'static str> {
    let file = lock_file(config)?;
    if !lock(&file, true) {
        return Err("update_busy");
    }
    if reboot_pending(&config.volatile) {
        return Err("reboot_pending");
    }
    Ok(file)
}

/// Take the payload of an accepted update from the connection into the
/// helper's own directory, which only root reads: `rest` is what already
/// came with the order's line. It must be exactly as long as the order says
/// and have the digest the administrator signed; then its path is returned.
pub fn receive_payload(
    source: &mut dyn RequestSource,
    rest: Vec<u8>,
    update: &Update,
    config: &Config,
    elapsed: &dyn Fn() -> Duration,
    budget: Duration,
) -> Result<PathBuf, &'static str> {
    use sha2::{Digest, Sha256};
    let dir = config.state.join("update");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|_| "helper_storage")?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "helper_storage")?;
    let path = dir.join("payload.tgz");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|_| "helper_storage")?;
    let mut hash = Sha256::new();
    let mut taken = 0u64;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut piece = rest;
    loop {
        taken += piece.len() as u64;
        if taken > update.size {
            return Err("payload_invalid");
        }
        hash.update(&piece);
        file.write_all(&piece).map_err(|_| "helper_storage")?;
        if taken == update.size {
            break;
        }
        let spent = elapsed();
        if spent >= budget {
            return Err("request_timeout");
        }
        let read = match source.read(budget - spent, &mut chunk) {
            Ok(0) => return Err("payload_invalid"),
            Ok(read) => read,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err("request_timeout")
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                piece = Vec::new();
                continue;
            }
            Err(_) => return Err("request_unreadable"),
        };
        piece = chunk[..read].to_vec();
    }
    let digest: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if digest != update.digest {
        return Err("payload_invalid");
    }
    file.sync_all().map_err(|_| "helper_storage")?;
    Ok(path)
}

/// Read what is left of a refused update's request and drop it, so that the
/// refusal reaches a sender that is still writing the payload: closing on
/// unread bytes would reset the connection and lose the answer. Bounded by
/// the largest payload and by the request's time.
pub fn discard_rest(
    source: &mut dyn RequestSource,
    elapsed: &dyn Fn() -> Duration,
    budget: Duration,
) {
    let mut chunk = vec![0u8; 64 * 1024];
    let mut dropped = 0u64;
    while dropped <= paranoid_key_protocol::admin_command::PAYLOAD_LIMIT {
        let spent = elapsed();
        if spent >= budget {
            return;
        }
        match source.read(budget - spent, &mut chunk) {
            Ok(0) => return,
            Ok(read) => dropped += read as u64,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// Install the payload of an accepted update and record what became of it.
///
/// The installer is the payload's own `install.sh`, run as it is run over
/// SSH: it keeps the server's keys, data, administrator and administration
/// key, replaces the binaries, restarts the services and checks that the
/// server answers. The binaries that ran before are kept beside the new ones
/// until then; if the installer fails they are put back and the server is
/// restarted on them. The installer's own locks are held throughout, so an
/// installation over SSH and an update from the app never run together.
pub fn perform_update(update: &Update, payload: &Path, config: &Config, now: i64) -> Value {
    perform_update_if(update, payload, config, now, &|| true)
}

/// `perform_update` that installs only while `current` holds, asked once
/// the installer's locks are taken and nothing else can change the host.
pub fn perform_update_if(
    update: &Update,
    payload: &Path,
    config: &Config,
    now: i64,
    current: &dyn Fn() -> bool,
) -> Value {
    let result = |state: &str| json!({"command": "update", "at": now, "state": state, "freed": null, "release": update.release});
    record(config, &result("running"));
    let done = install_payload(payload, update.release, config, current);
    if let Some(dir) = payload.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
    let result = result(if done { "done" } else { "failed" });
    record(config, &result);
    result
}

/// The IPv4 address in a realm `https://<address>:<port>`, as the installer
/// takes it with `--ip`.
fn realm_address(realm: &str) -> Option<String> {
    let host = realm.strip_prefix("https://")?.rsplit_once(':')?.0;
    host.parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|address| address.to_string())
}

/// The machine's address for the installer's `--ip`: the address the
/// server's configuration binds to (ADR-0057 point 3), which on a server
/// moved to another machine under its name is not the realm's. A
/// configuration that names none leaves the realm's; one whose bind address
/// is not `<IPv4>:38444` gives none.
fn machine_address(config: &Config) -> Option<String> {
    let text = std::fs::read_to_string(config.root.join("etc/paranoid/identity.env")).ok();
    let bind = text.as_deref().and_then(|text| {
        text.lines()
            .filter_map(|line| line.strip_prefix("PARANOID_BIND="))
            .next_back()
    });
    match bind {
        None => realm_address(&config.realm),
        Some(bind) => bind
            .parse::<std::net::SocketAddrV4>()
            .ok()
            .filter(|address| address.port() == 38444 && address.to_string() == bind)
            .map(|address| address.ip().to_string()),
    }
}

/// What the installer is given as `--ip`: nothing when the configuration
/// names the address the server listens on, which the installer then reads
/// itself under its lock (a run that changes it meanwhile is not undone);
/// the realm's address for a configuration that names none. `None` when
/// neither is of the installer's form.
fn installer_address(config: &Config) -> Option<Option<String>> {
    let text = std::fs::read_to_string(config.root.join("etc/paranoid/identity.env")).ok();
    let named = text
        .as_deref()
        .is_some_and(|text| text.lines().any(|line| line.starts_with("PARANOID_BIND=")));
    if named {
        machine_address(config).map(|_| None)
    } else {
        realm_address(&config.realm).map(Some)
    }
}

fn install_payload(
    payload: &Path,
    release: u32,
    config: &Config,
    current: &dyn Fn() -> bool,
) -> bool {
    let Some(dir) = payload.parent() else {
        return false;
    };
    // No installation may start or run meanwhile, and none may be running now.
    if std::fs::create_dir_all(&config.install_state).is_err() {
        return false;
    }
    let open = |name: &str| {
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(config.install_state.join(name))
    };
    let (Ok(stage), Ok(job)) = (open("stage.lock"), open("lock")) else {
        return false;
    };
    if !lock(&stage, true) || !lock(&job, true) {
        return false;
    }
    // Asked again now that nothing else can replace the server: while the
    // payload was on its way an automatic deployment, which takes the same
    // lock, may have brought a newer build than the one this order names.
    if release < installed_release(config) || !current() {
        return false;
    }
    let run = dir.join("run");
    if std::fs::create_dir_all(&run).is_err()
        || !config.run(
            "tar",
            &[
                "-xzf",
                &payload.to_string_lossy(),
                "-C",
                &run.to_string_lossy(),
                "--no-same-owner",
                "--no-same-permissions",
            ],
        )
        || !run.join("install.sh").is_file()
        || !run.join("paranoid-server").is_file()
    {
        return false;
    }
    // The address the server listens on, not the one the installer would
    // find by itself from the default route: on a host with several
    // addresses those differ. A configuration that names it leaves it to the
    // installer, which reads it under its lock; on a server moved under its
    // name it is not the realm's. The order was signed for this realm; the
    // server keeps it.
    let Some(address) = installer_address(config) else {
        return false;
    };
    // What runs now, kept until the new build has proved itself.
    let kept: Vec<(PathBuf, PathBuf)> = ["paranoid-server", "paranoid-helper"]
        .into_iter()
        .map(|name| {
            (
                config.bin.join(name),
                // A name of the helper's own: `paranoid-server.previous` is the
                // deployment receiver's saved fallback and stays as it is.
                config.bin.join(format!("{name}.before-update")),
            )
        })
        .filter(|(current, _)| current.is_file())
        .collect();
    for (current, previous) in &kept {
        if std::fs::copy(current, previous).is_err() {
            return false;
        }
    }
    // A new file each time: root's alone, whatever an earlier one was.
    let _ = std::fs::remove_file(config.state.join("update.log"));
    let log = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(config.state.join("update.log"))
        .ok();
    let mut installer = config.tool("bash");
    installer
        .current_dir(&run)
        .args(["./install.sh", "--binary", "./paranoid-server"]);
    if let Some(address) = &address {
        installer.args(["--ip", address]);
    }
    // The installer writes here whether it came to change the server.
    let changes = dir.join("changes");
    let _ = std::fs::remove_file(&changes);
    installer.env("PARANOID_INSTALL_CHANGES", &changes);
    if let Some(log) = log {
        if let Ok(copy) = log.try_clone() {
            installer.stdout(log).stderr(copy);
        }
    }
    let installed = installer.status().is_ok_and(|status| status.success());
    if installed {
        for (_, previous) in &kept {
            let _ = std::fs::remove_file(previous);
        }
        return true;
    }
    // An installer that says it refused before it changed anything left the
    // server running as it was. It is not restarted: one that lost a file it
    // needs to start (its key, say) still serves, and would not come back.
    // Anything else, also a file that cannot be read or an installer that
    // writes none, is a server that may have changed.
    if std::fs::read_to_string(&changes).is_ok_and(|said| said == "unchanged\n") {
        for (_, previous) in &kept {
            let _ = std::fs::remove_file(previous);
        }
        return false;
    }
    // The new build did not come up: back to the binaries that ran before,
    // each moved into place whole, and the server restarted on them.
    for (current, previous) in &kept {
        let _ = std::fs::rename(previous, current);
    }
    config.run("systemctl", &["restart", "paranoid-server.service"]);
    false
}

/// The helper's last command, for the administrator's status: `{command, at,
/// state, freed}`, or null when it never ran one, its record cannot be read,
/// or the last thing it did was an update. An update is told apart, in
/// `last_update`: an application built before updates existed reads `action`
/// and knows the three commands only.
#[cfg(test)]
pub(crate) fn last(state: &Path) -> Value {
    last_of(&record_of(state)).0
}

/// `action` and `update` of the status, from one reading of the helper's
/// record: the two fields of one answer never tell of different moments.
pub(crate) fn last_both(state: &Path) -> (Value, Value) {
    last_of(&record_of(state))
}

fn last_of(record: &Value) -> (Value, Value) {
    if record.is_null() {
        return (Value::Null, Value::Null);
    }
    if record["command"] == "update" {
        if !record["release"].is_u64() {
            return (Value::Null, Value::Null);
        }
        return (
            Value::Null,
            json!({"release": record["release"], "at": record["at"], "state": record["state"]}),
        );
    }
    (
        json!({"command": record["command"], "at": record["at"], "state": record["state"], "freed": record["freed"]}),
        Value::Null,
    )
}

/// The update the helper installed or tried to, when that was the last thing
/// it did: `{release, at, state}`, else null.
#[cfg(test)]
pub(crate) fn last_update(state: &Path) -> Value {
    last_of(&record_of(state)).1
}

/// The helper's record of the last thing it did, checked: `{command, at,
/// state, freed, release}` or null.
fn record_of(state: &Path) -> Value {
    let Ok(text) = std::fs::read_to_string(state.join("last.json")) else {
        return Value::Null;
    };
    if text.len() > 1024 {
        return Value::Null;
    }
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return Value::Null;
    };
    // Only what the status promises, in its types.
    let (Some(command), Some(at), Some(state)) = (
        value["command"].as_str(),
        value["at"].as_i64(),
        value["state"].as_str(),
    ) else {
        return Value::Null;
    };
    if !(paranoid_key_protocol::admin_command::COMMANDS.contains(&command) || command == "update")
        || !matches!(state, "running" | "done" | "failed")
    {
        return Value::Null;
    }
    json!({"command": command, "at": at, "state": state, "freed": value["freed"].as_u64(),
        "release": value["release"].as_u64().and_then(|release| u32::try_from(release).ok())})
}

/// The payload's digest and the number of the piece in the path of
/// `PUT /v3/admin/server/update/<digest>/<index>`; the piece itself is the
/// request's body, raw.
pub(crate) fn piece_path(path: &str) -> Option<(String, u32)> {
    let (digest, index) = path
        .strip_prefix("/v3/admin/server/update/")?
        .split_once('/')?;
    let parsed: u32 = index.parse().ok()?;
    if !paranoid_key_protocol::hex32(digest) || parsed.to_string() != index || parsed >= PIECES {
        return None;
    }
    Some((digest.to_owned(), parsed))
}

/// Whether a request line is the order of an update (it names a payload's
/// digest) and not a command.
pub fn is_update(line: &str) -> bool {
    serde_json::from_str::<Value>(line.trim_end()).is_ok_and(|value| value.get("digest").is_some())
}

/// How the server reaches the helper of its host.
pub struct Helper {
    /// The public administration key, to refuse a badly signed command
    /// before it reaches the helper.
    pub key: String,
    pub socket: PathBuf,
    pub state: PathBuf,
    /// The payload of an update while the administrator's phone uploads it.
    staged: std::sync::Mutex<Option<Staged>>,
}

/// The pieces of one payload, kept in memory until its order arrives. One
/// payload at a time: another digest starts over.
struct Staged {
    digest: String,
    pieces: std::collections::BTreeMap<u32, Vec<u8>>,
    since: std::time::Instant,
}

/// A piece of a payload is at most this long, and a payload has at most
/// `PIECES` of them.
pub(crate) const PIECE: usize = 1 << 20;
const PIECES: u32 = (paranoid_key_protocol::admin_command::PAYLOAD_LIMIT / PIECE as u64) as u32;
/// An upload nobody finished is dropped after this long.
const STAGED_FOR: Duration = Duration::from_secs(900);

impl Helper {
    pub fn new(key: String, socket: PathBuf, state: PathBuf) -> Self {
        Self {
            key,
            socket,
            state,
            staged: std::sync::Mutex::new(None),
        }
    }

    fn staged(&self) -> std::sync::MutexGuard<'_, Option<Staged>> {
        self.staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keep piece `index` of the payload with `digest`; returns how many bytes
    /// of that payload are held now.
    pub(crate) fn stage(
        &self,
        digest: &str,
        index: u32,
        piece: Vec<u8>,
    ) -> Result<u64, &'static str> {
        if !paranoid_key_protocol::hex32(digest)
            || index >= PIECES
            || piece.is_empty()
            || piece.len() > PIECE
        {
            return Err("payload_invalid");
        }
        let mut staged = self.staged();
        let stale = staged
            .as_ref()
            .is_some_and(|held| held.digest != digest || held.since.elapsed() > STAGED_FOR);
        if stale || staged.is_none() {
            *staged = Some(Staged {
                digest: digest.to_owned(),
                pieces: Default::default(),
                since: std::time::Instant::now(),
            });
        }
        let held = staged.as_mut().ok_or("payload_invalid")?;
        held.pieces.insert(index, piece);
        Ok(held.pieces.values().map(|piece| piece.len() as u64).sum())
    }

    /// The whole payload the order `update` is for, if every piece of it is
    /// here: the pieces in order without a gap, of the length and the digest
    /// the order names. The staging is emptied either way.
    pub(crate) fn take(&self, update: &Update) -> Result<Vec<u8>, &'static str> {
        use sha2::{Digest, Sha256};
        let held = {
            let mut staged = self.staged();
            // An order for another payload than the one being uploaded
            // (a delayed one, from another phone) leaves the upload alone.
            if staged
                .as_ref()
                .is_some_and(|held| held.digest != update.digest)
            {
                return Err("payload_invalid");
            }
            staged.take().ok_or("payload_invalid")?
        };
        if held.since.elapsed() > STAGED_FOR {
            return Err("payload_invalid");
        }
        let mut payload = Vec::with_capacity(update.size as usize);
        for (expected, (index, piece)) in held.pieces.into_iter().enumerate() {
            if index as usize != expected {
                return Err("payload_invalid");
            }
            payload.extend_from_slice(&piece);
        }
        let digest: String = Sha256::digest(&payload)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if payload.len() as u64 != update.size || digest != update.digest {
            return Err("payload_invalid");
        }
        Ok(payload)
    }
}

/// The codes the helper may answer with; anything else is a failed helper.
const REFUSALS: [&str; 12] = [
    "update_older",
    "update_busy",
    "reboot_pending",
    "payload_invalid",
    "request_timeout",
    "helper_unconfigured",
    "command_unknown",
    "command_invalid",
    "command_stale",
    "command_signature",
    "command_replayed",
    "helper_storage",
];

/// Hand a command to the helper and wait for its answer.
pub(crate) async fn submit(socket: &Path, command: &Command) -> Result<(), &'static str> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let exchange = async {
        // No socket is a host whose helper is not set up or was removed; any
        // other failure may pass.
        let mut stream =
            tokio::net::UnixStream::connect(socket)
                .await
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => "helper_missing",
                    _ => "helper_unavailable",
                })?;
        let mut line = serde_json::to_string(command).map_err(|_| "command_invalid")?;
        line.push('\n');
        stream
            .write_all(line.as_bytes())
            .await
            .map_err(|_| "helper_unavailable")?;
        stream.shutdown().await.map_err(|_| "helper_unavailable")?;
        // The answer is one short line. The helper goes on to act after it,
        // so the end of the line is awaited, never the end of the connection.
        let mut answer = Vec::new();
        let mut byte = [0u8; 1];
        while answer.len() < 1024 {
            match stream.read(&mut byte).await {
                Ok(1) if byte[0] != b'\n' => answer.push(byte[0]),
                Ok(_) => break,
                Err(_) => return Err("helper_unavailable"),
            }
        }
        let answer: Value = serde_json::from_slice(&answer).map_err(|_| "helper_unavailable")?;
        if answer["state"] == "accepted" {
            return Ok(());
        }
        Err(REFUSALS
            .into_iter()
            .find(|code| answer["error"] == *code)
            .unwrap_or("helper_unavailable"))
    };
    tokio::time::timeout(Duration::from_secs(5), exchange)
        .await
        .unwrap_or(Err("helper_unavailable"))
}

/// Hand an update and its payload to the helper and wait for its answer:
/// the order's line, then the payload's bytes on the same connection. The
/// helper answers once it holds the whole payload and has checked it against
/// the order.
pub(crate) async fn submit_update(
    socket: &Path,
    update: &Update,
    payload: &[u8],
) -> Result<(), &'static str> {
    submit_update_within(socket, update, payload, HANDOVER).await
}

async fn submit_update_within(
    socket: &Path,
    update: &Update,
    payload: &[u8],
    budget: Duration,
) -> Result<(), &'static str> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let exchange = async {
        let mut stream =
            tokio::net::UnixStream::connect(socket)
                .await
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => "helper_missing",
                    _ => "helper_unavailable",
                })?;
        let mut line = serde_json::to_string(update).map_err(|_| "command_invalid")?;
        line.push('\n');
        stream
            .write_all(line.as_bytes())
            .await
            .map_err(|_| "helper_unavailable")?;
        stream
            .write_all(payload)
            .await
            .map_err(|_| "helper_unavailable")?;
        stream.shutdown().await.map_err(|_| "helper_unavailable")?;
        let mut answer = Vec::new();
        let mut byte = [0u8; 1];
        while answer.len() < 1024 {
            match stream.read(&mut byte).await {
                Ok(1) if byte[0] != b'\n' => answer.push(byte[0]),
                Ok(_) => break,
                Err(_) => return Err("helper_unavailable"),
            }
        }
        let answer: Value = serde_json::from_slice(&answer).map_err(|_| "helper_unavailable")?;
        if answer["state"] == "accepted" {
            return Ok(());
        }
        Err(REFUSALS
            .into_iter()
            .find(|code| answer["error"] == *code)
            .unwrap_or("helper_unavailable"))
    };
    tokio::time::timeout(budget, exchange)
        .await
        .unwrap_or(Err("helper_unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use paranoid_key_protocol::admin_command::AdminKey;

    const REALM: &str = "https://203.0.113.7:38444";
    /// The nonces are files, forgotten by their real age: the tests run on the real clock.
    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    struct Stand {
        dir: PathBuf,
        key: AdminKey,
        config: Config,
    }

    impl Drop for Stand {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// A helper whose programs are stand-ins that write down how they were
    /// called. `failing` names programs that fail.
    fn stand(failing: &[&str]) -> Stand {
        let dir = std::env::temp_dir().join(format!("paranoid-helper-{}", uuid::Uuid::new_v4()));
        let tools = dir.join("tools");
        std::fs::create_dir_all(&tools).unwrap();
        for tool in ["systemctl", "journalctl", "apt-get"] {
            let exit = if failing.contains(&tool) { 1 } else { 0 };
            let script = format!(
                "#!/bin/sh\necho \"{tool} $*\" >> '{}'\ncase \"$*\" in *is-active*) grep -qx \"$2\" '{}' 2>/dev/null && echo active && exit 0; echo inactive; exit 3 ;; esac\nexit {exit}\n",
                dir.join("calls").display(),
                dir.join("active").display()
            );
            let path = tools.join(tool);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // An update unpacks with the real tar and runs the payload's installer
        // with `bash`: the stand-in installer replaces the binaries, as the
        // real one does, and fails while `install-fails` exists; while
        // `install-refuses` exists it stops before it changes anything, and
        // while `install-silent` exists it does not say what it came to.
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for (tool, script) in [
            ("tar", "#!/bin/sh\nexec /usr/bin/tar \"$@\"\n".to_owned()),
            (
                "openssl",
                "#!/bin/sh\nexec /usr/bin/openssl \"$@\"\n".to_owned(),
            ),
            (
                "bash",
                format!(
                    "#!/bin/sh\necho \"bash $* in $(basename \"$PWD\")\" >> '{calls}'\n[ -e '{silent}' ] || echo unchanged > \"$PARANOID_INSTALL_CHANGES\"\n[ -e '{refuses}' ] && exit 2\n[ -e '{silent}' ] || echo changed > \"$PARANOID_INSTALL_CHANGES\"\necho new-server > '{bin}/paranoid-server'\necho new-helper > '{bin}/paranoid-helper'\n[ -e '{fails}' ] && exit 1\nexit 0\n",
                    calls = dir.join("calls").display(),
                    bin = bin.display(),
                    refuses = dir.join("install-refuses").display(),
                    silent = dir.join("install-silent").display(),
                    fails = dir.join("install-fails").display()
                ),
            ),
        ] {
            let path = tools.join(tool);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let key = AdminKey::derive(&[7u8; 16]).unwrap();
        let config = Config {
            key: key.public(),
            realm: REALM.into(),
            state: dir.join("state"),
            tools: Some(tools),
            root: dir.clone(),
            install_state: dir.join("install"),
            volatile: dir.join("volatile"),
            bin: dir.join("bin"),
        };
        std::fs::create_dir_all(&config.state).unwrap();
        Stand { dir, key, config }
    }

    fn calls(stand: &Stand) -> Vec<String> {
        std::fs::read_to_string(stand.dir.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn line(stand: &Stand, command: &str, nonce: &str) -> String {
        serde_json::to_string(&stand.key.sign(REALM, command, now(), nonce).unwrap()).unwrap()
    }

    #[test]
    fn a_signed_command_runs_once() {
        let stand = stand(&[]);
        let at = now();
        let request = line(&stand, "restart", &"a".repeat(32));
        let accepted = accept(&request, &stand.config, at);
        assert_eq!(answer(&accepted), r#"{"state":"accepted"}"#);
        perform(&accepted.unwrap(), &stand.config, at);
        assert_eq!(
            calls(&stand),
            ["systemctl restart paranoid-postgres.service paranoid-turn.service paranoid-server.service"]
        );
        assert_eq!(
            last(&stand.config.state),
            json!({"command":"restart","at":at,"state":"done","freed":null})
        );
        // The same line again, also a moment later, is a replay.
        let again = accept(&request, &stand.config, at + 5);
        assert_eq!(answer(&again), r#"{"error":"command_replayed"}"#);
        assert_eq!(calls(&stand).len(), 1);
    }

    #[test]
    fn nothing_runs_for_a_command_the_helper_does_not_accept() {
        let stand = stand(&[]);
        let other = AdminKey::derive(&[9u8; 16]).unwrap();
        let nonce = "b".repeat(32);
        let foreign =
            serde_json::to_string(&other.sign(REALM, "reboot", now(), &nonce).unwrap()).unwrap();
        let elsewhere = serde_json::to_string(
            &stand
                .key
                .sign("https://203.0.113.8:38444", "reboot", now(), &nonce)
                .unwrap(),
        )
        .unwrap();
        let old = serde_json::to_string(
            &stand
                .key
                .sign(REALM, "reboot", now() - WINDOW - 1, &nonce)
                .unwrap(),
        )
        .unwrap();
        let mut forged: Value = serde_json::from_str(&line(&stand, "cleanup", &nonce)).unwrap();
        forged["command"] = json!("reboot");
        for (request, code) in [
            (foreign, "command_signature"),
            (elsewhere, "command_signature"),
            (old, "command_stale"),
            (forged.to_string(), "command_signature"),
            ("{}".to_owned(), "command_invalid"),
            ("rm -rf /".to_owned(), "command_invalid"),
            (
                json!({"command":"shell","issued":now(),"nonce":nonce,"signature":"x"}).to_string(),
                "command_unknown",
            ),
            ("x".repeat(REQUEST_LIMIT + 1), "command_invalid"),
        ] {
            assert_eq!(
                accept(&request, &stand.config, now()).err(),
                Some(code),
                "{request}"
            );
        }
        assert_eq!(calls(&stand), Vec::<String>::new());
        assert_eq!(last(&stand.config.state), Value::Null);
        // A refused command did not use its nonce up.
        assert!(accept(&line(&stand, "cleanup", &nonce), &stand.config, now()).is_ok());
    }

    /// A source that hands out `pieces`, each read taking `step` of a clock
    /// the test owns.
    struct Slow<'a> {
        pieces: Vec<&'a [u8]>,
        step: Duration,
        clock: &'a std::cell::Cell<Duration>,
        waits: Vec<Duration>,
    }

    impl RequestSource for Slow<'_> {
        fn read(&mut self, wait: Duration, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.waits.push(wait);
            if self.step > wait {
                // The piece would come later than this read may wait.
                self.clock.set(self.clock.get() + wait);
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            self.clock.set(self.clock.get() + self.step);
            if self.pieces.is_empty() {
                return Ok(0);
            }
            let piece = self.pieces.remove(0);
            buffer[..piece.len()].copy_from_slice(piece);
            Ok(piece.len())
        }
    }

    #[test]
    fn the_whole_request_has_one_deadline() {
        let stand = stand(&[]);
        let request = line(&stand, "restart", &"9".repeat(32));
        let bytes = format!("{request}\n").into_bytes();
        let budget = Duration::from_secs(10);
        let read = |pieces: Vec<&[u8]>, step: u64| {
            let clock = std::cell::Cell::new(Duration::ZERO);
            let mut source = Slow {
                pieces,
                step: Duration::from_secs(step),
                clock: &clock,
                waits: Vec::new(),
            };
            let result = read_request(&mut source, &|| clock.get(), budget);
            (result, source.waits, clock.get())
        };
        // In one piece, and in three prompt ones: the line, without its end.
        let (result, _, _) = read(vec![&bytes], 1);
        assert_eq!(result.as_deref(), Ok(request.as_str()));
        let third = bytes.len() / 3;
        let (result, waits, _) = read(
            vec![
                &bytes[..third],
                &bytes[third..2 * third],
                &bytes[2 * third..],
            ],
            3,
        );
        assert_eq!(result.as_deref(), Ok(request.as_str()));
        // Each read may wait only for what is left of the one budget.
        assert_eq!(
            waits,
            [
                Duration::from_secs(10),
                Duration::from_secs(7),
                Duration::from_secs(4)
            ]
        );

        // Every read is well within ten seconds, the request as a whole is
        // not: four seconds a piece, and the line needs four pieces.
        let quarter = bytes.len() / 4;
        let pieces = vec![
            &bytes[..quarter],
            &bytes[quarter..2 * quarter],
            &bytes[2 * quarter..3 * quarter],
            &bytes[3 * quarter..],
        ];
        let (result, waits, spent) = read(pieces, 4);
        assert_eq!(result, Err("request_timeout"));
        // It stopped at the deadline: the third read waited for the last two
        // seconds only, and there was no fourth.
        assert_eq!(
            waits,
            [
                Duration::from_secs(10),
                Duration::from_secs(6),
                Duration::from_secs(2)
            ]
        );
        assert_eq!(spent, budget);
        // Nothing was accepted, so nothing ran and the nonce is unused.
        assert_eq!(calls(&stand), Vec::<String>::new());
        assert!(accept(&request, &stand.config, now()).is_ok());

        // Silence, a line without an end, too long a line, a broken source.
        assert_eq!(read(vec![], 11).0, Err("request_timeout"));
        let (result, _, _) = read(vec![b"{\"command\""], 1);
        assert_eq!(result.as_deref(), Ok("{\"command\""));
        let long = vec![b'x'; 512];
        assert_eq!(read(vec![&long; 9], 0).0, Err("command_invalid"));
        struct Broken;
        impl RequestSource for Broken {
            fn read(&mut self, _: Duration, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::InvalidInput.into())
            }
        }
        assert_eq!(
            read_request(&mut Broken, &|| Duration::ZERO, budget),
            Err("request_unreadable")
        );
    }

    #[test]
    fn a_reboot_is_recorded_before_it_happens() {
        let stand = stand(&[]);
        let accepted = accept(
            &line(&stand, "reboot", &"c".repeat(32)),
            &stand.config,
            now(),
        )
        .unwrap();
        perform(&accepted, &stand.config, now());
        assert_eq!(calls(&stand), ["systemctl reboot"]);
        assert_eq!(last(&stand.config.state)["state"], "done");
    }

    fn cleanup(stand: &Stand, nonce: char) -> Value {
        let accepted = accept(
            &line(stand, "cleanup", &nonce.to_string().repeat(32)),
            &stand.config,
            now(),
        )
        .unwrap();
        perform(&accepted, &stand.config, now());
        last(&stand.config.state)
    }

    fn leave_payload(stand: &Stand) -> PathBuf {
        let run = stand.config.install_state.join("run");
        std::fs::create_dir_all(run.join("deep")).unwrap();
        std::fs::write(run.join("payload.tar.gz"), b"payload").unwrap();
        run
    }

    #[test]
    fn a_cleanup_frees_what_is_safe_to_free() {
        let stand = stand(&[]);
        let run = leave_payload(&stand);
        let result = cleanup(&stand, 'd');
        // The journal's active files are closed before the archived ones are cut.
        assert_eq!(
            calls(&stand),
            ["journalctl --rotate --vacuum-size=100M", "apt-get clean"]
        );
        assert!(!run.exists());
        assert_eq!(
            (&result["command"], &result["state"]),
            (&json!("cleanup"), &json!("done"))
        );
        assert!(result["freed"].is_u64());
        // Nothing left behind by an installation is nothing to fail on.
        assert_eq!(cleanup(&stand, 'e')["state"], "done");
    }

    #[test]
    fn a_cleanup_that_could_not_do_a_step_says_so_and_does_the_others() {
        for failing in ["journalctl", "apt-get"] {
            let stand = stand(&[failing]);
            let run = leave_payload(&stand);
            assert_eq!(cleanup(&stand, 'd')["state"], "failed", "{failing}");
            // The other steps were still tried.
            assert_eq!(calls(&stand).len(), 2, "{failing}");
            assert!(!run.exists(), "{failing}");
        }
        // A payload that cannot be removed: its directory is not writable.
        let stand = stand(&[]);
        let run = leave_payload(&stand);
        let state = &stand.config.install_state;
        std::fs::set_permissions(state, std::fs::Permissions::from_mode(0o500)).unwrap();
        // Root removes it all the same; the check is for everybody else.
        let root = std::fs::write(state.join("probe"), b"").is_ok();
        if !root {
            assert_eq!(cleanup(&stand, 'd')["state"], "failed");
            assert!(run.exists());
            assert_eq!(calls(&stand).len(), 2);
        }
        std::fs::set_permissions(state, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn a_cleanup_leaves_the_payload_of_an_installation_in_progress() {
        // Staging: the installer holds the stage lock while it copies and unpacks.
        let stand = stand(&[]);
        let run = leave_payload(&stand);
        let staging = std::fs::File::create(stand.config.install_state.join("stage.lock")).unwrap();
        assert!(lock(&staging, true));
        assert_eq!(
            remove_install_leftovers(&stand.config.install_state),
            Leftovers::Busy
        );
        assert!(run.join("payload.tar.gz").exists());
        // Busy is no failure of the cleanup.
        assert_eq!(cleanup(&stand, 'd')["state"], "done");
        assert!(run.exists());
        drop(staging);
        // Running: the job holds the job lock.
        let job = std::fs::File::create(stand.config.install_state.join("lock")).unwrap();
        assert!(lock(&job, true));
        assert_eq!(
            remove_install_leftovers(&stand.config.install_state),
            Leftovers::Busy
        );
        assert!(run.exists());
        drop(job);
        // Neither: the payload goes.
        assert_eq!(
            remove_install_leftovers(&stand.config.install_state),
            Leftovers::Gone
        );
        assert!(!run.exists());
    }

    #[test]
    fn two_helpers_that_finish_together_leave_one_whole_record() {
        let stand = stand(&[]);
        let short = json!({"command":"restart","at":1,"state":"done","freed":null});
        let long = json!({"command":"cleanup","at":1_800_000_000,"state":"done","freed":123_456_789_012u64});
        let config = &stand.config;
        std::thread::scope(|scope| {
            for result in [&short, &long] {
                scope.spawn(move || {
                    for _ in 0..300 {
                        record(config, result);
                    }
                });
            }
            scope.spawn(|| {
                for _ in 0..600 {
                    // Whatever a reader sees is one of the two records, whole.
                    if let Ok(text) = std::fs::read_to_string(config.state.join("last.json")) {
                        let seen: Value = serde_json::from_str(&text).expect("a whole record");
                        assert!(seen == short || seen == long, "{seen}");
                    }
                }
            });
        });
        // No writer left its temporary file behind.
        let left: Vec<_> = std::fs::read_dir(&config.state)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".new"))
            .collect();
        assert_eq!(left, Vec::<String>::new());
    }

    #[test]
    fn a_failed_action_is_recorded_as_failed() {
        let stand = stand(&["systemctl"]);
        let accepted = accept(
            &line(&stand, "restart", &"e".repeat(32)),
            &stand.config,
            now(),
        )
        .unwrap();
        perform(&accepted, &stand.config, now());
        assert_eq!(last(&stand.config.state)["state"], "failed");
    }

    #[test]
    fn a_record_that_is_not_the_helpers_is_not_passed_on() {
        let stand = stand(&[]);
        for bad in [
            "not json".to_owned(),
            json!({"command":"shell","at":1,"state":"done"}).to_string(),
            json!({"command":"restart","at":1,"state":"<b>"}).to_string(),
            json!({"command":"restart","state":"done"}).to_string(),
            "x".repeat(2000),
        ] {
            std::fs::write(stand.config.state.join("last.json"), bad).unwrap();
            assert_eq!(last(&stand.config.state), Value::Null);
        }
    }

    #[test]
    fn old_nonces_are_forgotten_and_fresh_ones_kept() {
        let stand = stand(&[]);
        assert!(claim(&stand.config.state, &"1".repeat(32), now()).unwrap());
        assert!(!claim(&stand.config.state, &"1".repeat(32), now()).unwrap());
        // An hour later it is gone.
        let later = now() + 3600;
        assert!(claim(&stand.config.state, &"2".repeat(32), later).unwrap());
        assert!(!stand
            .config
            .state
            .join("used")
            .join("1".repeat(32))
            .exists());
    }

    #[tokio::test]
    async fn the_server_hands_a_command_over_the_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let stand = stand(&[]);
        let socket = stand.dir.join("socket");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let config_key = stand.config.key.clone();
        let state = stand.config.state.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = String::new();
                stream.read_to_string(&mut request).await.unwrap();
                let config = Config {
                    key: config_key.clone(),
                    realm: REALM.into(),
                    state: state.clone(),
                    tools: None,
                    root: PathBuf::from("/"),
                    install_state: PathBuf::from("/nonexistent"),
                    volatile: PathBuf::from("/nonexistent"),
                    bin: PathBuf::from("/nonexistent"),
                };
                let reply = answer(&accept(&request, &config, now()));
                stream.write_all(reply.as_bytes()).await.unwrap();
                stream.write_all(b"\n").await.unwrap();
                // The real helper acts now, with the connection still open:
                // the server must not wait for its end.
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    drop(stream);
                });
            }
        });
        let command = stand
            .key
            .sign(REALM, "cleanup", now(), &"f".repeat(32))
            .unwrap();
        let asked = std::time::Instant::now();
        assert_eq!(submit(&socket, &command).await, Ok(()));
        assert_eq!(submit(&socket, &command).await, Err("command_replayed"));
        assert!(
            asked.elapsed() < Duration::from_secs(4),
            "the answer came with its line, not with the end of the action"
        );
        // No socket at all is a host without the helper; a socket nobody
        // listens on is a helper that does not answer now.
        assert_eq!(
            submit(&stand.dir.join("no-socket"), &command).await,
            Err("helper_missing")
        );
        let dead = stand.dir.join("dead-socket");
        drop(tokio::net::UnixListener::bind(&dead).unwrap());
        assert_eq!(submit(&dead, &command).await, Err("helper_unavailable"));
    }

    /// A server payload as the apps carry it: `install.sh` and the binary.
    fn payload(stand: &Stand) -> Vec<u8> {
        let source = stand.dir.join("payload-source");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("install.sh"), "#!/bin/sh\n").unwrap();
        std::fs::write(source.join("paranoid-server"), "binary").unwrap();
        let archive = stand.dir.join("payload.tgz");
        assert!(std::process::Command::new("tar")
            .args(["-czf"])
            .arg(&archive)
            .arg("-C")
            .arg(&source)
            .args(["install.sh", "paranoid-server"])
            .status()
            .unwrap()
            .success());
        std::fs::read(archive).unwrap()
    }

    fn digest(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn order(stand: &Stand, bytes: &[u8], release: u32, nonce: char) -> Update {
        stand
            .key
            .sign_update(
                REALM,
                release,
                &digest(bytes),
                bytes.len() as u64,
                now(),
                &nonce.to_string().repeat(32),
            )
            .unwrap()
    }

    /// A source that hands out `pieces` at once.
    struct Pieces(Vec<Vec<u8>>);
    impl RequestSource for Pieces {
        fn read(&mut self, _: Duration, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            let piece = self.0.remove(0);
            buffer[..piece.len()].copy_from_slice(&piece);
            Ok(piece.len())
        }
    }

    fn receive(
        stand: &Stand,
        update: &Update,
        rest: &[u8],
        pieces: &[&[u8]],
    ) -> Result<PathBuf, &'static str> {
        receive_payload(
            &mut Pieces(pieces.iter().map(|piece| piece.to_vec()).collect()),
            rest.to_vec(),
            update,
            &stand.config,
            &|| Duration::ZERO,
            PAYLOAD_TIME,
        )
    }

    /// `take` once nothing holds the lock for a moment only: a child that
    /// another test's thread forked holds every descriptor of the process
    /// until it executes its program. In tests only.
    fn settled<T>(take: impl Fn() -> Result<T, &'static str>) -> Result<T, &'static str> {
        for _ in 0..500 {
            match take() {
                Err("update_busy") => std::thread::sleep(Duration::from_millis(10)),
                other => return other,
            }
        }
        take()
    }

    #[test]
    fn nothing_changes_the_host_under_an_update() {
        let stand = stand(&[]);
        let installing = update_lock(&stand.config).unwrap();
        for (command, nonce) in [("reboot", 'a'), ("restart", 'b'), ("cleanup", 'c')] {
            let request = line(&stand, command, &nonce.to_string().repeat(32));
            assert_eq!(
                accept(&request, &stand.config, now()).err(),
                Some("update_busy"),
                "{command}"
            );
            assert_eq!(
                accept_repair(&request, &stand.config, now()).err(),
                Some("update_busy"),
                "{command}"
            );
        }
        // A report changes nothing on the host and is taken as ever.
        assert!(accept(
            &line(&stand, "report", &"d".repeat(32)),
            &stand.config,
            now()
        )
        .is_ok());
        drop(installing);
        // The refusal spent no nonce: the same signed request is taken once the update is over,
        // and while it is performed no update begins.
        let request = line(&stand, "reboot", &"a".repeat(32));
        let (command, held) = settled(|| accept_held(&request, &stand.config, now())).unwrap();
        assert_eq!(command.command, "reboot");
        assert!(held.is_some());
        assert_eq!(update_lock(&stand.config).err(), Some("update_busy"));
        // Commands share the lock: a restart that hangs does not keep a reboot out.
        let other = accept_held(
            &line(&stand, "restart", &"e".repeat(32)),
            &stand.config,
            now(),
        );
        assert!(other.is_ok());
        drop(other);
        drop(held);
        assert_eq!(
            accept(&request, &stand.config, now()).err(),
            Some("command_replayed")
        );
        assert!(calls(&stand).is_empty());
        // A request already taken and sent again under an update is told that it was taken.
        let installing = settled(|| update_lock(&stand.config)).unwrap();
        assert_eq!(
            accept(&request, &stand.config, now()).err(),
            Some("command_replayed")
        );
        drop(installing);
    }

    #[test]
    fn no_update_begins_once_a_reboot_was_asked() {
        let stand = stand(&[]);
        let accepted = accept(
            &line(&stand, "reboot", &"a".repeat(32)),
            &stand.config,
            now(),
        )
        .unwrap();
        perform(&accepted, &stand.config, now());
        assert_eq!(calls(&stand), ["systemctl reboot"]);
        // The helper that asked is gone and the machine is still up.
        assert_eq!(
            settled(|| update_lock(&stand.config)).err(),
            Some("reboot_pending")
        );
        // Asked again in the same boot and refused by the system: the first asking still stands.
        let systemctl = stand.config.tools.as_ref().unwrap().join("systemctl");
        let working = std::fs::read(&systemctl).unwrap();
        std::fs::write(&systemctl, "#!/bin/sh\nexit 1\n").unwrap();
        let again = accept(
            &line(&stand, "reboot", &"c".repeat(32)),
            &stand.config,
            now(),
        )
        .unwrap();
        assert_eq!(
            perform(&again, &stand.config, now())["state"],
            json!("failed")
        );
        assert_eq!(
            settled(|| update_lock(&stand.config)).err(),
            Some("reboot_pending")
        );
        // The system empties the directory at boot: after the reboot nothing is pending.
        std::fs::remove_dir_all(&stand.config.volatile).unwrap();
        assert!(settled(|| update_lock(&stand.config)).is_ok());
        // Marks that cannot be read are no proof that nothing is pending.
        std::fs::create_dir_all(&stand.config.volatile).unwrap();
        std::fs::write(stand.config.volatile.join("reboot"), "not a directory").unwrap();
        assert_eq!(
            settled(|| update_lock(&stand.config)).err(),
            Some("reboot_pending")
        );
        // And without a mark no reboot is asked of the system at all.
        std::fs::write(&systemctl, working).unwrap();
        let unmarked = accept(
            &line(&stand, "reboot", &"d".repeat(32)),
            &stand.config,
            now(),
        )
        .unwrap();
        assert_eq!(
            perform(&unmarked, &stand.config, now())["state"],
            json!("failed")
        );
        assert_eq!(calls(&stand), ["systemctl reboot"]);
        // A `systemctl` that was killed before it answered may have been heard: its mark stays.
        let killed = self::stand(&[]);
        std::fs::write(
            killed.config.tools.as_ref().unwrap().join("systemctl"),
            "#!/bin/sh\nkill -9 $$\n",
        )
        .unwrap();
        let accepted = accept(
            &line(&killed, "reboot", &"e".repeat(32)),
            &killed.config,
            now(),
        )
        .unwrap();
        assert_eq!(
            perform(&accepted, &killed.config, now())["state"],
            json!("failed")
        );
        assert_eq!(
            settled(|| update_lock(&killed.config)).err(),
            Some("reboot_pending")
        );
        // So does one that ran and failed: the system may have taken the reboot all the same.
        let failing = self::stand(&["systemctl"]);
        let accepted = accept(
            &line(&failing, "reboot", &"b".repeat(32)),
            &failing.config,
            now(),
        )
        .unwrap();
        assert_eq!(
            perform(&accepted, &failing.config, now())["state"],
            json!("failed")
        );
        assert_eq!(
            settled(|| update_lock(&failing.config)).err(),
            Some("reboot_pending")
        );
        // Only a `systemctl` that could not be started was surely not heard.
        let absent = self::stand(&[]);
        std::fs::remove_file(absent.config.tools.as_ref().unwrap().join("systemctl")).unwrap();
        let accepted = accept(
            &line(&absent, "reboot", &"f".repeat(32)),
            &absent.config,
            now(),
        )
        .unwrap();
        assert_eq!(
            perform(&accepted, &absent.config, now())["state"],
            json!("failed")
        );
        assert!(settled(|| update_lock(&absent.config)).is_ok());
    }

    #[test]
    fn one_update_at_a_time() {
        let stand = stand(&[]);
        let held = update_lock(&stand.config).unwrap();
        assert_eq!(update_lock(&stand.config).err(), Some("update_busy"));
        drop(held);
        // A child another test's thread forked meanwhile holds the lock's
        // descriptor until it executes its program: a moment, in tests only.
        let mut free = false;
        for _ in 0..500 {
            free = update_lock(&stand.config).is_ok();
            if free {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(free);
    }

    #[test]
    fn the_rest_of_a_refused_update_is_read_and_dropped() {
        let mut source = Pieces(vec![vec![1u8; 1000], vec![2u8; 50_000], vec![3u8; 7]]);
        discard_rest(&mut source, &|| Duration::ZERO, PAYLOAD_TIME);
        assert!(source.0.is_empty());
        // Not past its time, and not without end.
        let mut late = Pieces(vec![vec![1u8; 10]]);
        discard_rest(&mut late, &|| PAYLOAD_TIME, PAYLOAD_TIME);
        assert_eq!(late.0.len(), 1);
        struct Endless(u64);
        impl RequestSource for Endless {
            fn read(&mut self, _: Duration, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.0 += buffer.len() as u64;
                Ok(buffer.len())
            }
        }
        let mut endless = Endless(0);
        discard_rest(&mut endless, &|| Duration::ZERO, PAYLOAD_TIME);
        assert!(endless.0 <= paranoid_key_protocol::admin_command::PAYLOAD_LIMIT + 2 * 64 * 1024);
    }

    #[test]
    fn an_update_is_accepted_only_for_this_build_or_a_newer_one() {
        let stand = stand(&[]);
        let bytes = payload(&stand);
        let line = |update: &Update| serde_json::to_string(update).unwrap();
        assert!(is_update(&line(&order(
            &stand,
            &bytes,
            crate::RELEASE,
            '1'
        ))));
        assert!(!is_update(&super::tests::line(
            &stand,
            "restart",
            &"2".repeat(32)
        )));
        // The same build again and a newer one may be installed; an older one not.
        for (release, nonce) in [(crate::RELEASE, '3'), (crate::RELEASE + 1, '4')] {
            assert!(accept_update(
                &line(&order(&stand, &bytes, release, nonce)),
                &stand.config,
                now()
            )
            .is_ok());
        }
        if crate::RELEASE > 1 {
            assert_eq!(
                accept_update(
                    &line(&order(&stand, &bytes, crate::RELEASE - 1, '5')),
                    &stand.config,
                    now()
                )
                .err(),
                Some("update_older")
            );
        }
        // Once, and only from the administrator of this server.
        let again = order(&stand, &bytes, crate::RELEASE, '3');
        assert_eq!(
            accept_update(&line(&again), &stand.config, now()).err(),
            Some("command_replayed")
        );
        let other = AdminKey::derive(&[9u8; 16]).unwrap();
        let foreign = other
            .sign_update(
                REALM,
                crate::RELEASE,
                &digest(&bytes),
                bytes.len() as u64,
                now(),
                &"6".repeat(32),
            )
            .unwrap();
        assert_eq!(
            accept_update(&line(&foreign), &stand.config, now()).err(),
            Some("command_signature")
        );
        // A command is no update.
        assert_eq!(
            accept_update(
                &super::tests::line(&stand, "restart", &"7".repeat(32)),
                &stand.config,
                now()
            )
            .err(),
            Some("command_invalid")
        );
    }

    #[test]
    fn a_payload_is_taken_only_whole_and_as_signed() {
        let stand = stand(&[]);
        let bytes = payload(&stand);
        let update = order(&stand, &bytes, crate::RELEASE, '1');
        let (head, tail) = bytes.split_at(bytes.len() / 3);
        let (middle, end) = tail.split_at(tail.len() / 2);
        // The beginning came with the order's line, the rest in two reads.
        let path = receive(&stand, &update, head, &[middle, end]).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        // Whole in the first read, too.
        assert!(receive(&stand, &update, &bytes, &[]).is_ok());
        // Cut short, too long, or other bytes of the right length: refused.
        assert_eq!(
            receive(&stand, &update, head, &[middle]).err(),
            Some("payload_invalid")
        );
        assert_eq!(
            receive(&stand, &update, &bytes, &[b"x"]).ok().map(|_| ()),
            Some(())
        );
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            receive(&stand, &update, &longer, &[]).err(),
            Some("payload_invalid")
        );
        let mut other = bytes.clone();
        other[10] ^= 1;
        assert_eq!(
            receive(&stand, &update, &other, &[]).err(),
            Some("payload_invalid")
        );
        // A payload that does not arrive in time.
        struct Never;
        impl RequestSource for Never {
            fn read(&mut self, _: Duration, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::WouldBlock.into())
            }
        }
        assert_eq!(
            receive_payload(
                &mut Never,
                head.to_vec(),
                &update,
                &stand.config,
                &|| Duration::ZERO,
                PAYLOAD_TIME
            )
            .err(),
            Some("request_timeout")
        );
        assert_eq!(
            receive_payload(
                &mut Never,
                head.to_vec(),
                &update,
                &stand.config,
                &|| PAYLOAD_TIME,
                PAYLOAD_TIME
            )
            .err(),
            Some("request_timeout")
        );
    }

    fn binaries(stand: &Stand) -> (String, String) {
        (
            std::fs::read_to_string(stand.config.bin.join("paranoid-server")).unwrap(),
            std::fs::read_to_string(stand.config.bin.join("paranoid-helper")).unwrap(),
        )
    }

    fn update(stand: &Stand, nonce: char) -> Value {
        std::fs::write(stand.config.bin.join("paranoid-server"), "old-server").unwrap();
        std::fs::write(stand.config.bin.join("paranoid-helper"), "old-helper").unwrap();
        let bytes = payload(stand);
        let order = order(stand, &bytes, crate::RELEASE + 1, nonce);
        let path = receive(stand, &order, &bytes, &[]).unwrap();
        perform_update(&order, &path, &stand.config, now());
        record_of(&stand.config.state)
    }

    #[test]
    fn an_update_installs_the_payload_with_its_own_installer() {
        let stand = stand(&[]);
        let result = update(&stand, '1');
        assert_eq!(
            (&result["command"], &result["state"], &result["release"]),
            (&json!("update"), &json!("done"), &json!(crate::RELEASE + 1))
        );
        // The payload's installer ran in the unpacked payload, with the binary
        // of the payload and no administrator option: it keeps who administers.
        assert_eq!(
            calls(&stand),
            ["bash ./install.sh --binary ./paranoid-server --ip 203.0.113.7 in run"]
        );
        assert_eq!(
            binaries(&stand),
            ("new-server\n".to_owned(), "new-helper\n".to_owned())
        );
        // Nothing is left behind: no previous binaries, no payload.
        assert!(!stand
            .config
            .bin
            .join("paranoid-server.before-update")
            .exists());
        assert!(!stand
            .config
            .bin
            .join("paranoid-helper.before-update")
            .exists());
        assert!(!stand.config.state.join("update").exists());
    }

    #[test]
    fn an_update_that_does_not_come_up_is_rolled_back() {
        let stand = stand(&[]);
        std::fs::write(stand.dir.join("install-fails"), "").unwrap();
        let result = update(&stand, '1');
        assert_eq!(
            (&result["command"], &result["state"]),
            (&json!("update"), &json!("failed"))
        );
        // The binaries that ran before are back, and the server was restarted on them.
        assert_eq!(
            binaries(&stand),
            ("old-server".to_owned(), "old-helper".to_owned())
        );
        assert_eq!(
            calls(&stand),
            [
                "bash ./install.sh --binary ./paranoid-server --ip 203.0.113.7 in run",
                "systemctl restart paranoid-server.service"
            ]
        );
        assert!(!stand
            .config
            .bin
            .join("paranoid-server.before-update")
            .exists());
        assert!(!stand.config.state.join("update").exists());
    }

    #[test]
    fn an_update_the_installer_refuses_leaves_the_server_running() {
        let stand = stand(&[]);
        std::fs::write(stand.dir.join("install-refuses"), "").unwrap();
        let result = update(&stand, '1');
        assert_eq!(
            (&result["command"], &result["state"]),
            (&json!("update"), &json!("failed"))
        );
        // Nothing was changed, so nothing is put back and nothing restarts: a
        // server that could not start again goes on serving.
        assert_eq!(
            calls(&stand),
            ["bash ./install.sh --binary ./paranoid-server --ip 203.0.113.7 in run"]
        );
        assert_eq!(
            binaries(&stand),
            ("old-server".to_owned(), "old-helper".to_owned())
        );
        assert!(!stand
            .config
            .bin
            .join("paranoid-server.before-update")
            .exists());
        assert!(!stand.config.state.join("update").exists());
    }

    #[test]
    fn an_installer_that_does_not_say_it_changed_nothing_is_rolled_back() {
        let stand = stand(&[]);
        std::fs::write(stand.dir.join("install-fails"), "").unwrap();
        std::fs::write(stand.dir.join("install-silent"), "").unwrap();
        assert_eq!(update(&stand, '1')["state"], "failed");
        assert_eq!(
            binaries(&stand),
            ("old-server".to_owned(), "old-helper".to_owned())
        );
        assert_eq!(
            calls(&stand).last().map(String::as_str),
            Some("systemctl restart paranoid-server.service")
        );
    }

    #[test]
    fn an_update_does_not_run_beside_an_installation() {
        let stand = stand(&[]);
        std::fs::create_dir_all(&stand.config.install_state).unwrap();
        let job = std::fs::File::create(stand.config.install_state.join("lock")).unwrap();
        assert!(lock(&job, false));
        let result = update(&stand, '1');
        assert_eq!(result["state"], "failed");
        // Nothing was unpacked into place and nothing ran.
        assert_eq!(calls(&stand), Vec::<String>::new());
        assert_eq!(
            binaries(&stand),
            ("old-server".to_owned(), "old-helper".to_owned())
        );
    }

    #[test]
    fn a_payload_that_is_not_a_server_payload_changes_nothing() {
        let stand = stand(&[]);
        std::fs::write(stand.config.bin.join("paranoid-server"), "old-server").unwrap();
        std::fs::write(stand.config.bin.join("paranoid-helper"), "old-helper").unwrap();
        let bytes = b"not an archive".to_vec();
        let order = order(&stand, &bytes, crate::RELEASE + 1, '1');
        let path = receive(&stand, &order, &bytes, &[]).unwrap();
        perform_update(&order, &path, &stand.config, now());
        // The status tells an update apart from a command.
        assert_eq!(last(&stand.config.state), Value::Null);
        assert_eq!(
            last_update(&stand.config.state),
            json!({"release": crate::RELEASE + 1, "at": record_of(&stand.config.state)["at"], "state": "failed"})
        );
        assert_eq!(calls(&stand), Vec::<String>::new());
        assert_eq!(
            binaries(&stand),
            ("old-server".to_owned(), "old-helper".to_owned())
        );
    }

    #[test]
    fn the_server_keeps_the_pieces_of_one_payload_until_its_order() {
        let stand = stand(&[]);
        let helper = Helper::new(
            stand.config.key.clone(),
            stand.dir.join("socket"),
            stand.config.state.clone(),
        );
        let bytes: Vec<u8> = (0..(PIECE as u32 * 2 + 1000))
            .map(|n| (n % 251) as u8)
            .collect();
        let update = order(&stand, &bytes, crate::RELEASE, '1');
        let pieces: Vec<&[u8]> = bytes.chunks(PIECE).collect();
        // Out of order, and one of them twice: the payload is the same.
        assert_eq!(
            helper.stage(&update.digest, 2, pieces[2].to_vec()),
            Ok(1000)
        );
        assert_eq!(
            helper.stage(&update.digest, 0, pieces[0].to_vec()),
            Ok(PIECE as u64 + 1000)
        );
        // A piece is missing: no payload, and the staging is gone with the try.
        assert_eq!(helper.take(&update).err(), Some("payload_invalid"));
        assert_eq!(helper.take(&update).err(), Some("payload_invalid"));
        for (index, piece) in pieces.iter().enumerate() {
            helper
                .stage(&update.digest, index as u32, piece.to_vec())
                .unwrap();
        }
        helper.stage(&update.digest, 1, pieces[1].to_vec()).unwrap();
        assert_eq!(helper.take(&update).as_deref(), Ok(bytes.as_slice()));
        // Pieces of another payload start over. An order for other bytes
        // than the ones being uploaded finds nothing and leaves the upload:
        // its own order still gets all of it.
        helper.stage(&update.digest, 0, pieces[0].to_vec()).unwrap();
        let other = order(&stand, b"other", crate::RELEASE, '2');
        helper.stage(&other.digest, 0, b"other".to_vec()).unwrap();
        assert_eq!(helper.take(&update).err(), Some("payload_invalid"));
        assert_eq!(helper.take(&update).err(), Some("payload_invalid"));
        assert_eq!(helper.take(&other).as_deref(), Ok(b"other".as_slice()));
        assert_eq!(helper.take(&other).err(), Some("payload_invalid"));
        // What cannot be a piece is refused.
        for (digest, index, piece) in [
            ("short", 0, vec![1u8]),
            (update.digest.as_str(), PIECES, vec![1u8]),
            (update.digest.as_str(), 0, vec![]),
            (update.digest.as_str(), 0, vec![0u8; PIECE + 1]),
        ] {
            assert_eq!(
                helper.stage(digest, index, piece).err(),
                Some("payload_invalid")
            );
        }
    }

    #[tokio::test]
    async fn the_server_hands_an_update_and_its_payload_over_the_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let stand = stand(&[]);
        let bytes = payload(&stand);
        let socket = stand.dir.join("socket");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (key, state) = (stand.config.key.clone(), stand.config.state.clone());
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let seen = received.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                let config = Config {
                    key: key.clone(),
                    realm: REALM.into(),
                    state: state.clone(),
                    tools: None,
                    root: PathBuf::from("/"),
                    install_state: PathBuf::from("/nonexistent"),
                    volatile: PathBuf::from("/nonexistent"),
                    bin: PathBuf::from("/nonexistent"),
                };
                // The helper's side, as `maintain` does it: the line, then
                // the payload that follows it on the same connection.
                let end = request.iter().position(|byte| *byte == b'\n').unwrap();
                let line = String::from_utf8(request[..end].to_vec()).unwrap();
                let rest = request[end + 1..].to_vec();
                let accepted = accept_update(&line, &config, now()).and_then(|update| {
                    let path = receive_payload(
                        &mut Pieces(vec![]),
                        rest,
                        &update,
                        &config,
                        &|| Duration::ZERO,
                        PAYLOAD_TIME,
                    )?;
                    seen.lock().unwrap().push(std::fs::read(path).unwrap());
                    Ok(update)
                });
                stream
                    .write_all(format!("{}\n", answer(&accepted)).as_bytes())
                    .await
                    .unwrap();
            }
        });
        let update = order(&stand, &bytes, crate::RELEASE, '1');
        assert_eq!(submit_update(&socket, &update, &bytes).await, Ok(()));
        assert_eq!(*received.lock().unwrap(), std::slice::from_ref(&bytes));
        // Other bytes than the order names never count as received.
        let second = order(&stand, &bytes, crate::RELEASE, '2');
        assert_eq!(
            submit_update(&socket, &second, b"other bytes").await,
            Err("payload_invalid")
        );
        assert_eq!(received.lock().unwrap().len(), 1);
        assert_eq!(
            submit_update(&stand.dir.join("no-socket"), &second, &bytes).await,
            Err("helper_missing")
        );
    }

    #[test]
    fn the_installer_is_given_the_address_of_the_realm() {
        assert_eq!(
            realm_address("https://203.0.113.7:38444").as_deref(),
            Some("203.0.113.7")
        );
        for none in [
            "https://example.org:38444",
            "http://203.0.113.7:38444",
            "https://203.0.113.7",
            "https://[2001:db8::7]:38444",
            "",
        ] {
            assert_eq!(realm_address(none), None, "{none}");
        }
        // A realm without such an address is not handed to an installer that
        // would choose one by itself: the update fails before anything runs.
        let mut stand = stand(&[]);
        stand.config.realm = "https://server.example:38444".into();
        std::fs::write(stand.config.bin.join("paranoid-server"), "old-server").unwrap();
        let bytes = payload(&stand);
        let order = order(&stand, &bytes, crate::RELEASE + 1, '1');
        let path = receive(&stand, &order, &bytes, &[]).unwrap();
        perform_update(&order, &path, &stand.config, now());
        assert_eq!(record_of(&stand.config.state)["state"], "failed");
        assert_eq!(calls(&stand), Vec::<String>::new());
    }

    /// On a server moved to another machine under its name (ADR-0057 point
    /// 3) the installer takes the address the server listens on from the
    /// configuration, not the realm's from `--ip`; a bind address that is not
    /// the installer's form stops the update before anything runs.
    #[test]
    fn the_installer_is_given_the_address_the_server_listens_on() {
        let moved = stand(&[]);
        let etc = moved.dir.join("etc/paranoid");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(
            etc.join("identity.env"),
            "PARANOID_KEY_REALM=https://203.0.113.7:38444\nPARANOID_BIND=198.51.100.4:38444\n",
        )
        .unwrap();
        assert_eq!(
            machine_address(&moved.config).as_deref(),
            Some("198.51.100.4")
        );
        assert_eq!(update(&moved, '1')["state"], "done");
        assert_eq!(
            calls(&moved),
            ["bash ./install.sh --binary ./paranoid-server in run"]
        );
        for bad in [
            "198.51.100.4",
            "198.51.100.4:443",
            "server.example:38444",
            "[2001:db8::7]:38444",
        ] {
            std::fs::write(
                etc.join("identity.env"),
                format!("PARANOID_KEY_REALM=https://203.0.113.7:38444\nPARANOID_BIND={bad}\n"),
            )
            .unwrap();
            assert_eq!(machine_address(&moved.config), None, "{bad}");
        }
        let broken = stand(&[]);
        let etc = broken.dir.join("etc/paranoid");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(etc.join("identity.env"), "PARANOID_BIND=198.51.100.4:443\n").unwrap();
        assert_eq!(update(&broken, '1')["state"], "failed");
        assert_eq!(calls(&broken), Vec::<String>::new());
    }

    /// A helper's side of the socket that reads the whole request and
    /// answers `accepted` after `wait`.
    fn slow_helper(socket: &Path, wait: Duration) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    stream.read_to_end(&mut request).await.unwrap();
                    tokio::time::sleep(wait).await;
                    let _ = stream.write_all(b"{\"state\":\"accepted\"}\n").await;
                });
            }
        });
    }

    #[tokio::test]
    async fn the_server_waits_for_the_helper_as_long_as_the_helper_may_take() {
        let stand = stand(&[]);
        let bytes = payload(&stand);
        let update = order(&stand, &bytes, crate::RELEASE, '1');
        // The helper's budget fits the server's wait, with room to answer.
        assert!(REQUEST_TIME + PAYLOAD_TIME < HANDOVER);
        // A helper that answers after nine seconds, as on a slow disk, is heard.
        let socket = stand.dir.join("slow");
        slow_helper(&socket, Duration::from_secs(9));
        assert_eq!(submit_update(&socket, &update, &bytes).await, Ok(()));
        // Past the agreed time the server stops waiting and says so.
        assert_eq!(
            submit_update_within(&socket, &update, &bytes, Duration::from_secs(2)).await,
            Err("helper_unavailable")
        );
    }

    #[test]
    fn a_server_newer_than_its_helper_is_not_moved_back() {
        // An automatic deployment replaced the server alone: it is one build
        // ahead of the helper, and says so when asked without privileges.
        let stand = stand(&[]);
        let tools = stand.config.tools.clone().unwrap();
        let asked = stand.dir.join("asked");
        let answer = |text: &str| {
            let path = tools.join("runuser");
            std::fs::write(
                &path,
                format!("#!/bin/sh\necho \"$*\" >> '{}'\n{text}\n", asked.display()),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            // Another test's thread may fork while the script was open for
            // writing; until that child has gone the script cannot be run.
            for _ in 0..500 {
                match std::process::Command::new(&path).arg("probe").output() {
                    Err(busy) if busy.raw_os_error() == Some(libc::ETXTBSY) => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    _ => break,
                }
            }
        };
        answer(&format!("echo {}", crate::RELEASE + 1));
        assert_eq!(installed_release(&stand.config), crate::RELEASE + 1);
        assert!(std::fs::read_to_string(&asked)
            .unwrap()
            .lines()
            .any(|line| {
                line == format!(
                    "-u paranoid -- env -i {} release",
                    stand.config.bin.join("paranoid-server").display()
                )
            }));
        std::fs::write(
            stand.config.bin.join("paranoid-server"),
            "server-of-the-next-build",
        )
        .unwrap();
        let bytes = payload(&stand);
        let line = |release: u32, nonce: char| {
            serde_json::to_string(&order(&stand, &bytes, release, nonce)).unwrap()
        };
        // The helper's own build is older than what runs: refused, nothing touched.
        assert_eq!(
            accept_update(&line(crate::RELEASE, '1'), &stand.config, now()).err(),
            Some("update_older")
        );
        assert_eq!(
            std::fs::read_to_string(stand.config.bin.join("paranoid-server")).unwrap(),
            "server-of-the-next-build"
        );
        assert_eq!(calls(&stand), Vec::<String>::new());
        // A deployment that finishes after the order was accepted and before
        // the helper holds the installer's lock: the order is for an older
        // build by then. Nothing is installed and the update is recorded as
        // failed; the newer server stays.
        answer(&format!("echo {}", crate::RELEASE));
        let accepted = order(&stand, &bytes, crate::RELEASE, '8');
        assert!(accept_update(
            &serde_json::to_string(&accepted).unwrap(),
            &stand.config,
            now()
        )
        .is_ok());
        let path = receive(&stand, &accepted, &bytes, &[]).unwrap();
        answer(&format!("echo {}", crate::RELEASE + 1));
        perform_update(&accepted, &path, &stand.config, now());
        assert_eq!(record_of(&stand.config.state)["state"], "failed");
        assert_eq!(calls(&stand), Vec::<String>::new());
        assert_eq!(
            std::fs::read_to_string(stand.config.bin.join("paranoid-server")).unwrap(),
            "server-of-the-next-build"
        );
        // The installed build again, or a newer one, may be installed.
        assert!(accept_update(&line(crate::RELEASE + 1, '2'), &stand.config, now()).is_ok());
        // A server that does not know the question, fails, or answers with
        // something else counts as the helper's build; never as less.
        for text in [
            "exit 1",
            "echo not-a-number",
            "echo 0",
            "echo 99999999999",
            "true",
        ] {
            answer(text);
            assert_eq!(installed_release(&stand.config), crate::RELEASE, "{text}");
        }
        std::fs::remove_file(tools.join("runuser")).unwrap();
        assert_eq!(installed_release(&stand.config), crate::RELEASE);
    }

    #[test]
    fn the_status_reads_the_record_once() {
        let stand = stand(&[]);
        let state = &stand.config.state;
        assert_eq!(last_both(state), (Value::Null, Value::Null));
        std::fs::create_dir_all(state).unwrap();
        let write =
            |record: Value| std::fs::write(state.join("last.json"), record.to_string()).unwrap();
        write(json!({"command":"cleanup","at":7,"state":"done","freed":9}));
        assert_eq!(
            last_both(state),
            (
                json!({"command":"cleanup","at":7,"state":"done","freed":9}),
                Value::Null
            )
        );
        write(json!({"command":"update","at":8,"state":"running","freed":null,"release":5}));
        assert_eq!(
            last_both(state),
            (Value::Null, json!({"release":5,"at":8,"state":"running"}))
        );
        // An update without its build number is no record at all.
        write(json!({"command":"update","at":8,"state":"running","freed":null}));
        assert_eq!(last_both(state), (Value::Null, Value::Null));
    }

    #[test]
    fn piece_paths_are_strict() {
        let digest = "ab".repeat(32);
        assert_eq!(
            piece_path(&format!("/v3/admin/server/update/{digest}/0")),
            Some((digest.clone(), 0))
        );
        assert_eq!(
            piece_path(&format!("/v3/admin/server/update/{digest}/{}", PIECES - 1)),
            Some((digest.clone(), PIECES - 1))
        );
        for bad in [
            format!("/v3/admin/server/update/{digest}/{PIECES}"),
            format!("/v3/admin/server/update/{digest}/01"),
            format!("/v3/admin/server/update/{digest}/-1"),
            format!("/v3/admin/server/update/{digest}/"),
            format!("/v3/admin/server/update/{digest}"),
            format!("/v3/admin/server/update/{}/0", digest.to_uppercase()),
            "/v3/admin/server/update/short/0".to_owned(),
            "/v3/admin/server/update".to_owned(),
        ] {
            assert_eq!(piece_path(&bad), None, "{bad}");
        }
    }

    fn copy(config: &Config) -> Config {
        Config {
            key: config.key.clone(),
            realm: config.realm.clone(),
            state: config.state.clone(),
            tools: config.tools.clone(),
            root: config.root.clone(),
            install_state: config.install_state.clone(),
            volatile: config.volatile.clone(),
            bin: config.bin.clone(),
        }
    }

    fn lines(out: Vec<u8>) -> Vec<Value> {
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// What the helper said to the administrator's SSH login, line by line.
    fn repaired(stand: &Stand, pieces: Vec<Vec<u8>>) -> Vec<Value> {
        let mut out = Vec::new();
        repair(
            &mut Pieces(pieces),
            &mut out,
            &|| Ok(copy(&stand.config)),
            &|| Duration::ZERO,
            &now,
        )
        .unwrap();
        lines(out)
    }

    fn request(stand: &Stand, command: &str, nonce: char) -> Vec<u8> {
        format!("{}\n", line(stand, command, &nonce.to_string().repeat(32))).into_bytes()
    }

    #[test]
    fn the_administrators_login_hears_the_end_of_what_it_asked_for() {
        let stand = stand(&[]);
        let said = repaired(&stand, vec![request(&stand, "restart", 'a')]);
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[0], json!({"state":"accepted"}));
        assert_eq!(
            (&said[1]["result"]["command"], &said[1]["result"]["state"]),
            (&json!("restart"), &json!("done"))
        );
        assert_eq!(
            calls(&stand),
            ["systemctl restart paranoid-postgres.service paranoid-turn.service paranoid-server.service"]
        );
        // The server's page shows the same record once the server is back.
        let kept = record_of(&stand.config.state);
        assert_eq!(
            (&kept["command"], &kept["state"], &kept["at"]),
            (&json!("restart"), &json!("done"), &said[1]["result"]["at"])
        );
        let said = repaired(&stand, vec![request(&stand, "reboot", 'b')]);
        assert_eq!(said[1]["result"]["state"], json!("done"));
        assert_eq!(calls(&stand).last().unwrap(), "systemctl reboot");
    }

    /// A login whose output breaks: at once with `Once(1)`, after one line
    /// with `Once(0)`.
    struct Once(u32);
    impl Write for Once {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0 > 0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            if bytes.contains(&b'\n') {
                self.0 += 1;
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_update_received_over_a_login_that_is_gone_is_still_installed() {
        for gone_after in [0, 1] {
            let stand = stand(&[]);
            std::fs::write(stand.config.bin.join("paranoid-server"), "old-server").unwrap();
            std::fs::write(stand.config.bin.join("paranoid-helper"), "old-helper").unwrap();
            let bytes = payload(&stand);
            let signed = order(&stand, &bytes, crate::RELEASE, '1');
            let mut out = Once(1 - gone_after);
            assert!(repair(
                &mut Pieces(vec![
                    format!("{}\n", serde_json::to_string(&signed).unwrap()).into_bytes(),
                    bytes,
                ]),
                &mut out,
                &|| Ok(copy(&stand.config)),
                &|| Duration::ZERO,
                &now,
            )
            .is_err());
            // The installer ran once, its result is recorded, nothing is left staged.
            assert_eq!(
                calls(&stand),
                ["bash ./install.sh --binary ./paranoid-server --ip 203.0.113.7 in run"],
                "{gone_after}"
            );
            let kept = record_of(&stand.config.state);
            assert_eq!(
                (&kept["command"], &kept["state"]),
                (&json!("update"), &json!("done"))
            );
            assert!(!stand.config.state.join("update").exists());
            assert_eq!(
                binaries(&stand),
                ("new-server\n".to_owned(), "new-helper\n".to_owned())
            );
        }
    }

    #[test]
    fn a_reboot_over_the_login_says_what_systemd_answered() {
        // systemd refuses: the login hears `failed`, as the record says.
        let stand = stand(&["systemctl"]);
        let said = repaired(&stand, vec![request(&stand, "reboot", 'a')]);
        assert_eq!(said[0], json!({"state":"accepted"}));
        assert_eq!(said[1]["result"]["state"], json!("failed"));
        assert_eq!(record_of(&stand.config.state)["state"], json!("failed"));
        assert_eq!(calls(&stand), ["systemctl reboot"]);
        // A login that is gone after `accepted` still gets its reboot, once.
        for (gone_after, nonce) in [(0, 'b'), (1, 'c')] {
            let other = super::tests::stand(&[]);
            let mut out = Once(1 - gone_after);
            assert!(repair(
                &mut Pieces(vec![request(&other, "reboot", nonce)]),
                &mut out,
                &|| Ok(copy(&other.config)),
                &|| Duration::ZERO,
                &now,
            )
            .is_err());
            assert_eq!(calls(&other), ["systemctl reboot"], "{gone_after}");
        }
    }

    #[test]
    fn a_refused_update_is_said_before_anything_more_is_read() {
        let stand = stand(&[]);
        let bytes = payload(&stand);
        /// The order, then an input that stays open: reading it again would wait.
        struct Open(Option<Vec<u8>>, u32);
        impl RequestSource for Open {
            fn read(&mut self, _: Duration, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.1 += 1;
                match self.0.take() {
                    Some(line) => {
                        buffer[..line.len()].copy_from_slice(&line);
                        Ok(line.len())
                    }
                    None => panic!("the helper waits on an input that stays open"),
                }
            }
        }
        let line_of =
            |signed: &Update| format!("{}\n", serde_json::to_string(signed).unwrap()).into_bytes();
        // Another update holds the lock.
        let held = update_lock(&stand.config).unwrap();
        let mut source = Open(
            Some(line_of(&order(&stand, &bytes, crate::RELEASE, '1'))),
            0,
        );
        let mut out = Vec::new();
        repair(
            &mut source,
            &mut out,
            &|| Ok(copy(&stand.config)),
            &|| Duration::ZERO,
            &now,
        )
        .unwrap();
        assert_eq!(lines(out)[0]["error"], json!("update_busy"));
        assert_eq!(source.1, 1);
        drop(held);
        // An older build than the installed one.
        let mut source = Open(
            Some(line_of(&order(&stand, &bytes, crate::RELEASE - 1, '2'))),
            0,
        );
        let mut out = Vec::new();
        repair(
            &mut source,
            &mut out,
            &|| Ok(copy(&stand.config)),
            &|| Duration::ZERO,
            &now,
        )
        .unwrap();
        assert_eq!(lines(out)[0]["error"], json!("update_older"));
        assert_eq!(source.1, 1);
    }

    #[test]
    fn a_handover_during_a_login_ends_what_the_old_key_asked() {
        let stand = stand(&[]);
        std::fs::write(stand.config.bin.join("paranoid-server"), "old-server").unwrap();
        std::fs::write(stand.config.bin.join("paranoid-helper"), "old-helper").unwrap();
        let successor = AdminKey::derive(&[9u8; 16]).unwrap().public();
        let handed = |config: &Config| {
            let mut config = copy(config);
            config.key = successor.clone();
            config
        };
        // The key changed while the login waited for its request: the old
        // key's command is judged by the new one.
        let mut out = Vec::new();
        repair(
            &mut Pieces(vec![request(&stand, "restart", 'a')]),
            &mut out,
            &|| Ok(handed(&stand.config)),
            &|| Duration::ZERO,
            &now,
        )
        .unwrap();
        assert_eq!(lines(out)[0]["error"], json!("command_signature"));
        // The key changed while the payload was on its way: the order was
        // accepted, and nothing is installed.
        let bytes = payload(&stand);
        let signed = order(&stand, &bytes, crate::RELEASE, '1');
        let asked = std::cell::Cell::new(0);
        let mut out = Vec::new();
        repair(
            &mut Pieces(vec![
                format!("{}\n", serde_json::to_string(&signed).unwrap()).into_bytes(),
                bytes,
            ]),
            &mut out,
            &|| {
                asked.set(asked.get() + 1);
                Ok(if asked.get() == 1 {
                    copy(&stand.config)
                } else {
                    handed(&stand.config)
                })
            },
            &|| Duration::ZERO,
            &now,
        )
        .unwrap();
        let said = lines(out);
        assert_eq!(said[0], json!({"state":"accepted"}));
        assert_eq!(said[1]["result"]["state"], json!("failed"));
        assert_eq!(asked.get(), 2);
        assert!(calls(&stand).is_empty());
        assert_eq!(
            binaries(&stand),
            ("old-server".to_owned(), "old-helper".to_owned())
        );
    }

    #[test]
    fn a_certificate_is_ended_only_when_it_parses_and_is_past() {
        let stand = stand(&[]);
        let tls = stand.dir.join("etc/paranoid/tls");
        std::fs::create_dir_all(&tls).unwrap();
        let certificate = tls.join("server.crt");
        let found = || diagnose(&stand.config, now())["certificate"].clone();
        assert_eq!(found(), json!("missing"));
        assert!(std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
            .args(["ec_paramgen_curve:prime256v1", "-nodes", "-subj"])
            .args(["/CN=test", "-days", "30", "-keyout"])
            .arg(tls.join("server.key"))
            .arg("-out")
            .arg(&certificate)
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success());
        assert_eq!(found(), json!("valid"));
        // A self-signed certificate for «test» that was valid in January 2020.
        std::fs::write(
            &certificate,
            "-----BEGIN CERTIFICATE-----\n\
             MIIBCTCBsaADAgECAgEBMAoGCCqGSM49BAMCMA8xDTALBgNVBAMMBHRlc3QwHhcN\n\
             MjAwMTAxMDAwMDAwWhcNMjAwMjAxMDAwMDAwWjAPMQ0wCwYDVQQDDAR0ZXN0MFkw\n\
             EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwPP9E7xuHYqhLwDG+OCvTZSDMGora1Y8\n\
             cXYPj9KiCW0Jz+GCsGT0u6kKUGexSB21p+0swbEDhem9lKM+HPwGqDAKBggqhkjO\n\
             PQQDAgNHADBEAiB704L0BByQ9+i+8/c6TxcfjMr+aLjH6DU01KCSXbCJnwIgaD0Y\n\
             4VWKvZpKvtvkVaGaf4nYJzATZ2pi4mq9uCGMh2Q=\n\
             -----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert_eq!(found(), json!("ended"));
        // A damaged file is not an ended certificate.
        std::fs::write(&certificate, "-----BEGIN CERTIFICATE-----\nnot one\n").unwrap();
        assert_eq!(found(), json!("unknown"));
        std::fs::write(&certificate, "").unwrap();
        assert_eq!(found(), json!("unknown"));
    }

    #[test]
    fn the_login_line_follows_the_key_and_touches_nothing_else() {
        let stand = stand(&[]);
        let configuration = stand.dir.join("identity.env");
        let configure = |key: Option<&str>| {
            let key = key.map_or(String::new(), |key| format!("PARANOID_ADMIN_KEY={key}\n"));
            std::fs::write(&configuration, format!("PARANOID_KEY_REALM={REALM}\n{key}")).unwrap();
            std::fs::set_permissions(&configuration, std::fs::Permissions::from_mode(0o640))
                .unwrap();
        };
        let keys = stand.dir.join("ssh/authorized_keys");
        let read = || std::fs::read_to_string(&keys).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let first = stand.key.public();
        let second = AdminKey::derive(&[9u8; 16]).unwrap().public();
        let line = |key: &str| authorized_key(key).unwrap();
        // A server without an administration key gets no file and no directory.
        configure(None);
        assert_eq!(write_login(&configuration, &keys), Ok("none"));
        assert!(!stand.dir.join("ssh").exists());
        // The first key: the directory and the file are root's alone.
        configure(Some(&first));
        assert_eq!(write_login(&configuration, &keys), Ok("written"));
        assert_eq!(read(), format!("{}\n", line(&first)));
        assert_eq!((mode(&stand.dir.join("ssh")), mode(&keys)), (0o700, 0o600));
        assert_eq!(write_login(&configuration, &keys), Ok("unchanged"));
        // The owner's own lines stay byte for byte: one with the same name
        // and another key, one with the same name and no forced command,
        // one that only looks like ours, and a last line without a newline.
        let own = format!(
            "ssh-ed25519 AAAAC3Nz owner@laptop\n\
             ssh-ed25519 AAAAC3Nz paranoid-administrator\n\
             restrict,command=\"/usr/bin/true\" ssh-ed25519 AAAAC3Nz paranoid-administrator\n\
             # {} trailing\r\n\
             ssh-rsa AAAAB3Nz last",
            line(&first)
        );
        std::fs::write(&keys, format!("{}\n{own}", line(&first))).unwrap();
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o644)).unwrap();
        for _ in 0..2 {
            write_login(&configuration, &keys).unwrap();
            assert_eq!(read(), format!("{own}\n{}\n", line(&first)));
        }
        assert_eq!(mode(&keys), 0o644);
        // Another administrator's key replaces the line.
        configure(Some(&second));
        assert_eq!(write_login(&configuration, &keys), Ok("written"));
        assert_eq!(read(), format!("{own}\n{}\n", line(&second)));
        // A configuration that cannot be trusted, cannot be read or names a
        // bad key is a failure and removes nothing.
        let kept = read();
        configure(Some("short"));
        assert_eq!(
            write_login(&configuration, &keys),
            Err("helper_unconfigured")
        );
        configure(Some(&second));
        std::fs::set_permissions(&configuration, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            write_login(&configuration, &keys),
            Err("helper_unconfigured")
        );
        assert_eq!(
            write_login(&stand.dir.join("none.env"), &keys),
            Err("helper_unconfigured")
        );
        assert_eq!(read(), kept);
        // A copy that cannot be written leaves the file as it was.
        configure(Some(&first));
        std::fs::create_dir(stand.dir.join("ssh/authorized_keys.paranoid-new")).unwrap();
        assert_eq!(write_login(&configuration, &keys), Err("login_storage"));
        assert_eq!(read(), kept);
        std::fs::remove_dir(stand.dir.join("ssh/authorized_keys.paranoid-new")).unwrap();
        // No key any more: only the line goes.
        configure(None);
        assert_eq!(write_login(&configuration, &keys), Ok("written"));
        assert_eq!(read(), format!("{own}\n"));
        assert_eq!(write_login(&configuration, &keys), Ok("unchanged"));
        // A file that is a link is left alone.
        let elsewhere = stand.dir.join("elsewhere");
        std::fs::rename(&keys, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &keys).unwrap();
        configure(Some(&first));
        assert_eq!(write_login(&configuration, &keys), Ok("linked"));
        assert_eq!(
            std::fs::read_to_string(&elsewhere).unwrap(),
            format!("{own}\n")
        );
    }

    #[test]
    fn the_administrators_login_runs_nothing_unsigned_or_twice() {
        let stand = stand(&[]);
        let once = request(&stand, "cleanup", 'c');
        assert_eq!(repaired(&stand, vec![once.clone()]).len(), 2);
        let ran = calls(&stand).len();
        // The same request again, another key's request, and no request.
        let other = AdminKey::derive(&[9u8; 16]).unwrap();
        let foreign = format!(
            "{}\n",
            serde_json::to_string(&other.sign(REALM, "reboot", now(), &"d".repeat(32)).unwrap())
                .unwrap()
        );
        for (pieces, code) in [
            (vec![once], "command_replayed"),
            (vec![foreign.into_bytes()], "command_signature"),
            (vec![b"reboot\n".to_vec()], "command_invalid"),
            (vec![], "command_invalid"),
        ] {
            let said = repaired(&stand, pieces);
            assert_eq!(said.len(), 1, "{code}: {said:?}");
            assert_eq!(said[0]["error"], json!(code));
            // A refusal carries the host's time: a clock that is off explains a stale command.
            assert!((said[0]["at"].as_i64().unwrap() - now()).abs() < 5);
        }
        assert_eq!(calls(&stand).len(), ran);
        // A helper that cannot read its configuration refuses everything.
        let mut out = Vec::new();
        repair(
            &mut Pieces(vec![request(&stand, "restart", 'e')]),
            &mut out,
            &|| Err("helper_unconfigured"),
            &|| Duration::ZERO,
            &now,
        )
        .unwrap();
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("helper_unconfigured"));
        assert_eq!(calls(&stand).len(), ran);
    }

    #[test]
    fn a_look_at_the_host_changes_nothing_and_is_for_the_login_alone() {
        let stand = stand(&[]);
        std::fs::write(stand.dir.join("active"), "paranoid-postgres.service\n").unwrap();
        // Through the server's socket the command is refused, and its nonce is not spent.
        let asked = line(&stand, "diagnose", &"f".repeat(32));
        assert_eq!(
            accept(&asked, &stand.config, now()).err(),
            Some("command_unknown")
        );
        let said = repaired(&stand, vec![format!("{asked}\n").into_bytes()]);
        assert_eq!(said[0], json!({"state":"accepted"}));
        let found = &said[1]["result"];
        assert_eq!(
            found["services"],
            json!({
                "paranoid-postgres.service": "active",
                "paranoid-turn.service": "inactive",
                "paranoid-server.service": "inactive",
            })
        );
        assert_eq!(found["certificate"], json!("missing"));
        assert_eq!(found["listening"], json!(false));
        assert_eq!(found["release"], json!(crate::RELEASE));
        assert!(found["disk"]["total"].as_u64().unwrap() > 0);
        assert!(
            found["disk"]["free"].as_u64().unwrap() <= found["disk"]["total"].as_u64().unwrap()
        );
        assert!(found["memory"]["total"].as_u64().unwrap() > 0);
        // Only questions were put to the host, and no record of an action was written.
        assert!(calls(&stand)
            .iter()
            .all(|call| call.starts_with("systemctl is-active ")));
        assert_eq!(record_of(&stand.config.state), Value::Null);
    }

    #[test]
    fn the_administrators_login_installs_a_signed_payload() {
        let stand = stand(&[]);
        std::fs::write(stand.config.bin.join("paranoid-server"), "old-server").unwrap();
        std::fs::write(stand.config.bin.join("paranoid-helper"), "old-helper").unwrap();
        let bytes = payload(&stand);
        let signed = order(&stand, &bytes, crate::RELEASE, '1');
        let order_line = format!("{}\n", serde_json::to_string(&signed).unwrap()).into_bytes();
        let said = repaired(&stand, vec![order_line.clone(), bytes.clone()]);
        assert_eq!(said[0], json!({"state":"accepted"}));
        assert_eq!(
            (&said[1]["result"]["command"], &said[1]["result"]["state"]),
            (&json!("update"), &json!("done"))
        );
        assert_eq!(
            binaries(&stand),
            ("new-server\n".to_owned(), "new-helper\n".to_owned())
        );
        // A payload that is not the signed one installs nothing.
        let signed = order(&stand, &bytes, crate::RELEASE, '2');
        let order_line = format!("{}\n", serde_json::to_string(&signed).unwrap()).into_bytes();
        let mut other = bytes.clone();
        other[10] ^= 1;
        let before = calls(&stand).len();
        let said = repaired(&stand, vec![order_line, other]);
        assert_eq!(said.len(), 1);
        assert_eq!(said[0]["error"], json!("payload_invalid"));
        assert_eq!(calls(&stand).len(), before);
    }

    #[test]
    fn the_login_helper_reads_only_a_configuration_nobody_else_can_write() {
        let stand = stand(&[]);
        let file = stand.dir.join("identity.env");
        let text = format!(
            "PARANOID_MODE=identity-v3\nPARANOID_KEY_REALM={REALM}\nPARANOID_ADMIN_KEY={}\n",
            stand.key.public()
        );
        std::fs::write(&file, &text).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let config = Config::from_file(&file).unwrap();
        assert_eq!(
            (config.key, config.realm),
            (stand.key.public(), REALM.to_owned())
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(Config::from_file(&file).err(), Some("helper_unconfigured"));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        // A server without an administration key has no helper to log in to.
        std::fs::write(&file, format!("PARANOID_KEY_REALM={REALM}\n")).unwrap();
        assert_eq!(Config::from_file(&file).err(), Some("helper_unconfigured"));
        let link = stand.dir.join("link.env");
        std::fs::write(&file, &text).unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(Config::from_file(&link).err(), Some("helper_unconfigured"));
        assert_eq!(
            Config::from_file(&stand.dir.join("none.env")).err(),
            Some("helper_unconfigured")
        );
    }

    #[test]
    fn the_authorized_key_line_allows_the_helper_and_nothing_else() {
        use base64::Engine as _;
        let key = AdminKey::derive(&[7u8; 16]).unwrap().public();
        let line = authorized_key(&key).unwrap();
        let parts: Vec<&str> = line.rsplitn(3, ' ').collect();
        assert_eq!(parts[0], "paranoid-administrator");
        assert_eq!(
            parts[2],
            "restrict,command=\"/opt/paranoid/bin/paranoid-helper repair\" ssh-ed25519"
        );
        let blob = base64::engine::general_purpose::STANDARD
            .decode(parts[1])
            .unwrap();
        assert_eq!(&blob[..19], b"\0\0\0\x0bssh-ed25519\0\0\0\x20");
        let hex: String = blob[19..].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, key);
        for bad in ["", "abc", &key[1..], &key.to_uppercase()] {
            assert_eq!(authorized_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_report_tells_the_host_and_changes_nothing_of_it() {
        let stand = stand(&[]);
        // The host's tools answer the report's questions and note them.
        let tools = stand.config.tools.clone().unwrap();
        let noted = stand.dir.join("calls");
        for (tool, answers) in [
            (
                "systemctl",
                "case \"$1\" in is-active) echo active ;; show) printf 'ActiveState=active\\nSubState=running\\nResult=success\\nNRestarts=2\\nExecMainStatus=0\\n' ;; esac",
            ),
            (
                "journalctl",
                "case \"$2\" in paranoid-server.service) i=0; while [ $i -lt 100 ]; do echo \"line $i of the server\"; i=$((i+1)); done; printf '%0400d\\n' 7 ;; esac",
            ),
        ] {
            std::fs::write(
                tools.join(tool),
                format!("#!/bin/sh\necho \"{tool} $*\" >> '{}'\n{answers}\nexit 0\n", noted.display()),
            )
            .unwrap();
        }
        // The server's configuration gives the report its group.
        let etc = stand.dir.join("etc/paranoid");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(etc.join("identity.env"), "").unwrap();
        std::fs::write(
            stand.dir.join("etc/os-release"),
            "PRETTY_NAME=\"Test OS 1\"\n",
        )
        .unwrap();
        std::fs::write(
            stand.config.state.join("update.log"),
            // What the programs the installer ran wrote is not the
            // installer's word, and stays out of the report.
            "Err:1 https://user:marker-secret@packages.example/apt stable InRelease\n[paranoid] installed\n",
        )
        .unwrap();
        // Something the helper did before, which the status shows.
        let restart = accept(
            &line(&stand, "restart", &"a".repeat(32)),
            &stand.config,
            now(),
        )
        .unwrap();
        perform(&restart, &stand.config, now());
        let before = record_of(&stand.config.state);
        assert_eq!(support(&stand.config.state), Value::Null);
        // Through the server's socket: the report is left for the server.
        let nonce = "b".repeat(32);
        let asked = accept(&line(&stand, "report", &nonce), &stand.config, now()).unwrap();
        let result = perform(&asked, &stand.config, now());
        assert_eq!(
            (&result["command"], &result["state"]),
            (&json!("report"), &json!("done"))
        );
        assert_eq!(record_of(&stand.config.state), before);
        let file = stand.config.state.join("report.json");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o640
        );
        let report = support(&stand.config.state);
        assert_eq!(report["for"], json!(nonce));
        assert_eq!(report["release"], json!(crate::RELEASE));
        assert_eq!(report["system"], json!("Test OS 1"));
        assert_eq!(
            report["units"]["paranoid-server.service"],
            json!({"ActiveState":"active","SubState":"running","Result":"success","NRestarts":"2","ExecMainStatus":"0"})
        );
        assert_eq!(report["action"]["command"], json!("restart"));
        assert_eq!(report["log"]["update"], json!(["[paranoid] installed"]));
        // The last eighty lines of the server's log, a long one cut short.
        let lines = report["log"]["server"].as_array().unwrap();
        assert_eq!(lines.len(), 80);
        assert_eq!(lines[0], json!("line 21 of the server"));
        assert_eq!(lines[79].as_str().unwrap().len(), 300);
        assert!(report["disk"]["total"].as_u64().unwrap() > 0);
        // Only questions were put to the host after the restart.
        assert!(calls(&stand)[1..].iter().all(|call| {
            call.starts_with("systemctl is-active ")
                || call.starts_with("systemctl show ")
                || call.starts_with("journalctl -u ")
        }));
        // The logs of the database and the voice relay are not read.
        assert!(!calls(&stand).iter().any(|call| {
            call.starts_with("journalctl") && (call.contains("postgres") || call.contains("turn"))
        }));
        // Over the administrator's login the report comes back itself, and
        // nothing is left on the host.
        std::fs::remove_file(&file).unwrap();
        let said = repaired(&stand, vec![request(&stand, "report", 'c')]);
        assert_eq!(said[1]["result"]["state"], json!("done"));
        assert_eq!(said[1]["result"]["report"]["for"], json!("c".repeat(32)));
        assert_eq!(
            said[1]["result"]["report"]["log"]["server"]
                .as_array()
                .unwrap()
                .len(),
            80
        );
        assert!(!file.exists());
        assert_eq!(record_of(&stand.config.state), before);
        // Logs full of characters that take many bytes still make a report
        // the server hands on: the oldest lines give way, the newest stay.
        std::fs::write(
            tools.join("journalctl"),
            "#!/bin/sh\ni=0; while [ $i -lt 80 ]; do printf '%s' \"$i \"; j=0; while [ $j -lt 60 ]; do printf '\\360\\237\\232\\200\\001\\001\\001\\001'; j=$((j+1)); done; echo; i=$((i+1)); done\n",
        )
        .unwrap();
        let wide = accept(
            &line(&stand, "report", &"d".repeat(32)),
            &stand.config,
            now(),
        )
        .unwrap();
        assert_eq!(perform(&wide, &stand.config, now())["state"], json!("done"));
        assert!(std::fs::metadata(&file).unwrap().len() <= REPORT_LIMIT);
        let report = support(&stand.config.state);
        assert_eq!(report["for"], json!("d".repeat(32)));
        for log in ["server", "helper"] {
            let lines = report["log"][log].as_array().unwrap();
            assert!(
                !lines.is_empty() && lines.len() < 80,
                "{log}: {}",
                lines.len()
            );
            assert!(lines.last().unwrap().as_str().unwrap().starts_with("79 "));
        }
        // A file that is not a report of the helper's is not handed on.
        std::fs::write(&file, "{\"command\":\"restart\"}").unwrap();
        assert_eq!(support(&stand.config.state), Value::Null);
        std::fs::write(&file, "x".repeat(300 * 1024)).unwrap();
        assert_eq!(support(&stand.config.state), Value::Null);
    }
}
