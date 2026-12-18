//! Copies of the registrar's ledger (`server/deploy/registrar/ledger.sh`): the script
//! runs as it is under a scratch root, against real PostgreSQL clusters and a real
//! `age`, with stand-in `systemctl`, `journalctl` and `sftp` (a folder plays the storage).
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// PostgreSQL's programs: `PG_BIN`, as for the rest of the suite (server/README.md).
fn pgbin() -> String {
    std::env::var("PG_BIN").unwrap_or_else(|_| "/usr/lib/postgresql/16/bin".into())
}
const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/deploy/registrar/ledger.sh");

struct Host {
    root: PathBuf,
}

fn unique() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

fn tool(dir: &Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn run(cmd: &mut Command) -> Output {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{:?}: {}{}",
        cmd,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

impl Host {
    /// A host as install.sh leaves it: the ledger's cluster running with both
    /// tables, the registrar in `state` ("inactive disabled", "active enabled").
    fn new(state: &str) -> Self {
        let root = std::env::temp_dir().join(format!("rl-{}", unique()));
        let base = root.join("var/lib/paranoid-registrar");
        let sock = base.join("paranoid-run/socket");
        std::fs::create_dir_all(&sock).unwrap();
        std::fs::create_dir_all(root.join("etc/paranoid-registrar")).unwrap();
        std::fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("storage")).unwrap();
        std::fs::write(root.join("etc/paranoid-registrar/ledger-created"), "").unwrap();
        std::fs::write(root.join("state"), state).unwrap();
        let host = Self { root };
        // `systemctl` keeps the registrar's state in a file; `journalctl` says
        // what a drained registrar says; `sftp` serves the folder `storage`.
        tool(
            &host.bin(),
            "systemctl",
            &format!(
                r#"#!/bin/sh
s='{r}/state'
echo "$*" >> '{r}/systemctl.log'
case "$1" in
  show)
    p=$3
    set -- $(cat "$s")
    case "$p" in
      ActiveState) echo "$1" ;; UnitFileState) echo "$2" ;;
      InvocationID) [ "$1" = active ] && echo inv1 ;; MainPID) [ "$1" = active ] && echo "$(cat '{r}/pid')" || echo 0 ;;
    esac
    exit 0 ;;
  disable) echo "inactive disabled" > "$s" ;;
esac
exit 0
"#,
                r = host.root.display()
            ),
        );
        tool(
            &host.bin(),
            "journalctl",
            &format!(
                "#!/bin/sh\ncat '{r}/journal' 2>/dev/null\nexit 0\n",
                r = host.root.display()
            ),
        );
        tool(
            &host.bin(),
            "sftp",
            &format!(
                r#"#!/bin/bash
[ -e '{r}/storage-down' ] && exit 255
cd '{r}/storage' || exit 1
while read -r c a b; do
  case "$c" in
    put) cp "$a" "$b" ;;
    get) cp "$a" "$b" ;;
    rename) mv "$a" "$b" ;;
    rm) rm "$a" ;;
    ls) echo "sftp> ls -1"; ls -1 ;;
    *) exit 1 ;;
  esac || exit 1
done
"#,
                r = host.root.display()
            ),
        );
        run(Command::new(format!("{}/initdb", pgbin()))
            .arg("-D")
            .arg(base.join("pgdata"))
            .args([
                "--auth-local=trust",
                "--no-locale",
                "-E",
                "UTF8",
                "-U",
                "registrar",
            ]));
        run(Command::new(format!("{}/pg_ctl", pgbin()))
            .arg("-D")
            .arg(base.join("pgdata"))
            .args(["-w", "-s", "-l"])
            .arg(host.root.join("pg.log"))
            .arg("-o")
            .arg(format!(
                "-k {} -c listen_addresses= -c fsync=off",
                sock.display()
            ))
            .arg("start"));
        run(Command::new(format!("{}/createdb", pgbin()))
            .arg("-h")
            .arg(&sock)
            .args(["-U", "registrar", "registrar"]));
        host.sql(paranoid_server::registrar::LEDGER_SCHEMA);
        host
    }

    fn bin(&self) -> PathBuf {
        self.root.join("bin")
    }

    fn sql(&self, sql: &str) -> String {
        let out = run(Command::new(format!("{}/psql", pgbin()))
            .arg("-h")
            .arg(
                self.root
                    .join("var/lib/paranoid-registrar/paranoid-run/socket"),
            )
            .args([
                "-U",
                "registrar",
                "-d",
                "registrar",
                "-v",
                "ON_ERROR_STOP=1",
                "-Atqc",
                sql,
            ]));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn fill(&self) {
        self.sql(
            "INSERT INTO registrar_signed VALUES ('d1','m1',1), ('d2','m1',2), ('d3','m2',3);
             INSERT INTO registrar_profile_signed VALUES ('p1','\\x01',4,true,5,6)",
        );
    }

    fn counts(&self) -> String {
        self.sql(
            "SELECT (SELECT count(*) FROM registrar_signed)||' '||(SELECT count(*) FROM registrar_profile_signed)",
        )
    }

    fn ledger(&self, args: &[&str]) -> Output {
        let path = format!(
            "{}:{}",
            self.bin().display(),
            std::env::var("PATH").unwrap()
        );
        Command::new("bash")
            .arg(SCRIPT)
            .args(args)
            .env("PARANOID_LEDGER_TEST_ROOT", &self.root)
            .env("PARANOID_LEDGER_TEST_PGBIN", pgbin())
            .env("PGUSER", "registrar")
            .env("PARANOID_LEDGER_TEST_POLL", "0.05")
            .env("PATH", path)
            .output()
            .unwrap()
    }

    fn state(&self) -> String {
        std::fs::read_to_string(self.root.join("state"))
            .unwrap()
            .trim()
            .to_owned()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = Command::new(format!("{}/pg_ctl", pgbin()))
            .arg("-D")
            .arg(self.root.join("var/lib/paranoid-registrar/pgdata"))
            .args(["-m", "immediate", "-s", "stop"])
            .output();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn ok(out: &Output) -> String {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    text
}

fn refused(out: &Output, why: &str) {
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "should have refused: {text}");
    assert!(text.contains(why), "expected {why:?} in: {text}");
}

#[test]
fn a_move_carries_the_ledger_to_a_new_host_with_its_rows() {
    let old = Host::new("inactive disabled");
    old.fill();
    let timer = old
        .root
        .join("etc/systemd/system/paranoid-registrar-backup.timer");
    std::fs::write(&timer, "").unwrap();
    let copy = old.root.join("ledger.tar");
    let said = ok(&old.ledger(&["leave", copy.to_str().unwrap()]));
    assert!(
        said.contains("registrar_signed 3 registrar_profile_signed 1"),
        "{said}"
    );
    // The old host's backups stop with it.
    let calls = std::fs::read_to_string(old.root.join("systemctl.log")).unwrap();
    assert!(
        calls.contains("disable --now paranoid-registrar-backup.timer"),
        "{calls}"
    );

    let new = Host::new("inactive disabled");
    let said = ok(&new.ledger(&["restore", copy.to_str().unwrap()]));
    assert!(said.contains("restored and checked"), "{said}");
    assert_eq!(new.counts(), "3 1");
    assert_eq!(
        new.sql("SELECT master FROM registrar_signed WHERE digest='d3'"),
        "m2"
    );
    // A copy goes only into an empty ledger.
    refused(
        &new.ledger(&["restore", copy.to_str().unwrap()]),
        "is not empty",
    );
    assert_eq!(new.counts(), "3 1");
}

#[test]
fn a_running_registrar_is_drained_and_stopped_before_the_copy() {
    let old = Host::new("active enabled");
    old.fill();
    // A process the stand-in signals: it says nothing until it gets SIGUSR1.
    let mut child = Command::new("sleep").arg("600").spawn().unwrap();
    std::fs::write(old.root.join("pid"), child.id().to_string()).unwrap();
    let copy = old.root.join("ledger.tar");
    refused(
        &old.ledger(&["leave", copy.to_str().unwrap()]),
        "has not said that it drains",
    );
    assert_eq!(old.state(), "active enabled");
    assert!(!copy.exists());

    // Here the registrar has said both lines; SIGUSR1 must reach it.
    let _ = child.kill();
    let _ = child.wait();
    let mut child = Command::new("bash")
        .args(["-c", "trap 'exit 0' USR1; while :; do sleep 0.1; done"])
        .spawn()
        .unwrap();
    std::fs::write(old.root.join("pid"), child.id().to_string()).unwrap();
    std::fs::write(
        old.root.join("journal"),
        "registrar drains on SIGUSR1\nregistrar drained\n",
    )
    .unwrap();
    ok(&old.ledger(&["leave", copy.to_str().unwrap()]));
    assert!(
        child.wait().unwrap().success(),
        "SIGUSR1 reached the registrar"
    );
    assert_eq!(old.state(), "inactive disabled");
    assert!(copy.exists());
}

#[test]
fn a_restore_never_loads_into_a_running_registrar() {
    let old = Host::new("inactive disabled");
    old.fill();
    let copy = old.root.join("ledger.tar");
    ok(&old.ledger(&["leave", copy.to_str().unwrap()]));
    let new = Host::new("active enabled");
    refused(
        &new.ledger(&["restore", copy.to_str().unwrap()]),
        "installed stopped and disabled",
    );
    assert_eq!(new.counts(), "0 0");
}

#[test]
fn a_backup_goes_off_the_host_encrypted_and_restores_on_another() {
    let old = Host::new("active enabled");
    old.fill();
    let identity = old.root.join("identity");
    run(Command::new("age-keygen").arg("-o").arg(&identity));
    let recipient = run(Command::new("age-keygen").arg("-y").arg(&identity));
    let recipient = String::from_utf8(recipient.stdout).unwrap();
    let conf = old.root.join("etc/paranoid-registrar/backup");
    std::fs::create_dir_all(&conf).unwrap();
    std::fs::write(
        conf.join("backup.env"),
        format!(
            "OFFSITE=u1-sub1@storage.example\nPORT=23\nRECIPIENT={}\nKEEP_DAYS=7\n",
            recipient.trim()
        ),
    )
    .unwrap();
    // A copy past the keeping time, and something else the storage holds.
    let storage = old.root.join("storage");
    std::fs::write(storage.join("registrar-20000101T000000Z.tar.age"), "old").unwrap();
    std::fs::write(
        storage.join("registrar-20000101T000000Z.tar.age.part"),
        "cut",
    )
    .unwrap();
    std::fs::write(storage.join("notes.txt"), "kept").unwrap();

    ok(&old.ledger(&["backup"]));
    let listed = ok(&old.ledger(&["list"]));
    let names: Vec<&str> = listed
        .lines()
        .filter(|l| l.starts_with("registrar-"))
        .collect();
    assert_eq!(names.len(), 1, "{listed}");
    assert!(storage.join("notes.txt").exists());
    assert!(!storage
        .join("registrar-20000101T000000Z.tar.age.part")
        .exists());
    let bytes = std::fs::read(storage.join(names[0])).unwrap();
    assert!(bytes.starts_with(b"age-encryption.org/v1"));
    assert_eq!(
        old.state(),
        "active enabled",
        "a backup leaves the registrar alone"
    );

    // A name without the suffix: the copy is known by its content.
    let fetched = old.root.join("latest");
    ok(&old.ledger(&["fetch", names[0], fetched.to_str().unwrap()]));
    let new = Host::new("inactive disabled");
    refused(
        &new.ledger(&["restore", fetched.to_str().unwrap()]),
        "needs --identity",
    );
    let said = ok(&new.ledger(&[
        "restore",
        fetched.to_str().unwrap(),
        "--identity",
        identity.to_str().unwrap(),
    ]));
    assert!(said.contains("restored and checked"), "{said}");
    assert_eq!(new.counts(), "3 1");

    // Storage that cannot be reached is an error, never an empty list.
    std::fs::write(old.root.join("storage-down"), "").unwrap();
    refused(&old.ledger(&["list"]), "cannot list");
    refused(&old.ledger(&["backup"]), "could not be sent");
}

#[test]
fn a_copy_whose_rows_differ_leaves_the_ledger_empty() {
    let old = Host::new("inactive disabled");
    old.fill();
    let copy = old.root.join("ledger.tar");
    ok(&old.ledger(&["leave", copy.to_str().unwrap()]));
    let parts = old.root.join("parts");
    std::fs::create_dir_all(&parts).unwrap();
    run(Command::new("tar")
        .arg("-C")
        .arg(&parts)
        .arg("-xf")
        .arg(&copy));
    let new = Host::new("inactive disabled");
    // One row more; a table missing; a table twice; nothing at all.
    for rows in [
        "registrar_signed 4\nregistrar_profile_signed 1\n",
        "registrar_signed 3",
        "registrar_signed 3\nregistrar_signed 3\nregistrar_profile_signed 1\n",
        "",
    ] {
        std::fs::write(parts.join("rows"), rows).unwrap();
        let damaged = old.root.join("damaged.tar");
        run(Command::new("tar")
            .arg("-C")
            .arg(&parts)
            .arg("-cf")
            .arg(&damaged)
            .args([
                "registrar_signed.csv",
                "registrar_profile_signed.csv",
                "rows",
                "taken",
            ]));
        refused(
            &new.ledger(&["restore", damaged.to_str().unwrap()]),
            "the ledger is unchanged",
        );
        assert_eq!(new.counts(), "0 0", "rows file {rows:?}");
    }
    ok(&new.ledger(&["restore", copy.to_str().unwrap()]));
    assert_eq!(new.counts(), "3 1");
}

#[test]
fn setup_refuses_a_recipient_whose_checksum_is_wrong() {
    let host = Host::new("active enabled");
    let identity = host.root.join("identity");
    run(Command::new("age-keygen").arg("-o").arg(&identity));
    let out = run(Command::new("age-keygen").arg("-y").arg(&identity));
    let good = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    // One character changed: the alphabet and length still fit.
    let last = good.chars().last().unwrap();
    let bad = format!(
        "{}{}",
        &good[..good.len() - 1],
        if last == 'q' { 'p' } else { 'q' }
    );
    let args = |recipient: &str| {
        host.ledger(&[
            "setup",
            "--offsite",
            "u1-sub1@storage.example",
            "--known-host",
            "[storage.example]:23 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample",
            "--recipient",
            recipient,
        ])
    };
    refused(&args(&bad), "not a valid age public key");
    assert!(!host
        .root
        .join("etc/paranoid-registrar/backup/backup.env")
        .exists());
}
