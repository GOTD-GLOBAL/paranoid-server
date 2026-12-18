//! The installer of `paranoid-registrar` (`server/deploy/registrar/install.sh`):
//! its marked blocks run here as they are, with a real `openssl` and stand-in
//! `chown` and `systemctl`.
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const IP: &str = "127.0.0.1";
const NAME: &str = "registrar.example.org";

fn block(name: &str) -> String {
    let installer = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/deploy/registrar/install.sh"
    ))
    .unwrap();
    installer
        .split_once(&format!("# >>> {name}"))
        .and_then(|(_, rest)| rest.split_once(&format!("# <<< {name}")))
        .unwrap_or_else(|| panic!("install.sh marks its {name}"))
        .0
        .to_owned()
}

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "registrar-install-{}-{}",
        std::process::id(),
        rand_suffix()
    ));
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::fs::create_dir_all(dir.join("etc/tls")).unwrap();
    std::fs::create_dir_all(dir.join("opt/bin")).unwrap();
    // `chown` does nothing. `systemctl` shows a running registrar and
    // writes its other calls down; it fails while `restart-fails` exists,
    // and a reload serves the certificate on disk (a real `openssl s_server`
    // on the port in `port`) unless `reload-ignored` exists.
    tool(&dir, "chown", "#!/bin/sh\nexit 0\n");
    tool(
        &dir,
        "systemctl",
        &format!(
            r#"#!/bin/sh
case "$*" in
  *ActiveState*) echo active; exit 0 ;;
esac
echo "$*" >> '{d}/restarts'
[ -e '{d}/restart-fails' ] && exit 1
if [ "$1" = reload ] && [ ! -e '{d}/reload-ignored' ]; then
  [ -f '{d}/server.pid' ] && kill "$(cat '{d}/server.pid')" 2>/dev/null
  sleep 0.2
  openssl s_server -quiet -accept "127.0.0.1:$(cat '{d}/port')" \
    -cert '{d}/etc/tls/server.crt' -key '{d}/etc/tls/server.key' </dev/null >/dev/null 2>&1 &
  echo $! > '{d}/server.pid'
fi
exit 0
"#,
            d = dir.display()
        ),
    );
    dir
}

fn rand_suffix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn tool(dir: &Path, name: &str, body: &str) {
    let path = dir.join("bin").join(name);
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn bash(dir: &Path, script: &str) -> Output {
    Command::new("bash")
        .arg("-c")
        .arg(script)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", dir.join("bin").display()),
        )
        .current_dir(dir)
        .output()
        .unwrap()
}

fn arguments(dir: &Path, args: &str) -> Output {
    bash(
        dir,
        &format!(
            "set -euo pipefail\nset -- {args}\n#{}\necho \"$NAME $START\"",
            block("arguments")
        ),
    )
}

#[test]
fn the_installer_takes_a_name_and_its_files() {
    let dir = scratch();
    std::fs::write(dir.join("paranoid-registrar"), "").unwrap();
    let ok = arguments(
        &dir,
        &format!("--binary paranoid-registrar --name {NAME} --start"),
    );
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ok.stdout).trim(),
        format!("{NAME} 1")
    );
    // A keypair file of 64 bytes passes; the TLS key goes with its pin.
    let bytes = |values: &[u32]| {
        format!(
            "[{}]",
            values
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    std::fs::write(dir.join("good.json"), bytes(&[255; 64])).unwrap();
    std::fs::write(dir.join("short.json"), bytes(&[1; 63])).unwrap();
    std::fs::write(
        dir.join("big.json"),
        bytes(&[[7; 63].as_slice(), &[256]].concat()),
    )
    .unwrap();
    std::fs::write(
        dir.join("joined.json"),
        bytes(&[1; 64]).replacen("1,1", "1 1", 1),
    )
    .unwrap();
    std::fs::write(
        dir.join("zero.json"),
        bytes(&[1; 64]).replacen("1", "01", 1),
    )
    .unwrap();
    std::fs::write(
        dir.join("spaced.json"),
        format!(" [ {} ]\n", vec!["0"; 64].join(" ,\n ")),
    )
    .unwrap();
    std::fs::write(dir.join("server.key"), "").unwrap();
    let pin = "ab".repeat(32);
    let ok = arguments(
        &dir,
        &format!(
            "--binary paranoid-registrar --name {NAME} --registrar-keypair good.json --tls-key server.key --pin {pin}"
        ),
    );
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    for right in [
        format!("--binary paranoid-registrar --name {NAME} --registrar-keypair spaced.json"),
        format!("--binary paranoid-registrar --name {NAME} --pin {pin}"),
    ] {
        let out = arguments(&dir, &right);
        assert!(
            out.status.success(),
            "{right}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for wrong in [
        format!("--binary paranoid-registrar --name {NAME} --registrar-keypair joined.json"),
        format!("--binary paranoid-registrar --name {NAME} --registrar-keypair zero.json"),
        format!(
            "--binary paranoid-registrar --name {NAME} --pin {}",
            "ab".repeat(31)
        ),
        format!("--binary paranoid-registrar --name {NAME} --registrar-keypair short.json"),
        format!("--binary paranoid-registrar --name {NAME} --registrar-keypair big.json"),
        format!("--binary paranoid-registrar --name {NAME} --tls-key server.key"),
        format!(
            "--binary paranoid-registrar --name {NAME} --tls-key server.key --pin AB{}",
            "ab".repeat(31)
        ),
        format!("--name {NAME}"),
        "--binary paranoid-registrar".to_owned(),
        "--binary paranoid-registrar --name Registrar.Example.org".to_owned(),
        "--binary paranoid-registrar --name localhost".to_owned(),
        "--binary paranoid-registrar --name 'a.b;x'".to_owned(),
        format!("--binary paranoid-registrar --name {NAME} --tls-key missing.key"),
        format!("--binary paranoid-registrar --name {NAME} --unknown x"),
        format!("--binary paranoid-registrar --name {NAME} --ip"),
    ] {
        let out = arguments(&dir, &wrong);
        assert_eq!(out.status.code(), Some(2), "{wrong}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// The certificate names the IP address and the name over the kept key, and
/// is made anew before it ends or when it names other addresses.
#[test]
fn the_certificate_names_both_addresses_over_the_kept_key() {
    let dir = scratch();
    let etc = dir.join("etc");
    let renew = dir.join("opt/bin/renew-certificate");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    std::fs::write(dir.join("port"), port.to_string()).unwrap();
    let sh = |script: &str| {
        let out = bash(&dir, script);
        assert!(
            out.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let crt = format!("{}/tls/server.crt", etc.display());
    let key = format!("{}/tls/server.key", etc.display());
    let read = |what: &str| sh(&format!("openssl x509 -in '{crt}' -noout {what}"));
    let pinned = || {
        sh(&format!(
            "openssl pkey -in '{key}' -pubout -outform DER | sha256sum"
        ))
    };
    let served = || {
        sh(&format!(
            "openssl x509 -in '{crt}' -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum"
        ))
    };
    let good_for = |days: u64| {
        bash(
            &dir,
            &format!("openssl x509 -in '{crt}' -noout -checkend {}", days * 86400),
        )
        .status
        .success()
    };
    let installer = |name: &str| {
        bash(
            &dir,
            &format!(
                "set -euo pipefail\numask 077\nETC='{}'\nOPT='{}'\nIP={IP}\nNAME={name}\nPORT={port}\n#{}",
                etc.display(),
                dir.join("opt").display(),
                block("certificate")
            ),
        )
    };
    let weekly = || {
        bash(
            &dir,
            &format!("'{}' '{}' reload", renew.display(), etc.display()),
        )
    };
    let restarts = || {
        std::fs::read_to_string(dir.join("restarts"))
            .unwrap_or_default()
            .lines()
            .count()
    };

    // The chat server's certificate as it is on the host: the key, and a
    // certificate that names only the IP address.
    sh(&format!(
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -sha256 -days 825 \
         -subj '/CN=ParanoID server' -addext 'subjectAltName=IP:{IP}' -keyout '{key}' -out '{crt}' 2>/dev/null"
    ));
    let pin = pinned();
    std::fs::write(
        etc.join("tls/pin"),
        format!("{}\n", pin.split_whitespace().next().unwrap()),
    )
    .unwrap();
    let ran = installer(NAME);
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let names = read("-ext subjectAltName");
    assert!(
        names.contains(&format!("IP Address:{IP}, DNS:{NAME}")),
        "{names}"
    );
    assert_eq!(served(), pin);
    assert!(good_for(800) && !good_for(826));
    assert!(!etc.join("tls/server.crt.new").exists());
    assert_eq!(restarts(), 0, "the installer's own run restarts nothing");
    assert!(etc.join("tls/reload-owed").exists());

    // Owed: the weekly run restarts a running registrar once, then nothing.
    assert!(weekly().status.success());
    assert_eq!(restarts(), 1);
    assert_eq!(
        std::fs::read_to_string(dir.join("restarts")).unwrap(),
        "reload paranoid-registrar.service\n"
    );
    let serial = read("-serial");
    assert!(weekly().status.success());
    assert!(installer(NAME).status.success());
    assert_eq!((restarts(), read("-serial")), (1, serial.clone()));

    // Another name makes a new certificate for the same key.
    assert!(installer("other.example.org").status.success());
    assert_ne!(read("-serial"), serial);
    assert!(read("-ext subjectAltName").contains("DNS:other.example.org"));
    assert_eq!(served(), pin);

    // A month left: renewed by the weekly run; a failed restart stays owed.
    sh(&format!(
        "openssl req -x509 -new -key '{key}' -sha256 -days 30 -subj '/CN=x' \
         -addext 'subjectAltName=IP:{IP},DNS:{NAME}' -out '{crt}' 2>/dev/null"
    ));
    std::fs::write(dir.join("restart-fails"), "").unwrap();
    assert!(!weekly().status.success());
    assert!(good_for(800));
    assert_eq!(served(), pin);
    assert!(etc.join("tls/reload-owed").exists());
    std::fs::remove_file(dir.join("restart-fails")).unwrap();
    let before = restarts();
    let ran = weekly();
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(restarts(), before + 1);
    assert!(!etc.join("tls/reload-owed").exists());

    // A reload that leaves the old certificate served is not paid: owed
    // until the registrar is seen serving the one on disk.
    sh(&format!(
        "openssl req -x509 -new -key '{key}' -sha256 -days 30 -subj '/CN=x' \
         -addext 'subjectAltName=IP:{IP},DNS:{NAME}' -out '{crt}' 2>/dev/null"
    ));
    std::fs::write(dir.join("reload-ignored"), "").unwrap();
    assert!(!weekly().status.success());
    assert!(etc.join("tls/reload-owed").exists());
    std::fs::remove_file(dir.join("reload-ignored")).unwrap();
    assert!(weekly().status.success());
    assert!(!etc.join("tls/reload-owed").exists());

    // Another key than the pinned one, a working key all the same, makes no
    // certificate: the renewal fails and the certificate stays.
    let kept = std::fs::read(&crt).unwrap();
    let saved = std::fs::read(&key).unwrap();
    sh(&format!(
        "openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkey -out '{key}'"
    ));
    assert!(!installer(NAME).status.success());
    assert!(!installer("third.example.org").status.success());
    assert_eq!(std::fs::read(&crt).unwrap(), kept);
    std::fs::write(&key, &saved).unwrap();
    // A certificate over another key is made anew over the pinned one.
    sh(&format!(
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /dev/null \
         -sha256 -days 825 -subj '/CN=x' -addext 'subjectAltName=IP:{IP},DNS:{NAME}' -out '{crt}' 2>/dev/null"
    ));
    assert_ne!(served(), pin);
    assert!(installer(NAME).status.success());
    assert_eq!(served(), pin);

    // A key that is not a key leaves the certificate as it is; no key, nothing to do.
    sh(&format!(
        "openssl req -x509 -new -key '{key}' -sha256 -days 5 -subj '/CN=x' \
         -addext 'subjectAltName=IP:{IP},DNS:{NAME}' -out '{crt}' 2>/dev/null"
    ));
    let kept = std::fs::read(&crt).unwrap();
    let saved = std::fs::read(&key).unwrap();
    std::fs::write(&key, "not a key").unwrap();
    assert!(!weekly().status.success());
    assert_eq!(std::fs::read(&crt).unwrap(), kept);
    assert!(!etc.join("tls/server.crt.new").exists());
    std::fs::remove_file(&key).unwrap();
    assert!(weekly().status.success());
    std::fs::write(&key, saved).unwrap();
    if let Ok(pid) = std::fs::read_to_string(dir.join("server.pid")) {
        let _ = Command::new("kill").arg(pid.trim()).status();
    }
    std::fs::remove_dir_all(dir).unwrap();
}
