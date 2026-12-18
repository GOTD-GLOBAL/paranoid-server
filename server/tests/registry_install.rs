//! The installer of `paranoid-registry` (`server/deploy/registry/install.sh`):
//! its marked blocks run here as they are, with a real `openssl` and stand-in
//! `chown` and `systemctl`.
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const IP: &str = "127.0.0.1";
const NAME: &str = "registry.example.org";

fn block(name: &str) -> String {
    let installer = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/deploy/registry/install.sh"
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
        "registry-install-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    for sub in ["bin", "etc/tls", "opt/bin"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    // `chown` does nothing; `systemctl` shows a stopped service and writes
    // its other calls down.
    tool(&dir, "chown", "#!/bin/sh\nexit 0\n");
    tool(
        &dir,
        "systemctl",
        &format!(
            "#!/bin/sh\ncase \"$*\" in *ActiveState*) echo inactive; exit 0 ;; esac\necho \"$*\" >> '{}/calls'\n",
            dir.display()
        ),
    );
    dir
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
            "set -euo pipefail\nset -- {args}\n#{}\necho \"$NAME $PORT $STANDARD $START\"",
            block("arguments")
        ),
    )
}

#[test]
fn the_installer_takes_a_name_its_ports_and_its_key() {
    let dir = scratch();
    std::fs::write(dir.join("paranoid-registry"), "").unwrap();
    std::fs::write(dir.join("server.key"), "").unwrap();
    let pin = "ab".repeat(32);
    for (args, printed) in [
        (
            format!("--binary paranoid-registry --name {NAME} --start"),
            format!("{NAME} 38445  1"),
        ),
        (
            format!("--binary paranoid-registry --name {NAME} --port 1024 --standard-port 443"),
            format!("{NAME} 1024 443"),
        ),
        (
            format!("--binary paranoid-registry --name {NAME} --tls-key server.key --pin {pin}"),
            format!("{NAME} 38445"),
        ),
    ] {
        let out = arguments(&dir, &args);
        assert!(
            out.status.success(),
            "{args}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), printed);
    }
    for wrong in [
        format!("--binary paranoid-registry --name {NAME} --tls-key server.key"),
        format!(
            "--binary paranoid-registry --name {NAME} --pin {}",
            "ab".repeat(31)
        ),
        format!("--binary paranoid-registry --name {NAME} --port 443"),
        format!("--binary paranoid-registry --name {NAME} --port 0"),
        format!("--binary paranoid-registry --name {NAME} --port 844"),
        format!("--binary paranoid-registry --name {NAME} --port 1023"),
        format!("--binary paranoid-registry --name {NAME} --port 65536"),
        format!("--binary paranoid-registry --name {NAME} --port 1x"),
        format!("--binary paranoid-registry --name {NAME} --standard-port 8443"),
        format!("--binary paranoid-registry --name {NAME} --tls-key missing.key --pin {pin}"),
        format!("--binary paranoid-registry --name {NAME} --unknown x"),
        format!("--binary paranoid-registry --name {NAME} --ip"),
        format!("--name {NAME}"),
        "--binary paranoid-registry --name Registry.Example.org".to_owned(),
        "--binary paranoid-registry --name localhost".to_owned(),
    ] {
        assert_eq!(arguments(&dir, &wrong).status.code(), Some(2), "{wrong}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_certificate_names_both_addresses_over_the_pinned_key() {
    let dir = scratch();
    let etc = dir.join("etc");
    let crt = format!("{}/tls/server.crt", etc.display());
    let key = format!("{}/tls/server.key", etc.display());
    let sh = |script: &str| {
        let out = bash(&dir, script);
        assert!(
            out.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    sh(&format!(
        "openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkey -out '{key}'"
    ));
    let pin = sh(&format!(
        "openssl pkey -in '{key}' -pubout -outform DER | sha256sum | cut -d' ' -f1"
    ));
    std::fs::write(etc.join("tls/pin"), &pin).unwrap();
    let installer = |name: &str| {
        bash(
            &dir,
            &format!(
                "set -euo pipefail\numask 077\nETC='{}'\nOPT='{}'\nIP={IP}\nNAME={name}\nPORT=38445\n#{}",
                etc.display(),
                dir.join("opt").display(),
                block("certificate")
            ),
        )
    };
    let ran = installer(NAME);
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let names = sh(&format!(
        "openssl x509 -in '{crt}' -noout -ext subjectAltName"
    ));
    assert!(
        names.contains(&format!("IP Address:{IP}, DNS:{NAME}")),
        "{names}"
    );
    let served = || {
        sh(&format!(
            "openssl x509 -in '{crt}' -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1"
        ))
    };
    assert_eq!(served(), pin);
    let serial = sh(&format!("openssl x509 -in '{crt}' -noout -serial"));
    // The same addresses: the same certificate. Another name: a new one.
    assert!(installer(NAME).status.success());
    assert_eq!(
        sh(&format!("openssl x509 -in '{crt}' -noout -serial")),
        serial
    );
    assert!(installer("other.example.org").status.success());
    assert_ne!(
        sh(&format!("openssl x509 -in '{crt}' -noout -serial")),
        serial
    );
    assert_eq!(served(), pin);
    // The weekly run of a stopped service owes no reload once done.
    let weekly = bash(
        &dir,
        &format!(
            "'{}/opt/bin/renew-certificate' '{}' reload",
            dir.display(),
            etc.display()
        ),
    );
    assert!(
        weekly.status.success(),
        "{}",
        String::from_utf8_lossy(&weekly.stderr)
    );
    assert!(!etc.join("tls/reload-owed").exists());
    // Another key than the pinned one makes no certificate.
    let kept = std::fs::read(&crt).unwrap();
    sh(&format!(
        "openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkey -out '{key}'"
    ));
    assert!(!installer("third.example.org").status.success());
    assert_eq!(std::fs::read(&crt).unwrap(), kept);
    std::fs::remove_dir_all(dir).unwrap();
}
