//! The installer of `paranoid-registrar-relay`
//! (`server/deploy/registrar-relay/install.sh`): its marked blocks run here
//! as they are.
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn block(name: &str) -> String {
    let installer = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/deploy/registrar-relay/install.sh"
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
        "registrar-relay-install-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn bash(dir: &Path, script: &str) -> Output {
    Command::new("bash")
        .arg("-c")
        .arg(script)
        .current_dir(dir)
        .output()
        .unwrap()
}

fn arguments(dir: &Path, args: &str) -> Output {
    bash(
        dir,
        &format!(
            "set -euo pipefail\nset -- {args}\n#{}\necho \"$PIN $IP $START\"",
            block("arguments")
        ),
    )
}

#[test]
fn the_installer_takes_a_binary_the_registrars_pin_and_an_address() {
    let dir = scratch();
    std::fs::write(dir.join("relay"), "").unwrap();
    std::fs::set_permissions(dir.join("relay"), std::fs::Permissions::from_mode(0o755)).unwrap();
    // A file that cannot be run is not a binary to install.
    std::fs::write(dir.join("text"), "").unwrap();
    std::fs::set_permissions(dir.join("text"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let pin = "ab".repeat(32);
    for (args, printed) in [
        (format!("--binary relay --pin {pin}"), pin.clone()),
        (
            format!("--binary relay --pin {pin} --ip 203.0.113.10 --start"),
            format!("{pin} 203.0.113.10 1"),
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
        "--binary relay".to_owned(),
        format!("--binary relay --pin {}", "ab".repeat(31)),
        format!("--binary relay --pin {}", "AB".repeat(32)),
        format!("--binary missing --pin {pin}"),
        format!("--binary text --pin {pin}"),
        format!("--pin {pin}"),
        format!("--binary relay --pin {pin} --ip relay.example.org"),
        format!("--binary relay --pin {pin} --ip"),
        format!("--binary relay --pin {pin} --to 127.0.0.1:1"),
    ] {
        assert_eq!(arguments(&dir, &wrong).status.code(), Some(2), "{wrong}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}
