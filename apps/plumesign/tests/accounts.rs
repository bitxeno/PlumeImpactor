//! What happens to `accounts.json` when plumesign saves it.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const ACCOUNTS: &str = r#"{
  "selected_account": "a@example.com",
  "accounts": {
    "a@example.com": {"email": "a@example.com", "first_name": "A", "adsid": "1", "xcode_gs_token": "x", "team_id": "T"},
    "b@example.com": {"email": "b@example.com", "first_name": "B", "adsid": "2", "xcode_gs_token": "y", "team_id": "T"}
  }
}"#;

struct Home(PathBuf);

impl Home {
    fn new() -> Home {
        let home = std::env::temp_dir().join(format!("plumesign-accounts-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(home.join(".config/PlumeImpactor")).unwrap();
        fs::write(home.join(".config/PlumeImpactor/accounts.json"), ACCOUNTS).unwrap();
        Home(home)
    }

    fn data(&self) -> PathBuf {
        self.0.join(".config/PlumeImpactor")
    }

    /// Selects the other account. `limit` is in the units of `ulimit -f`.
    fn switch(&self, limit: &str) -> Output {
        Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f \"$2\"; exec \"$1\" account switch b@example.com"])
            .args(["sh", env!("CARGO_BIN_EXE_plumesign"), limit])
            .env_clear()
            .env("HOME", &self.0)
            .output()
            .unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn selected(path: &Path) -> String {
    let accounts: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    accounts["selected_account"].as_str().unwrap().to_string()
}

#[test]
fn accounts_are_replaced_and_private() {
    let home = Home::new();
    let accounts = home.data().join("accounts.json");
    fs::set_permissions(&accounts, fs::Permissions::from_mode(0o644)).unwrap();
    let before = accounts.metadata().unwrap().ino();

    let output = home.switch("unlimited");

    assert!(output.status.success(), "{output:?}");
    assert_eq!(selected(&accounts), "b@example.com");
    let after = accounts.metadata().unwrap();
    assert_eq!(after.permissions().mode() & 0o777, 0o600);
    assert_ne!(after.ino(), before);
}

/// A file size limit fails the write the way a full disk does.
#[test]
fn accounts_survive_a_failed_write() {
    let home = Home::new();
    let accounts = home.data().join("accounts.json");

    let output = home.switch("0");

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(fs::read_to_string(&accounts).unwrap(), ACCOUNTS);
    assert_eq!(fs::read_dir(home.data()).unwrap().count(), 1);
}

#[test]
fn a_symlinked_accounts_file_stays_a_symlink() {
    let home = Home::new();
    let (link, target) = (home.data().join("accounts.json"), home.0.join("accounts.json"));
    fs::rename(&link, &target).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let output = home.switch("unlimited");

    assert!(output.status.success(), "{output:?}");
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(selected(&target), "b@example.com");
}
