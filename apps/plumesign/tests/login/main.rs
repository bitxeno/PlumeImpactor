//! Logs in with the real plumesign, from the command line to `accounts.json`.
//! See `apple.rs` for what answers it.
//!
//! Linux only, because `SSL_CERT_FILE` is how plumesign is told to trust the
//! test's certificate.
#![cfg(target_os = "linux")]

mod apple;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use apple::{Apple, CODE, PASSWORD, USERNAME};
use plist::{Dictionary, Value};

const MACOS: (&str, &str) = (
    "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
    "akd/1.0 CFNetwork/808.1.4",
);
const MAC_OS_X: (&str, &str) = (
    "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
    "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0",
);

struct Plumesign {
    home: PathBuf,
    apple: Apple,
}

impl Plumesign {
    fn new(second_factor: Option<&'static str>) -> Plumesign {
        let home = std::env::temp_dir().join(format!("plumesign-login-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&home).unwrap();
        let apple = Apple::start(second_factor, &home.join("ca.pem"));
        Plumesign { home, apple }
    }

    fn start(&self, args: &[&str]) -> Child {
        Command::new(env!("CARGO_BIN_EXE_plumesign"))
            .args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env("HTTPS_PROXY", &self.apple.url)
            .env("NO_PROXY", "127.0.0.1")
            .env("SSL_CERT_FILE", self.home.join("ca.pem"))
            .env("PLUME_ANISETTE_URL", &self.apple.url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Whether it succeeded, and its output.
    fn run(&self, args: &[&str], input: &str) -> (bool, String) {
        let mut child = self.start(args);
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let output = child.wait_with_output().unwrap();
        let text = [output.stdout, output.stderr].concat();
        (
            output.status.success(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }

    fn login(&self, password: &str, input: &str) -> (bool, String) {
        self.run(&["account", "login", "-u", USERNAME, "-p", password], input)
    }

    /// Logs in, and returns what Apple was asked.
    fn logs_in(&self) -> Vec<apple::Request> {
        self.apple.take_requests();
        let (success, output) = self.login(PASSWORD, "");
        assert!(success, "{output}");
        self.apple.take_requests()
    }

    fn assert_account_works(&self) {
        let (success, output) = self.run(&["account", "teams"], "");
        assert!(success, "{output}");
    }

    fn file(&self, name: &str) -> PathBuf {
        self.home.join(".config/PlumeImpactor").join(name)
    }

    fn state_file(&self) -> PathBuf {
        let account = plume_core::account_dir_name(USERNAME);
        self.file(&format!("anisette/{account}/state.plist"))
    }

    fn state(&self) -> Dictionary {
        plist::from_file(self.state_file()).unwrap()
    }

    /// Anisette data from an earlier version of plumesign.
    fn save_state(&self, identity: Option<(&str, &str)>) {
        let device = uuid::Uuid::new_v4();
        let mut state = Dictionary::new();
        state.insert(
            "keychain_identifier".into(),
            Value::Data(device.as_bytes().to_vec()),
        );
        state.insert("adi_pb".into(), Value::Data(b"ADIB old".to_vec()));
        if let Some((client_info, user_agent)) = identity {
            state.insert("client_info".into(), client_info.into());
            state.insert("user_agent".into(), user_agent.into());
            self.apple
                .provisioned(&device.to_string(), identity.unwrap());
        }
        std::fs::create_dir_all(self.state_file().parent().unwrap()).unwrap();
        plist::to_file_xml(self.state_file(), &state).unwrap();
    }

    /// An account whose token works with that identity.
    fn save_account(&self, identity: (&str, &str)) {
        self.save_state(Some(identity));
        self.apple.signed_in(identity.0, &self.adi_pb());
        let accounts = serde_json::json!({
            "selected_account": USERNAME,
            "accounts": {USERNAME: {
                "email": USERNAME, "first_name": "Some", "adsid": "1",
                "xcode_gs_token": "xcode-token", "team_id": "",
            }},
        });
        std::fs::write(self.file("accounts.json"), accounts.to_string()).unwrap();
    }

    fn adi_pb(&self) -> Vec<u8> {
        self.state()
            .get("adi_pb")
            .unwrap()
            .as_data()
            .unwrap()
            .to_vec()
    }
}

impl Drop for Plumesign {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn what(requests: &[apple::Request]) -> Vec<String> {
    requests.iter().map(apple::Request::what).collect()
}

const PROVISIONING: [&str; 3] = [
    "/grandslam/GsService2/lookup",
    "/grandslam/start",
    "/grandslam/finish",
];
const PASSWORD_AND_TOKEN: [&str; 4] = [
    "init",
    "complete",
    "apptokens",
    "/services/QH65B2/listTeams.action",
];

#[test]
fn a_new_account_logs_in_as_one_device() {
    let plumesign = Plumesign::new(None);

    let requests = plumesign.logs_in();

    assert_eq!(
        what(&requests),
        [&PROVISIONING[..], &PASSWORD_AND_TOKEN[..]].concat()
    );
    let identity = requests[1].identity();
    assert!(identity.0.contains("<Mac OS X;"), "{identity:?}");
    for request in &requests[1..] {
        assert_eq!(request.identity(), identity, "{}", request.what());
    }

    let accounts = plumesign.file("accounts.json").metadata().unwrap();
    assert_eq!(accounts.permissions().mode() & 0o777, 0o600);

    // Later commands carry on as the same device.
    plumesign.assert_account_works();
    let requests = plumesign.apple.take_requests();
    assert!(!requests.is_empty());
    for request in &requests {
        assert_eq!(request.what(), PASSWORD_AND_TOKEN[3]);
        assert_eq!(request.identity(), identity);
    }
}

#[test]
fn the_code_from_a_trusted_device_is_checked() {
    let plumesign = Plumesign::new(Some("trustedDeviceSecondaryAuth"));

    let (success, output) = plumesign.login(PASSWORD, "000000\n");
    assert!(!success && output.contains("-21669"), "{output}");
    assert!(!plumesign.file("accounts.json").exists());

    plumesign.apple.take_requests();
    let (success, output) = plumesign.login(PASSWORD, &format!("{CODE}\n"));
    assert!(success, "{output}");
    let mut expected = vec![
        "init",
        "complete",
        "/auth/verify/trusteddevice",
        "/auth",
        "/grandslam/GsService2/validate",
    ];
    expected.extend(PASSWORD_AND_TOKEN);
    assert_eq!(what(&plumesign.apple.take_requests()), expected);
}

/// The input is a pipe, as it is when atvloadly runs plumesign.
#[test]
fn a_text_message_can_be_requested_without_a_terminal() {
    let plumesign = Plumesign::new(Some("trustedDeviceSecondaryAuth"));

    let (success, output) = plumesign.login(PASSWORD, &format!("sms\n{CODE}\n"));

    assert!(success, "{output}");
    assert_eq!(plumesign.apple.phone(), Some(3));
}

#[test]
fn an_account_with_only_text_messages_logs_in() {
    let plumesign = Plumesign::new(Some("secondaryAuth"));

    let (success, output) = plumesign.login(PASSWORD, &format!("{CODE}\n"));

    assert!(success, "{output}");
    assert_eq!(plumesign.apple.phone(), Some(3));
}

#[test]
fn a_wrong_password_saves_no_account() {
    let plumesign = Plumesign::new(None);

    let (success, output) = plumesign.login("wrong", "");

    assert!(!success && output.contains("-22406"), "{output}");
    assert!(!plumesign.file("accounts.json").exists());
}

#[test]
fn a_saved_mac_os_x_identity_is_kept() {
    let plumesign = Plumesign::new(None);
    plumesign.save_state(Some(MAC_OS_X));

    let requests = plumesign.logs_in();

    assert_eq!(what(&requests), PASSWORD_AND_TOKEN);
    for request in &requests {
        assert_eq!(request.identity(), (MAC_OS_X.0.into(), MAC_OS_X.1.into()));
    }
    assert_eq!(plumesign.adi_pb(), b"ADIB old");
}

/// Apple refuses these at login, so the device has to be provisioned again.
#[test]
fn a_saved_macos_identity_is_replaced_at_login() {
    for identity in [Some(MACOS), None] {
        let plumesign = Plumesign::new(None);
        plumesign.save_state(identity);

        let requests = plumesign.logs_in();

        assert_eq!(what(&requests)[..3], PROVISIONING);
        assert_eq!(plumesign.adi_pb(), b"ADIB 1");
        plumesign.assert_account_works();
        assert_eq!(what(&plumesign.logs_in()), PASSWORD_AND_TOKEN);
        plumesign.assert_account_works();
    }
}

/// The saved token only works with the identity it was given to.
#[test]
fn a_login_that_fails_leaves_the_account_working() {
    let plumesign = Plumesign::new(None);
    plumesign.save_account(MACOS);
    plumesign.assert_account_works();

    let (success, _) = plumesign.login("wrong", "");
    assert!(!success);
    plumesign.assert_account_works();

    // Apple may be wary of new devices, so the next try is the same one.
    assert_eq!(what(&plumesign.logs_in()), PASSWORD_AND_TOKEN);
    assert_eq!(plumesign.adi_pb(), b"ADIB 1");
    plumesign.assert_account_works();
}

/// Accounts from before each had a state of its own share one.
#[test]
fn a_login_that_fails_leaves_an_account_with_the_shared_state_working() {
    let plumesign = Plumesign::new(None);
    plumesign.save_account(MAC_OS_X);
    std::fs::rename(plumesign.state_file(), plumesign.file("state.plist")).unwrap();
    plumesign.assert_account_works();

    let (success, _) = plumesign.login("wrong", "");
    assert!(!success);
    plumesign.assert_account_works();

    plumesign.logs_in();
    plumesign.assert_account_works();
    assert_eq!(plumesign.adi_pb(), b"ADIB 1");
}

/// atvloadly lists what a failed login leaves behind, so that it can be deleted.
#[test]
fn the_device_of_a_failed_login_can_be_removed() {
    for has_shared_state in [false, true] {
        let plumesign = Plumesign::new(None);
        if has_shared_state {
            plumesign.save_state(Some(MAC_OS_X));
            std::fs::rename(plumesign.state_file(), plumesign.file("state.plist")).unwrap();
        }
        let (success, _) = plumesign.login("wrong", "");
        assert!(!success);

        let (_, list) = plumesign.run(&["anisette", "list"], "");
        assert!(list.contains(USERNAME), "{list}");
        let (success, output) = plumesign.run(&["anisette", "remove", "-u", USERNAME], "");
        assert!(success, "{output}");

        let (_, list) = plumesign.run(&["anisette", "list"], "");
        assert!(!list.contains(USERNAME), "{list}");
        assert_eq!(plumesign.file("state.plist").exists(), has_shared_state);
    }
}

/// atvloadly kills plumesign when the login dialog is closed.
#[test]
fn a_login_that_is_killed_leaves_the_account_working() {
    let plumesign = Plumesign::new(Some("trustedDeviceSecondaryAuth"));
    plumesign.save_account(MACOS);

    let mut login = plumesign.start(&["account", "login", "-u", USERNAME, "-p", PASSWORD]);
    let start = Instant::now();
    while !what(&plumesign.apple.requests()).contains(&"/auth".to_string()) {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "no code was asked for"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    login.kill().unwrap();
    login.wait().unwrap();

    plumesign.assert_account_works();
}

/// atvloadly checks accounts in the background, so that can come first.
#[test]
fn an_account_can_log_in_after_its_anisette_data_was_reset_and_used() {
    let plumesign = Plumesign::new(None);
    plumesign.logs_in();

    let (success, output) = plumesign.run(&["anisette", "reset", "-u", USERNAME], "");
    assert!(success, "{output}");
    let (success, _) = plumesign.run(&["account", "teams"], "");
    assert!(!success, "the token belongs to the device before the reset");

    plumesign.logs_in();
    plumesign.assert_account_works();
}

#[test]
fn a_reset_also_discards_the_device_of_a_failed_login() {
    let plumesign = Plumesign::new(None);
    plumesign.save_account(MACOS);
    plumesign.login("wrong", "");

    let (success, output) = plumesign.run(&["anisette", "reset", "-u", USERNAME], "");
    assert!(success, "{output}");

    assert_eq!(what(&plumesign.logs_in())[..3], PROVISIONING);
    assert_eq!(plumesign.adi_pb(), b"ADIB 2");
    plumesign.assert_account_works();
}
