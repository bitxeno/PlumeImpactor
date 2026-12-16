use std::{
    fs,
    io::{Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, Instant},
};

use anyhow::Result;
use clap::{Args, Subcommand};
use idevice::afc::AfcClient;
use idevice::afc::opcode::AfcFopenMode;
use idevice::RsdService;
use idevice::dvt::message::AuxValue;
use idevice::house_arrest::HouseArrestClient;
use idevice::installation_proxy::InstallationProxyClient;
use idevice::lockdown::LockdownClient;
use idevice::mobile_image_mounter::ImageMounter;
use idevice::remote_pairing::{RemotePairingClient, RpPairingFile, RpPairingSocket};
use idevice::rsd::RsdHandshake;
use idevice::tcp::handle::AdapterHandle;
use plist::{Dictionary, Value};
use tokio::io::AsyncReadExt;

use crate::get_data_path;

#[derive(Debug, Args)]
#[command(arg_required_else_help = true, about = "App management commands")]
pub struct AppArgs {
    #[command(subcommand)]
    pub command: AppCommands,
}

#[derive(Debug, Subcommand)]
pub enum AppCommands {
    /// Enable JIT for an app over an RSD tunnel
    #[command(name = "enable-jit", alias = "enable_jit")]
    EnableJit(EnableJitArgs),
    /// Uninstall an app from the device (frees a free-account signing slot)
    Uninstall(AppUninstallArgs),
    /// Back up an installed app's data container to the host
    Backup(AppBackupArgs),
    /// Restore a previously saved data container back to the device
    Restore(AppRestoreArgs),
    /// List the bundle identifiers of the apps installed on the device
    List(AppListArgs),
}

#[derive(Debug, Args)]
#[command(
    arg_required_else_help = true,
    about = "List the bundle identifiers of the apps installed on the device"
)]
pub struct AppListArgs {
    /// Device IP address
    #[arg(short = 'i', long = "ip", value_name = "IP")]
    pub ip: String,

    /// Device pairing service port
    #[arg(short = 'p', long = "port", value_name = "PORT")]
    pub port: u16,

    /// Device UDID (resolves the pairing file from the default pairing_files directory)
    #[arg(long, value_name = "UDID")]
    pub udid: Option<String>,

    /// Path to the pairing file
    #[arg(
        short = 'f',
        long = "file",
        visible_alias = "pairing-file",
        value_name = "PAIRING_FILE"
    )]
    pub pairing_file: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    arg_required_else_help = true,
    about = "Enable JIT for an app over an RSD tunnel"
)]
pub struct EnableJitArgs {
    /// Device IP address
    #[arg(short = 'i', long = "ip", value_name = "IP")]
    pub ip: String,

    /// Device pairing service port
    #[arg(short = 'p', long = "port", value_name = "PORT")]
    pub port: u16,

    /// Device UDID (resolves pairing file from the default pairing_files directory)
    #[arg(long, value_name = "UDID")]
    pub udid: Option<String>,

    /// Path to the pairing file
    #[arg(
        short = 'f',
        long = "file",
        visible_alias = "pairing-file",
        value_name = "PAIRING_FILE"
    )]
    pub pairing_file: Option<String>,

    /// Bundle identifier of the app to enable JIT for
    #[arg(
        short = 'b',
        long = "bundle-identifier",
        visible_aliases = ["bundle-id", "bundleIdentifier"],
        value_name = "BUNDLE_ID"
    )]
    pub bundle_identifier: String,
}

/// The RSD endpoint of a device: an IP/port plus the pairing file that proves
/// the pairing. Shared by the app-state commands, which only speak RSD.
#[derive(Debug, Args)]
pub struct RsdTarget {
    /// Device IP address
    #[arg(short = 'i', long = "ip", value_name = "IP")]
    pub ip: String,

    /// Device pairing service port
    #[arg(short = 'p', long = "port", value_name = "PORT")]
    pub port: u16,

    /// Device UDID (resolves the pairing file from the default pairing_files directory)
    #[arg(long, value_name = "UDID")]
    pub udid: Option<String>,

    /// Path to the pairing file
    #[arg(
        short = 'f',
        long = "file",
        visible_alias = "pairing-file",
        value_name = "PAIRING_FILE"
    )]
    pub pairing_file: Option<String>,
}

#[derive(Debug, Args)]
#[command(about = "Uninstall an app from the device (frees a free-account signing slot)")]
pub struct AppUninstallArgs {
    #[command(flatten)]
    pub target: RsdTarget,

    /// Bundle identifier of the app to uninstall
    #[arg(
        short = 'b',
        long = "bundle-identifier",
        visible_aliases = ["bundle-id", "bundleIdentifier"],
        value_name = "BUNDLE_ID"
    )]
    pub bundle_identifier: String,
}

#[derive(Debug, Args)]
#[command(about = "Back up an installed app's data container to the host (note: App Group containers shared with widgets/extensions are NOT included)")]
pub struct AppBackupArgs {
    #[command(flatten)]
    pub target: RsdTarget,

    /// Bundle identifier of the app to back up
    #[arg(
        short = 'b',
        long = "bundle-identifier",
        visible_aliases = ["bundle-id", "bundleIdentifier"],
        value_name = "BUNDLE_ID"
    )]
    pub bundle_identifier: String,

    /// Destination directory (default: <data_path>/backups/<udid>/<bundle_id>/)
    #[arg(short = 'o', long = "output", value_name = "DIR")]
    pub output: Option<PathBuf>,

    /// Container-relative paths or globs to exclude (repeatable).
    /// `*`/`?`/`[...]` match within a path segment, a `**` segment matches
    /// across segments, and matching a directory excludes its whole subtree
    /// (e.g. `Library/Caches/com.onevcat.*`).
    /// SystemData and the container metadata plist are always excluded.
    #[arg(long = "exclude", value_name = "PATH")]
    pub exclude: Vec<String>,

    /// Force-include Library/Caches (default: included on tvOS, excluded on iOS)
    #[arg(long = "include-caches", conflicts_with = "exclude_caches")]
    pub include_caches: bool,

    /// Force-exclude Library/Caches (default: excluded on iOS, included on tvOS)
    #[arg(long = "exclude-caches", conflicts_with = "include_caches")]
    pub exclude_caches: bool,

    /// Include tmp (excluded by default)
    #[arg(long = "include-tmp")]
    pub include_tmp: bool,

    /// Overwrite an existing backup directory instead of refusing
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
#[command(about = "Restore a previously saved data container back to the device")]
pub struct AppRestoreArgs {
    #[command(flatten)]
    pub target: RsdTarget,

    /// Bundle identifier of the app to restore into
    #[arg(
        short = 'b',
        long = "bundle-identifier",
        visible_aliases = ["bundle-id", "bundleIdentifier"],
        value_name = "BUNDLE_ID"
    )]
    pub bundle_identifier: String,

    /// Source directory (default: <data_path>/backups/<udid>/<bundle_id>/)
    #[arg(long = "input", value_name = "DIR")]
    pub input: Option<PathBuf>,

    /// Delete existing files in the target container that are not in the backup
    #[arg(long)]
    pub clean: bool,
}

pub async fn execute(args: AppArgs) -> Result<()> {
    match args.command {
        AppCommands::EnableJit(jit_args) => enable_jit(jit_args).await,
        AppCommands::Uninstall(args) => uninstall_app(args).await,
        AppCommands::Backup(args) => backup_app(args).await,
        AppCommands::Restore(args) => restore_app(args).await,
        AppCommands::List(args) => list_apps(args).await,
    }
}

async fn enable_jit(args: EnableJitArgs) -> Result<()> {
    let pairing_file = if let Some(pairing_file) = args.pairing_file.as_deref() {
        PathBuf::from(pairing_file)
    } else if let Some(udid) = args.udid.as_deref() {
        get_data_path()
            .join("pairing_files")
            .join(format!("{}.plist", udid))
    } else {
        return Err(anyhow::anyhow!(
            "pairing file is required: provide --udid or --file"
        ));
    };

    if !pairing_file.is_file() {
        return Err(anyhow::anyhow!(
            "pairing file not found: {}",
            pairing_file.display()
        ));
    }

    let ip = IpAddr::from_str(&args.ip)
        .map_err(|e| anyhow::anyhow!("invalid IP '{}': {}", args.ip, e))?;
    let host_name = hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "plumesign".to_string());

    let pairing_file_path = pairing_file.clone();
    let mut pairing_file = RpPairingFile::read_from_file(&pairing_file)
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "invalid pairing file '{}': {}",
                pairing_file_path.display(),
                e
            )
        })?;
    if pairing_file.alt_irk.is_none() {
        return Err(anyhow::anyhow!(
            "invalid pairing file '{}': alt_irk is empty",
            pairing_file_path.display()
        ));
    }

    log::info!(
        "Enabling JIT for {} via RSD tunnel to {}:{}",
        args.bundle_identifier,
        args.ip,
        args.port
    );

    let conn = tokio::net::TcpStream::connect((ip, args.port)).await?;
    let conn = RpPairingSocket::new(conn);
    let mut rpc = RemotePairingClient::new(conn, &host_name, &mut pairing_file);

    let (mut provider, mut handshake) = rpc.start_tunnel(&args.ip).await?;

    // DVT instruments and debugproxy live in the Personalized developer
    // image. Fail early with a clear hint instead of an obscure service
    // error later.
    let mounted = match ImageMounter::connect_rsd(&mut provider, &mut handshake).await {
        Ok(mut mounter) => mounter.lookup_image("Personalized").await.is_ok(),
        Err(_) => false,
    };
    if !mounted {
        return Err(anyhow::anyhow!(
            "Personalized developer image is not mounted; mount it first with 'plumesign mount'"
        ));
    }

    let bundle_identifier =
        resolve_installed_bundle_id(&mut provider, &mut handshake, &args.bundle_identifier).await?;

    // Launch the app via DVT process control (Instruments remote server over
    // RSD).
    //
    // The DTX call is issued manually instead of going through
    // `ProcessControlClient::launch_app` so that the full device response is
    // logged and non-integer PID payloads / NSError dictionaries are surfaced
    // instead of collapsing into a generic `UnexpectedResponse`.
    let pid = {
        let mut remote_server = idevice::dvt::remote_server::RemoteServerClient::connect_rsd(
            &mut provider,
            &mut handshake,
        )
        .await?;
        let mut channel = remote_server
            .make_channel("com.apple.instruments.server.services.processcontrol")
            .await?;

        let mut options = Dictionary::new();
        options.insert("StartSuspendedKey".to_string(), Value::Boolean(false));
        // Never kill an already-running instance: launching with
        // KillExisting=false returns the existing PID, and (re-)attaching
        // the debugger is harmless, so JIT is ensured either way.
        options.insert("KillExisting".to_string(), Value::Boolean(false));

        channel
            .call_method(
                Some(Value::String(
                    "launchSuspendedProcessWithDevicePath:bundleIdentifier:environment:arguments:options:"
                        .to_string(),
                )),
                Some(vec![
                    AuxValue::archived_value(""),
                    AuxValue::archived_value(bundle_identifier.clone()),
                    AuxValue::archived_value(Dictionary::new()),
                    AuxValue::archived_value(Value::Array(Vec::new())),
                    AuxValue::archived_value(options),
                ]),
                true,
            )
            .await?;
        let res = channel.read_message().await?;
        log::debug!("Launch response: {:?}", res.data);
        match parse_pid(&res.data) {
            Some(pid) => {
                log::info!("Launched {bundle_identifier} with PID {pid}");
                pid
            }
            None => {
                let detail = res
                    .data
                    .as_ref()
                    .and_then(extract_ns_error_message)
                    .map(|message| format!(": {message}"))
                    .unwrap_or_default();
                return Err(anyhow::anyhow!(
                    "failed to launch {bundle_identifier}{detail}"
                ));
            }
        }
    };

    // Attach the debugger via debugproxy, which grants the process JIT
    // entitlement, then detach and let the app keep running.
    let mut debug_proxy =
        idevice::debug_proxy::DebugProxyClient::connect_rsd(&mut provider, &mut handshake).await?;

    let attach_command = format!("vAttach;{pid:x}");
    let attach_response = debug_proxy
        .send_command(attach_command.as_str().into())
        .await
        .map_err(|e| anyhow::anyhow!("failed to attach debugger to PID {pid}: {e:?}"))?;
    match attach_response.as_deref() {
        Some(response) if response.starts_with('T') => {
            log::info!("Debugger attached to PID {pid}: {response}");
        }
        Some(response) if response.starts_with('E') || response.is_empty() => {
            return Err(anyhow::anyhow!(
                "debugger failed to attach to PID {pid}: {response}"
            ));
        }
        Some(response) => {
            log::info!("Debugger attach response for PID {pid}: {response}");
        }
        None => {
            return Err(anyhow::anyhow!(
                "debugger attach to PID {pid} received no response"
            ));
        }
    }

    match debug_proxy.send_command("D".into()).await {
        Ok(response) => {
            log::info!("Debugger detached: {response:?}");
        }
        Err(e) => {
            log::warn!("Debugger detach returned error (JIT may still be enabled): {e:?}");
        }
    }

    log::info!("SUCCESS: JIT enabled for {bundle_identifier} (PID {pid})");
    Ok(())
}

// MARK: - RSD tunnel helpers

/// Opens an RSD tunnel to the device and returns the TCP handle plus the
/// handshake. Every app-state command runs over this.
async fn open_rsd_tunnel(
    target: &RsdTarget,
) -> Result<(AdapterHandle, RsdHandshake, String)> {
    let pairing_file = if let Some(pairing_file) = target.pairing_file.as_deref() {
        PathBuf::from(pairing_file)
    } else if let Some(udid) = target.udid.as_deref() {
        get_data_path()
            .join("pairing_files")
            .join(format!("{}.plist", udid))
    } else {
        return Err(anyhow::anyhow!(
            "pairing file is required: provide --udid or --file"
        ));
    };

    if !pairing_file.is_file() {
        return Err(anyhow::anyhow!(
            "pairing file not found: {}",
            pairing_file.display()
        ));
    }

    let ip = IpAddr::from_str(&target.ip)
        .map_err(|e| anyhow::anyhow!("invalid IP '{}': {}", target.ip, e))?;
    let host_name = hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "plumesign".to_string());

    let mut pairing_file = RpPairingFile::read_from_file(&pairing_file)
        .await
        .map_err(|e| anyhow::anyhow!("invalid pairing file: {e}"))?;

    let conn = tokio::net::TcpStream::connect((ip, target.port)).await?;
    let conn = RpPairingSocket::new(conn);
    let mut rpc = RemotePairingClient::new(conn, &host_name, &mut pairing_file);

    let (handle, handshake) = rpc.start_tunnel(&target.ip).await?;
    Ok((handle, handshake, host_name))
}

/// Reads the device UDID and whether it is a tvOS device over an established RSD tunnel.
async fn device_info(
    handle: &mut AdapterHandle,
    handshake: &mut RsdHandshake,
) -> Result<(String, bool)> {
    let mut lockdown = LockdownClient::connect_rsd(handle, handshake).await?;
    let value = lockdown.get_value(None, None).await?;
    let dict = value.as_dictionary();

    let udid = dict
        .and_then(|d| d.get("UniqueDeviceID"))
        .and_then(|v| v.as_string())
        .map(str::to_string)
        .or_else(|| {
            handshake
                .properties
                .get("UniqueDeviceID")
                .and_then(|v| v.as_string())
                .map(str::to_string)
        })
        .unwrap_or_default();

    let product_type = dict
        .and_then(|d| d.get("ProductType"))
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let device_class = dict
        .and_then(|d| d.get("DeviceClass"))
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let is_tvos = product_type.starts_with("AppleTV")
        || device_class.to_lowercase().contains("tvos")
        || device_class.to_lowercase().contains("appletv");

    Ok((udid, is_tvos))
}

/// The default on-host backup directory for a device/app pair.
fn default_backup_dir(udid: &str, bundle_id: &str) -> PathBuf {
    get_data_path()
        .join("backups")
        .join(udid)
        .join(bundle_id)
}

// MARK: - Uninstall

async fn uninstall_app(args: AppUninstallArgs) -> Result<()> {
    let (mut handle, mut handshake, _host) = open_rsd_tunnel(&args.target).await?;
    let bundle_id =
        resolve_installed_bundle_id(&mut handle, &mut handshake, &args.bundle_identifier).await?;
    let mut ip = InstallationProxyClient::connect_rsd(&mut handle, &mut handshake).await?;

    log::info!("Uninstalling {bundle_id} from the device");
    ip.uninstall(bundle_id.clone(), None).await.map_err(|e| {
        anyhow::anyhow!("failed to uninstall {bundle_id}: {e:?}")
    })?;
    log::info!("SUCCESS: uninstalled {bundle_id}");
    Ok(())
}

// MARK: - Backup / restore (house_arrest over RSD)

/// Paths that are never backed up: container system metadata and volatile data.
const ALWAYS_EXCLUDED_TOP: &[&str] = &["SystemData", ".com.apple.mobile_container_manager.metadata.plist"];

fn is_excluded(
    rel: &str,
    args: &AppBackupArgs,
    backup_caches: bool,
) -> bool {
    // rel uses '/' separators and is relative to the container root.
    let top = rel.split('/').next().unwrap_or(rel);
    if ALWAYS_EXCLUDED_TOP.contains(&top) {
        return true;
    }
    if !backup_caches && (top == "Library" && rel.starts_with("Library/Caches")) {
        return true;
    }
    if !args.include_tmp && top == "tmp" {
        return true;
    }
    args.exclude.iter().any(|ex| exclude_matches(rel, ex))
}

/// Whether the caller-supplied `--exclude` pattern `pattern` excludes the
/// container-relative path `rel`.
///
/// Patterns are matched per path segment: `*` and `?` and `[...]` character
/// classes (with ranges and `!`/`^` negation, `\` escapes the next character)
/// never cross a `/`, while a segment that is exactly `**` matches zero or
/// more whole segments. Empty segments are ignored, so leading/trailing
/// slashes do not matter. A pattern that matches `rel` itself or any of its
/// ancestor directories excludes the path, which prunes whole subtrees; a
/// pattern without metacharacters therefore behaves exactly like the plain
/// path-prefix matching used before.
fn exclude_matches(rel: &str, pattern: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    if pat_segs.is_empty() {
        return false;
    }
    let rel_segs: Vec<&str> = rel.split('/').collect();
    (1..=rel_segs.len()).any(|end| path_match(&pat_segs, &rel_segs[..end]))
}

/// Matches pattern segments against path segments; a `**` segment consumes
/// zero or more whole path segments.
fn path_match(pattern: &[&str], path: &[&str]) -> bool {
    if pattern.is_empty() {
        return path.is_empty();
    }
    if pattern[0] == "**" {
        if pattern.len() == 1 {
            return true;
        }
        return (0..=path.len()).any(|n| path_match(&pattern[1..], &path[n..]));
    }
    if path.is_empty() {
        return false;
    }
    segment_match(pattern[0], path[0]) && path_match(&pattern[1..], &path[1..])
}

/// Matches one glob segment (`*`, `?`, `[...]` classes, `\` escapes) against
/// one path segment. An unterminated `[` is treated as a literal `[`, so
/// plain names containing brackets keep matching themselves.
fn segment_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    segment_match_inner(&pat, &text)
}

fn segment_match_inner(pat: &[char], text: &[char]) -> bool {
    if pat.is_empty() {
        return text.is_empty();
    }
    match pat[0] {
        '*' => {
            let mut rest = &pat[1..];
            while rest.first() == Some(&'*') {
                rest = &rest[1..];
            }
            if rest.is_empty() {
                return true;
            }
            (0..=text.len()).any(|n| segment_match_inner(rest, &text[n..]))
        }
        '?' => !text.is_empty() && segment_match_inner(&pat[1..], &text[1..]),
        '[' => {
            if text.is_empty() {
                return false;
            }
            match class_match(&pat[1..], text[0]) {
                Some((matched, consumed)) => {
                    matched && segment_match_inner(&pat[1 + consumed..], &text[1..])
                }
                None => text[0] == '[' && segment_match_inner(&pat[1..], &text[1..]),
            }
        }
        '\\' if pat.len() >= 2 => {
            !text.is_empty() && text[0] == pat[1] && segment_match_inner(&pat[2..], &text[1..])
        }
        c => !text.is_empty() && text[0] == c && segment_match_inner(&pat[1..], &text[1..]),
    }
}

/// Tests `ch` against a `[...]` character class body (the characters after
/// `[`). On success returns whether `ch` is a member and how many characters
/// the class occupies up to and including the closing `]`; returns `None`
/// when the class is unterminated. A `]` in first position is a literal
/// member, ranges look like `a-z`, and a trailing `-` is literal.
fn class_match(chars: &[char], ch: char) -> Option<(bool, usize)> {
    let mut i = 0;
    let negate = matches!(chars.first(), Some('!') | Some('^'));
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < chars.len() {
        let c = chars[i];
        if c == ']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        if c == '\\' && i + 1 < chars.len() {
            if chars[i + 1] == ch {
                matched = true;
            }
            i += 2;
            continue;
        }
        if i + 2 < chars.len() && chars[i + 1] == '-' && chars[i + 2] != ']' {
            if c <= ch && ch <= chars[i + 2] {
                matched = true;
            }
            i += 3;
            continue;
        }
        if c == ch {
            matched = true;
        }
        i += 1;
    }
    None
}

// MARK: - Progress reporting

/// Prefix of the machine-readable progress lines printed to stdout by
/// `app backup` and `app restore`.
const PROGRESS_PREFIX: &str = "PLUMESIGN_PROGRESS ";

/// Minimum interval between two copy progress lines: a tree with many small
/// files would otherwise flood the pipe.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// Builds one progress event line: `PLUMESIGN_PROGRESS {json}`.
fn progress_event(
    phase: &str,
    stage: &str,
    done_files: usize,
    total_files: usize,
    done_bytes: u64,
    total_bytes: u64,
    path: Option<&str>,
) -> String {
    let mut event = serde_json::json!({
        "phase": phase,
        "stage": stage,
        "done_files": done_files,
        "total_files": total_files,
        "done_bytes": done_bytes,
        "total_bytes": total_bytes,
    });
    if let Some(path) = path {
        event["path"] = serde_json::Value::String(path.to_string());
    }
    format!("{PROGRESS_PREFIX}{event}")
}

/// Whether a copied file should produce a progress line: always for the last
/// file, otherwise only after PROGRESS_INTERVAL has passed.
fn should_emit_progress(done_files: usize, total_files: usize, elapsed: Duration) -> bool {
    done_files == total_files || elapsed >= PROGRESS_INTERVAL
}

/// Prints line-delimited JSON progress events to stdout so the host can show
/// the current step and progress of a backup or restore.
struct ProgressReporter {
    phase: &'static str,
    total_files: usize,
    total_bytes: u64,
    last_emit: Option<Instant>,
}

impl ProgressReporter {
    fn new(phase: &'static str) -> Self {
        Self {
            phase,
            total_files: 0,
            total_bytes: 0,
            last_emit: None,
        }
    }

    fn emit(&mut self, stage: &str, done_files: usize, done_bytes: u64, path: Option<&str>) {
        println!(
            "{}",
            progress_event(
                self.phase,
                stage,
                done_files,
                self.total_files,
                done_bytes,
                self.total_bytes,
                path
            )
        );
        self.last_emit = Some(Instant::now());
    }

    /// scan_start reports that the pre-walk that counts the tree has begun.
    fn scan_start(&mut self) {
        self.emit("scan", 0, 0, None);
    }

    /// scan_done reports the totals the pre-walk found.
    fn scan_done(&mut self, total_files: usize, total_bytes: u64) {
        self.total_files = total_files;
        self.total_bytes = total_bytes;
        self.emit("scan", 0, 0, None);
    }

    /// report_scan records how much of the tree the pre-walk has counted so
    /// far. The totals are not known yet, so it only reports the running
    /// counters, throttled so a deep tree does not flood the pipe.
    fn report_scan(&mut self, done_files: usize, done_bytes: u64, path: &str) {
        let elapsed = self
            .last_emit
            .map(|t| t.elapsed())
            .unwrap_or(PROGRESS_INTERVAL);
        if elapsed >= PROGRESS_INTERVAL {
            self.emit("scan", done_files, done_bytes, Some(path));
        }
    }

    /// report_file records one copied file, throttled except for the last one.
    fn report_file(&mut self, done_files: usize, done_bytes: u64, path: &str) {
        let elapsed = self
            .last_emit
            .map(|t| t.elapsed())
            .unwrap_or(PROGRESS_INTERVAL);
        if should_emit_progress(done_files, self.total_files, elapsed) {
            self.emit("copy", done_files, done_bytes, Some(path));
        }
    }

    fn done(&mut self, done_files: usize, done_bytes: u64) {
        self.emit("done", done_files, done_bytes, None);
    }
}

/// What one pre-walk entry is: a directory to create or a regular file to copy
/// with the size the device reported.
enum TreeEntryKind {
    Dir,
    File { size: u64 },
}

/// One node the pre-walk found in the container. The backup copies exactly
/// these entries, so the device tree is walked only once: listing a directory
/// returns names without their type or size, so every entry needs its own
/// metadata round trip and a second walk would pay for all of them again.
struct TreeEntry {
    /// Path relative to the container root, with '/' separators.
    rel: String,
    kind: TreeEntryKind,
}

/// Counts the files and bytes a backup would copy without reading any file and
/// records every entry the backup then copies. The exclusion rules decide what
/// is left out, so the manifest and the totals always agree.
async fn scan_tree(
    afc: &mut AfcClient,
    rel: &str,
    args: &AppBackupArgs,
    backup_caches: bool,
    stats: &mut (usize, u64),
    manifest: &mut Vec<TreeEntry>,
    progress: &mut ProgressReporter,
) -> Result<()> {
    let device_path = if rel.is_empty() {
        "/".to_string()
    } else {
        format!("/{rel}")
    };
    let names = afc.list_dir(device_path.clone()).await.map_err(|e| {
        anyhow::anyhow!("failed to list {device_path}: {e:?}")
    })?;

    for name in names {
        if name == "." || name == ".." {
            continue;
        }
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if is_excluded(&child_rel, args, backup_caches) {
            log::debug!("backup: skipping excluded {child_rel}");
            continue;
        }
        let child_device = format!("/{child_rel}");
        let info = afc.get_file_info(child_device.clone()).await.map_err(|e| {
            anyhow::anyhow!("failed to get file info for {child_device}: {e:?}")
        })?;
        match info.st_ifmt.as_str() {
            "S_IFDIR" => {
                manifest.push(TreeEntry {
                    rel: child_rel.clone(),
                    kind: TreeEntryKind::Dir,
                });
                Box::pin(scan_tree(
                    afc,
                    &child_rel,
                    args,
                    backup_caches,
                    stats,
                    manifest,
                    progress,
                ))
                .await?;
            }
            "S_IFREG" => {
                let size = info.size as u64;
                manifest.push(TreeEntry {
                    rel: child_rel.clone(),
                    kind: TreeEntryKind::File { size },
                });
                stats.0 += 1;
                stats.1 += size;
                progress.report_scan(stats.0, stats.1, &child_rel);
            }
            other => {
                log::warn!("backup: skipping {child_rel} (unsupported type {other})");
            }
        }
    }
    Ok(())
}

/// Counts the files and bytes of a local directory tree (the source of a
/// restore) without reading any file.
fn count_local_tree(dir: &Path, stats: &mut (usize, u64)) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            count_local_tree(&path, stats)?;
        } else if path.is_file() {
            stats.0 += 1;
            stats.1 += entry.metadata()?.len();
        }
    }
    Ok(())
}

/// Copies the entries the pre-walk recorded into `dest`, creating the
/// directories and downloading the files. The manifest already holds the type
/// and size of every entry, so this pass needs no metadata round trips.
async fn backup_manifest(
    afc: &mut AfcClient,
    manifest: &[TreeEntry],
    dest: &Path,
    stats: &mut (usize, u64),
    progress: &mut ProgressReporter,
) -> Result<()> {
    fs::create_dir_all(dest)?;
    for entry in manifest {
        let target = dest.join(&entry.rel);
        match entry.kind {
            TreeEntryKind::Dir => {
                fs::create_dir_all(&target)?;
            }
            TreeEntryKind::File { size } => {
                let device_path = format!("/{}", entry.rel);
                let mut file = afc.open(device_path.clone(), AfcFopenMode::RdOnly).await.map_err(|e| {
                    anyhow::anyhow!("failed to open {device_path}: {e:?}")
                })?;
                // The size is already known, so read that many bytes: read_entire
                // would ask the device for the file size again. take bounds the
                // read in case the file changed since the scan.
                let mut data = Vec::with_capacity(size as usize);
                (&mut file)
                    .take(size)
                    .read_to_end(&mut data)
                    .await
                    .map_err(|e| anyhow::anyhow!("failed to read {device_path}: {e:?}"))?;
                file.close().await.map_err(|e| {
                    anyhow::anyhow!("failed to close {device_path}: {e:?}")
                })?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut out = fs::File::create(&target)?;
                out.write_all(&data)?;
                stats.0 += 1;
                stats.1 += data.len() as u64;
                log::info!("backup: {} ({} bytes)", entry.rel, data.len());
                progress.report_file(stats.0, stats.1, &entry.rel);
            }
        }
    }
    Ok(())
}

/// Lists the bundle identifiers of the installed user apps. Backup, restore and
/// uninstall take the identifier the caller gives them, so this is how a user
/// finds the identifier the device actually has (signing may have appended a
/// team suffix to the one from the IPA).
async fn list_apps(args: AppListArgs) -> Result<()> {
    let target = RsdTarget {
        ip: args.ip,
        port: args.port,
        udid: args.udid,
        pairing_file: args.pairing_file,
    };
    let (mut handle, mut handshake, _host) = open_rsd_tunnel(&target).await?;
    let mut ip = InstallationProxyClient::connect_rsd(&mut handle, &mut handshake).await?;
    let apps = ip.get_apps(Some("User"), None).await?;

    let mut identifiers: Vec<&String> = apps.keys().collect();
    identifiers.sort();
    for identifier in identifiers {
        println!("{identifier}");
    }
    Ok(())
}

/// Resolves the bundle identifier of an installed app before its container is
/// opened. Signing appends ".<team_id>" to the identifier unless the caller
/// pinned one, so an identifier taken from the IPA or from an older record can
/// lack the suffix the device knows: an installed identifier either equals the
/// requested one or extends it past a '.'. The requested identifier is kept
/// when it is installed, so a caller that already passes the installed one
/// (atvloadly records it after installing) is unaffected.
async fn resolve_installed_bundle_id(
    provider: &mut impl idevice::provider::RsdProvider,
    handshake: &mut RsdHandshake,
    requested: &str,
) -> Result<String> {
    let mut ip = InstallationProxyClient::connect_rsd(provider, handshake)
        .await
        .map_err(|e| {
            anyhow::anyhow!("failed to connect to the installation proxy to look up '{requested}': {e:?}")
        })?;
    let apps = ip.get_apps(Some("User"), None).await.map_err(|e| {
        anyhow::anyhow!("failed to list the installed apps to look up '{requested}': {e:?}")
    })?;

    match pick_installed_identifier(requested, apps.keys().map(|s| s.as_str())) {
        InstalledMatch::Exact(id) => Ok(id.to_string()),
        InstalledMatch::TeamSuffix(id) => {
            log::info!("Resolved bundle identifier '{requested}' to installed app '{id}'");
            Ok(id.to_string())
        }
        InstalledMatch::Missing => Err(anyhow::anyhow!(
            "app '{requested}' is not installed (no installed user app ID equals it or starts with '{requested}.'); list the installed IDs with 'plumesign app list'"
        )),
        InstalledMatch::Ambiguous(candidates) => Err(anyhow::anyhow!(
            "'{requested}' matches several installed apps ({}); pass the full bundle identifier",
            candidates.join(", ")
        )),
    }
}

/// How a requested bundle identifier relates to the installed ones.
enum InstalledMatch<'a> {
    /// The device has an app under exactly this identifier.
    Exact(&'a str),
    /// Exactly one installed app extends the identifier past a '.', which is
    /// what signing appends when it suffixes the identifier with the team ID.
    TeamSuffix(&'a str),
    /// No installed app equals or extends the identifier.
    Missing,
    /// Several installed apps extend it, so the intended one is unknown.
    Ambiguous(Vec<&'a str>),
}

/// Matches a requested bundle identifier against the installed ones.
fn pick_installed_identifier<'a>(
    requested: &str,
    installed: impl Iterator<Item = &'a str>,
) -> InstalledMatch<'a> {
    let mut extended = Vec::new();
    for id in installed {
        if id == requested {
            return InstalledMatch::Exact(id);
        }
        if id
            .strip_prefix(requested)
            .is_some_and(|rest| rest.starts_with('.'))
        {
            extended.push(id);
        }
    }
    extended.sort_unstable();
    match extended.len() {
        0 => InstalledMatch::Missing,
        1 => InstalledMatch::TeamSuffix(extended[0]),
        _ => InstalledMatch::Ambiguous(extended),
    }
}

/// Opens an app's data container over house_arrest for an already resolved
/// bundle identifier.
async fn vend_app_container(
    handle: &mut AdapterHandle,
    handshake: &mut RsdHandshake,
    bundle_id: &str,
) -> Result<AfcClient> {
    let ha = HouseArrestClient::connect_rsd(handle, handshake).await?;
    ha.vend_container(bundle_id.to_string())
        .await
        .map_err(|e| anyhow::anyhow!("failed to access container of {bundle_id}: {e:?}"))
}

async fn backup_app(args: AppBackupArgs) -> Result<()> {
    let (mut handle, mut handshake, _host) = open_rsd_tunnel(&args.target).await?;
    let (udid, is_tvos) = device_info(&mut handle, &mut handshake).await?;
    let resolved =
        resolve_installed_bundle_id(&mut handle, &mut handshake, &args.bundle_identifier).await?;

    // Caches hold real data on tvOS but are disposable on iOS by default.
    let backup_caches = if args.include_caches {
        true
    } else if args.exclude_caches {
        false
    } else {
        is_tvos
    };

    let dest = args.output.clone().unwrap_or_else(|| default_backup_dir(&udid, &resolved));
    if dest.exists() && !args.force {
        return Err(anyhow::anyhow!(
            "backup destination {} already exists; pass --force to overwrite",
            dest.display()
        ));
    }
    // Write to a temp dir first, then swap into place on success.
    let staging: PathBuf = get_data_path()
        .join("backups")
        .join(".staging")
        .join(format!("{}-{}", resolved, std::process::id()));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir_all(&staging)?;

    log::info!(
        "Backing up {resolved} to {} (caches: {}, platform: {})",
        dest.display(),
        if backup_caches { "included" } else { "excluded" },
        if is_tvos { "tvOS" } else { "iOS" }
    );
    log::warn!(
        "App Group containers shared with widgets/extensions are not accessible via house_arrest and are NOT included in this backup"
    );
    let mut afc = vend_app_container(&mut handle, &mut handshake, &resolved).await?;

    let mut progress = ProgressReporter::new("backup");
    progress.scan_start();
    let mut total = (0usize, 0u64);
    let mut manifest = Vec::new();
    scan_tree(
        &mut afc,
        "",
        &args,
        backup_caches,
        &mut total,
        &mut manifest,
        &mut progress,
    )
    .await?;
    progress.scan_done(total.0, total.1);

    let mut stats = (0usize, 0u64);
    let result = backup_manifest(&mut afc, &manifest, &staging, &mut stats, &mut progress).await;

    if let Err(e) = result {
        let _ = fs::remove_dir_all(&staging);
        return Err(e);
    }

    if dest.exists() {
        fs::remove_dir_all(&dest)?;
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&staging, &dest)?;

    log::info!(
        "SUCCESS: backed up {} files ({} bytes) from {resolved} to {}",
        stats.0,
        stats.1,
        dest.display()
    );
    progress.done(stats.0, stats.1);
    Ok(())
}

/// Recursively upload a host directory tree into a device AFC directory.
async fn restore_tree(
    afc: &mut AfcClient,
    rel: &str,
    src: &Path,
    stats: &mut (usize, u64),
    progress: &mut ProgressReporter,
) -> Result<()> {
    let device_path = if rel.is_empty() {
        "/".to_string()
    } else {
        format!("/{rel}")
    };
    // Create the directory if it does not exist yet.
    if !rel.is_empty() {
        // ignore "already exists" errors
        let _ = afc.mk_dir(device_path.clone()).await;
    }

    let mut entries: Vec<_> = fs::read_dir(src)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let child_device = format!("/{child_rel}");
        let path = entry.path();
        if path.is_dir() {
            Box::pin(restore_tree(afc, &child_rel, &path, stats, progress)).await?;
        } else if path.is_file() {
            let mut input = fs::File::open(&path)?;
            let mut data = Vec::new();
            input.read_to_end(&mut data)?;
            let mut file = afc.open(child_device.clone(), AfcFopenMode::WrOnly).await.map_err(|e| {
                anyhow::anyhow!("failed to open {child_device} for write: {e:?}")
            })?;
            file.write_entire(&data).await.map_err(|e| {
                anyhow::anyhow!("failed to write {child_device}: {e:?}")
            })?;
            file.close().await.map_err(|e| {
                anyhow::anyhow!("failed to close {child_device}: {e:?}")
            })?;
            stats.0 += 1;
            stats.1 += data.len() as u64;
            log::info!("restore: {child_rel} ({} bytes)", data.len());
            progress.report_file(stats.0, stats.1, &child_rel);
        }
    }
    Ok(())
}

async fn restore_app(args: AppRestoreArgs) -> Result<()> {
    let (mut handle, mut handshake, _host) = open_rsd_tunnel(&args.target).await?;
    let (udid, _is_tvos) = device_info(&mut handle, &mut handshake).await?;
    let resolved =
        resolve_installed_bundle_id(&mut handle, &mut handshake, &args.bundle_identifier).await?;

    let src = args.input.clone().unwrap_or_else(|| default_backup_dir(&udid, &resolved));
    if !src.is_dir() {
        return Err(anyhow::anyhow!(
            "backup directory {} does not exist",
            src.display()
        ));
    }

    log::info!("Restoring {resolved} from {}", src.display());
    let mut afc = vend_app_container(&mut handle, &mut handshake, &resolved).await?;

    let mut progress = ProgressReporter::new("restore");
    let mut total = (0usize, 0u64);
    count_local_tree(&src, &mut total)?;
    progress.scan_done(total.0, total.1);

    if args.clean {
        // Remove everything except excluded top-level entries.
        let entries = afc.list_dir("/").await.map_err(|e| anyhow::anyhow!("failed to list container: {e:?}"))?;
        progress.emit("clean", 0, 0, None);
        let mut removed = 0usize;
        for name in entries {
            if name == "." || name == ".." || ALWAYS_EXCLUDED_TOP.contains(&name.as_str()) {
                continue;
            }
            log::info!("restore: cleaning /{name}");
            if let Err(e) = afc.remove_all(format!("/{name}")).await {
                log::warn!("restore: failed to clean /{name}: {e:?}");
            } else {
                removed += 1;
            }
        }
        progress.emit("clean", removed, 0, None);
    }

    let mut stats = (0usize, 0u64);
    restore_tree(&mut afc, "", &src, &mut stats, &mut progress).await?;

    log::info!(
        "SUCCESS: restored {} files ({} bytes) into {resolved}",
        stats.0,
        stats.1
    );
    progress.done(stats.0, stats.1);
    Ok(())
}

fn parse_pid(value: &Option<Value>) -> Option<u64> {
    match value {
        Some(Value::Integer(v)) => v.as_unsigned(),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
}

fn extract_ns_error_message(value: &Value) -> Option<String> {
    let dict = match value {
        Value::Dictionary(dict) => dict,
        _ => return None,
    };

    let user_info = match dict.get("NSUserInfo") {
        Some(Value::Array(items)) => items,
        _ => {
            return dict
                .get("NSLocalizedDescription")
                .and_then(Value::as_string)
                .map(ToOwned::to_owned);
        }
    };

    let mut description = dict
        .get("NSLocalizedDescription")
        .and_then(Value::as_string)
        .map(ToOwned::to_owned);
    let mut reason = dict
        .get("NSLocalizedFailureReason")
        .and_then(Value::as_string)
        .map(ToOwned::to_owned);

    for entry in user_info {
        let Value::Dictionary(item) = entry else {
            continue;
        };

        let key = item.get("key").and_then(Value::as_string);
        let value = item.get("value");

        match (key, value) {
            (Some("NSLocalizedDescription"), Some(Value::String(s))) if description.is_none() => {
                description = Some(s.clone());
            }
            (Some("NSLocalizedFailureReason"), Some(Value::String(s))) if reason.is_none() => {
                reason = Some(s.clone());
            }
            (Some("NSUnderlyingError"), Some(v)) => {
                if let Some(message) = extract_ns_error_message(v) {
                    return Some(message);
                }
            }
            _ => {}
        }
    }

    match (description, reason) {
        (Some(description), Some(reason)) => Some(format!("{description}: {reason}")),
        (Some(description), None) => Some(description),
        (None, Some(reason)) => Some(reason),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(requested: &str, ids: &[&str]) -> String {
        match pick_installed_identifier(requested, ids.iter().copied()) {
            InstalledMatch::Exact(id) => format!("exact:{id}"),
            InstalledMatch::TeamSuffix(id) => format!("suffix:{id}"),
            InstalledMatch::Missing => "missing".to_string(),
            InstalledMatch::Ambiguous(ids) => format!("ambiguous:{}", ids.join(",")),
        }
    }

    #[test]
    fn installed_match_keeps_an_exact_identifier() {
        assert_eq!(
            matches("com.example.app", &["com.example.app", "com.example.app.A1B2"]),
            "exact:com.example.app"
        );
    }

    #[test]
    fn installed_match_adds_the_missing_team_suffix() {
        assert_eq!(
            matches("com.example.app", &["com.example.app.A1B2"]),
            "suffix:com.example.app.A1B2"
        );
    }

    #[test]
    fn installed_match_needs_the_dot_boundary() {
        // "com.example.ap" must not match "com.example.app.A1B2".
        assert_eq!(
            matches("com.example.ap", &["com.example.app.A1B2"]),
            "missing"
        );
    }

    #[test]
    fn installed_match_reports_an_ambiguous_suffix() {
        assert_eq!(
            matches("com.example.app", &["com.example.app.B", "com.example.app.A"]),
            "ambiguous:com.example.app.A,com.example.app.B"
        );
    }

    #[test]
    fn progress_event_is_one_json_line() {
        let line = progress_event(
            "backup",
            "copy",
            12,
            123,
            1024,
            4096,
            Some("Library/x.db"),
        );
        assert!(line.starts_with(PROGRESS_PREFIX));
        assert!(!line.contains('\n'));
        let value: serde_json::Value =
            serde_json::from_str(line.trim_start_matches(PROGRESS_PREFIX)).unwrap();
        assert_eq!(value["phase"], "backup");
        assert_eq!(value["stage"], "copy");
        assert_eq!(value["done_files"], 12);
        assert_eq!(value["total_files"], 123);
        assert_eq!(value["done_bytes"], 1024);
        assert_eq!(value["total_bytes"], 4096);
        assert_eq!(value["path"], "Library/x.db");
    }

    #[test]
    fn progress_event_omits_path_when_absent() {
        let line = progress_event("backup", "done", 123, 123, 4096, 4096, None);
        let value: serde_json::Value =
            serde_json::from_str(line.trim_start_matches(PROGRESS_PREFIX)).unwrap();
        assert!(value.get("path").is_none());
    }

    #[test]
    fn progress_throttles_between_files_but_always_emits_the_last() {
        assert!(should_emit_progress(1, 100, PROGRESS_INTERVAL));
        assert!(!should_emit_progress(1, 100, Duration::from_millis(1)));
        assert!(should_emit_progress(100, 100, Duration::from_millis(1)));
    }

    #[test]
    fn report_scan_throttles_between_entries() {
        let mut progress = ProgressReporter::new("backup");
        // No previous emit, so the first call always reports.
        progress.report_scan(1, 10, "a.txt");
        let last_emit = progress.last_emit;
        // A second call right after is throttled away.
        progress.report_scan(2, 20, "b.txt");
        assert_eq!(progress.last_emit, last_emit);
        // The totals stay unknown until the pre-walk finishes.
        assert_eq!(progress.total_files, 0);
        assert_eq!(progress.total_bytes, 0);
    }

    #[test]
    fn count_local_tree_counts_files_and_bytes() {
        let root = std::env::temp_dir().join(format!(
            "plumesign-count-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("a.txt"), b"hello").unwrap();
        fs::write(root.join("sub/b.bin"), vec![0u8; 10]).unwrap();

        let mut stats = (0usize, 0u64);
        count_local_tree(&root, &mut stats).unwrap();
        assert_eq!(stats, (2, 15));

        fs::remove_dir_all(&root).unwrap();
    }

    fn backup_args(exclude: &[&str]) -> AppBackupArgs {
        AppBackupArgs {
            target: RsdTarget {
                ip: "127.0.0.1".to_string(),
                port: 1080,
                udid: None,
                pairing_file: None,
            },
            bundle_identifier: "com.example.app".to_string(),
            output: None,
            exclude: exclude.iter().map(|s| s.to_string()).collect(),
            include_caches: false,
            exclude_caches: false,
            include_tmp: false,
            force: false,
        }
    }

    #[test]
    fn segment_match_supports_star_question_classes_and_escapes() {
        assert!(segment_match("*", ""));
        assert!(segment_match("a*c", "abbbc"));
        assert!(segment_match("com.onevcat.*", "com.onevcat.Kingfisher.ImageCache.default"));
        assert!(!segment_match("com.onevcat.*", "com.google.foo"));
        assert!(segment_match("com.apple.dyl?", "com.apple.dyld"));
        assert!(!segment_match("com.apple.dyl?", "com.apple.dyl"));
        assert!(segment_match("[0-9]", "5"));
        assert!(!segment_match("[0-9]", "a"));
        assert!(segment_match("[!0-9]", "a"));
        assert!(!segment_match("[!0-9]", "5"));
        assert!(segment_match("[^0-9]", "a"));
        assert!(segment_match("[]a]", "]"));
        assert!(segment_match("[a-]", "-"));
        assert!(segment_match("\\*", "*"));
        assert!(!segment_match("\\*", "x"));
        // An unterminated '[' stays literal, as do plain names.
        assert!(segment_match("[ab", "[ab"));
        assert!(segment_match("SplashBoard", "SplashBoard"));
        assert!(!segment_match("SplashBoard", "SplashBoard2"));
    }

    #[test]
    fn exclude_glob_matching_a_directory_prunes_its_subtree() {
        // Plain paths keep the previous exact-or-subtree semantics.
        assert!(exclude_matches(
            "Library/Caches/com.onevcat.Kingfisher.ImageCache.default/abc123",
            "Library/Caches/com.onevcat.Kingfisher.ImageCache.default"
        ));
        assert!(!exclude_matches(
            "Library/Caches/com.onevcat.Kingfisher.ImageCache.default2/abc123",
            "Library/Caches/com.onevcat.Kingfisher.ImageCache.default"
        ));
        // Segment wildcards match the directory, pruning everything below.
        assert!(exclude_matches(
            "Library/Caches/com.onevcat.Kingfisher.ImageCache.default/abc123",
            "Library/Caches/com.onevcat.*"
        ));
        assert!(exclude_matches(
            "Library/Caches/com.apple.dyld/BilibiliLive.dyld4",
            "Library/Caches/*"
        ));
        assert!(!exclude_matches(
            "Library/Caches/com.etan.tv.BilibiliLive.8245MZ34WA/Cache.db",
            "Library/Caches/com.onevcat.*"
        ));
        // Leading/trailing slashes are ignored.
        assert!(exclude_matches("Library/SplashBoard/x.ktx", "/Library/SplashBoard/"));
        assert!(!exclude_matches("Library/SplashBoard/x.ktx", ""));
    }

    #[test]
    fn exclude_glob_double_star_crosses_segments() {
        assert!(exclude_matches("Library/Caches/a/b/Cache.db", "**/Cache.db"));
        assert!(exclude_matches("Cache.db", "**/Cache.db"));
        assert!(exclude_matches("Library/Caches", "Library/**/Caches"));
        assert!(exclude_matches("Library/a/b/Cache.db", "Library/**/Cache.db"));
        assert!(!exclude_matches("Library/Caches/a/Cache.db-shm", "**/Cache.db"));
        assert!(!exclude_matches("Library/Caches/a/b.bin", "Library/**/Cache.db"));
    }

    #[test]
    fn is_excluded_honours_the_caller_glob_blacklist() {
        let args = backup_args(&["Library/Caches/com.onevcat.*", "Library/SplashBoard"]);
        assert!(is_excluded(
            "Library/Caches/com.onevcat.Kingfisher.ImageCache.default/abc123",
            &args,
            true
        ));
        assert!(is_excluded("Library/SplashBoard/Snapshots/x.ktx", &args, true));
        assert!(!is_excluded(
            "Library/Caches/com.etan.tv.BilibiliLive.8245MZ34WA/Cache.db",
            &args,
            true
        ));
        // The platform caches switch still wins when caches are off.
        assert!(is_excluded(
            "Library/Caches/com.etan.tv.BilibiliLive.8245MZ34WA/Cache.db",
            &args,
            false
        ));
        // System paths stay excluded regardless of the blacklist.
        assert!(is_excluded("SystemData/foo", &args, true));
        assert!(!is_excluded("Documents/keep.txt", &args, true));
    }
}
