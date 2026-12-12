use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    path::PathBuf,
    str::FromStr,
};

use anyhow::Result;
use clap::{Args, Subcommand};
use idevice::RsdService;
use idevice::dvt::message::AuxValue;
use idevice::installation_proxy::InstallationProxyClient;
use idevice::lockdown::LockdownClient;
use idevice::mobile_image_mounter::ImageMounter;
use idevice::remote_pairing::{RemotePairingClient, RpPairingFile, RpPairingSocket};
use idevice::rsd::RsdHandshake;
use idevice::tcp::handle::AdapterHandle;
use plist::{Dictionary, Value};
use plume_core::{CertificateIdentity, developer::qh::devices::DeviceType};
use plume_utils::{Bundle, Device, Package, PlistInfoTrait, Signer, SignerMode, SignerOptions};
use serde_json::json;

use crate::commands::account::{get_authenticated_account, teams};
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
    /// Show whether an installed app is deactivated (no provisioning profile)
    State(AppStateArgs),
    /// Remove an app's provisioning profiles to free a signing slot (app and data stay)
    Deactivate(AppDeactivateArgs),
    /// Sign an app again and install its profiles, re-activating a deactivated app
    Activate(AppActivateArgs),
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
#[command(about = "Show whether an installed app is deactivated (no provisioning profile)")]
pub struct AppStateArgs {
    #[command(flatten)]
    pub target: RsdTarget,

    /// Bundle identifier of the app to inspect
    #[arg(
        short = 'b',
        long = "bundle-identifier",
        visible_aliases = ["bundle-id", "bundleIdentifier"],
        value_name = "BUNDLE_ID"
    )]
    pub bundle_identifier: String,

    /// Print the state as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(about = "Remove an app's provisioning profiles to free a signing slot (app and data stay)")]
pub struct AppDeactivateArgs {
    #[command(flatten)]
    pub target: RsdTarget,

    /// Bundle identifier of the app to deactivate
    #[arg(
        short = 'b',
        long = "bundle-identifier",
        visible_aliases = ["bundle-id", "bundleIdentifier"],
        value_name = "BUNDLE_ID"
    )]
    pub bundle_identifier: String,

    /// Extra bundle identifiers whose profiles must never be removed
    #[arg(long = "protect", value_name = "BUNDLE_ID")]
    pub protect: Vec<String>,
}

#[derive(Debug, Args)]
#[command(about = "Sign an app again and install its profiles, re-activating a deactivated app")]
pub struct AppActivateArgs {
    #[command(flatten)]
    pub target: RsdTarget,

    /// Bundle identifier of the app to activate
    #[arg(
        short = 'b',
        long = "bundle-identifier",
        visible_aliases = ["bundle-id", "bundleIdentifier"],
        value_name = "BUNDLE_ID"
    )]
    pub bundle_identifier: String,

    /// The app bundle or package used to sign it again (.app or .ipa)
    #[arg(long, value_name = "PACKAGE")]
    pub package: PathBuf,

    /// Account email to use (defaults to the selected account)
    #[arg(short = 'u', long = "username", value_name = "EMAIL")]
    pub username: Option<String>,

    /// Serial number of a certificate the user approved revoking when the
    /// account is at its certificate limit (same semantics as `sign`).
    #[arg(long = "revoke-certificate", value_name = "SERIAL")]
    pub revoke_certificate: Option<String>,
}

pub async fn execute(args: AppArgs) -> Result<()> {
    match args.command {
        AppCommands::EnableJit(jit_args) => enable_jit(jit_args).await,
        AppCommands::State(state_args) => show_state(state_args).await,
        AppCommands::Deactivate(deactivate_args) => deactivate(deactivate_args).await,
        AppCommands::Activate(activate_args) => activate(activate_args).await,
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

    // Resolve the bundle identifier against installed apps. Signing appends
    // ".<team_id>" to the original identifier, so launching with the original
    // ID misses; fall back to prefix matching in that case.
    let bundle_identifier =
        resolve_bundle_identifier(&mut provider, &mut handshake, &args.bundle_identifier).await?;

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

// MARK: - Deactivate / activate (RSD)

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

/// Reads the device identity from lockdown over an established RSD tunnel.
async fn device_identity(
    handle: &mut AdapterHandle,
    handshake: &mut RsdHandshake,
) -> Result<(String, String, DeviceType)> {
    let mut lockdown = LockdownClient::connect_rsd(handle, handshake).await?;
    let value = lockdown.get_value(None, None).await?;
    let dict = value.as_dictionary();

    let name = dict
        .and_then(|d| d.get("DeviceName"))
        .and_then(|v| v.as_string())
        .unwrap_or_default()
        .to_string();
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
    let device_class = dict
        .and_then(|d| d.get("DeviceClass"))
        .and_then(|v| v.as_string())
        .unwrap_or_default()
        .to_string();
    let device_type = match DeviceType::from_string(&device_class) {
        DeviceType::Any => {
            let product_type = dict
                .and_then(|d| d.get("ProductType"))
                .and_then(|v| v.as_string())
                .unwrap_or_default();
            if product_type.starts_with("AppleTV") {
                DeviceType::Tvos
            } else {
                DeviceType::Any
            }
        }
        device_type => device_type,
    };

    Ok((name, udid, device_type))
}

/// Lists installed user apps and resolves `requested` to the installed bundle
/// identifier (signing appends `.{team_id}`, so a plain id has to be matched by
/// prefix).
async fn resolve_installed_apps(
    handle: &mut AdapterHandle,
    handshake: &mut RsdHandshake,
    requested: &str,
) -> Result<(HashMap<String, Value>, String)> {
    let mut ip = InstallationProxyClient::connect_rsd(handle, handshake).await?;
    let apps = ip.get_apps(Some("User"), None).await?;
    let resolved = match_installed_bundle_id(requested, &apps)?;
    Ok((apps, resolved))
}

async fn installed_profiles(
    handle: &mut AdapterHandle,
    handshake: &mut RsdHandshake,
) -> Result<Vec<plume_core::MobileProvision>> {
    let device = Device {
        name: String::new(),
        udid: String::new(),
        device_id: 0,
        usbmuxd_device: None,
        is_mac: false,
    };
    device.installed_profiles_rsd(handle, handshake).await.map_err(Into::into)
}

/// Whether a bundle id is the app itself or an extension bundled under it.
fn profile_is_under(bundle_id: &str, app_id: &str) -> bool {
    bundle_id == app_id || bundle_id.starts_with(&format!("{app_id}."))
}

async fn show_state(args: AppStateArgs) -> Result<()> {
    let (mut handle, mut handshake, _host) = open_rsd_tunnel(&args.target).await?;

    // Resolve softly: an app that is not installed reports installed=false
    // instead of failing the query.
    let mut ip = InstallationProxyClient::connect_rsd(&mut handle, &mut handshake).await?;
    let apps = ip.get_apps(Some("User"), None).await?;
    let resolved = if apps.contains_key(&args.bundle_identifier) {
        Some(args.bundle_identifier.clone())
    } else {
        let prefix = format!("{}.", args.bundle_identifier);
        apps.keys().find(|id| id.starts_with(&prefix)).cloned()
    };
    let installed = resolved.is_some();
    let resolved = resolved.unwrap_or_else(|| args.bundle_identifier.clone());

    let profiles = installed_profiles(&mut handle, &mut handshake).await?;
    let under: Vec<&plume_core::MobileProvision> = profiles
        .iter()
        .filter(|p| {
            p.bundle_id()
                .is_some_and(|bundle_id| profile_is_under(&bundle_id, &resolved))
        })
        .collect();

    // The app is deactivated when it is installed but its own bundle has no
    // provisioning profile left. Extensions do not decide the state.
    let has_main_profile = under
        .iter()
        .any(|p| p.bundle_id().as_deref() == Some(resolved.as_str()));
    let deactivated = installed && !has_main_profile;

    if args.json {
        let profiles_json: Vec<Value> = under
            .iter()
            .map(|p| {
                let mut dict = Dictionary::new();
                dict.insert(
                    "bundleId".to_string(),
                    Value::String(p.bundle_id().unwrap_or_default()),
                );
                if let Some(uuid) = p.uuid() {
                    dict.insert("uuid".to_string(), Value::String(uuid.to_string()));
                }
                dict.insert(
                    "expires".to_string(),
                    Value::String(p.expiration_date().to_xml_format()),
                );
                Value::Dictionary(dict)
            })
            .collect();

        let output = json!({
            "requestedBundleId": args.bundle_identifier,
            "bundleId": resolved,
            "installed": installed,
            "deactivated": deactivated,
            "profiles": profiles_json,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        log::info!(
            "App {resolved}: installed={installed}, deactivated={deactivated}, profiles={}",
            under.len()
        );
        for profile in &under {
            log::info!(
                "  - {} (uuid {}, expires {})",
                profile.bundle_id().unwrap_or_default(),
                profile.uuid().unwrap_or("<none>"),
                profile.expiration_date().to_xml_format()
            );
        }
    }

    Ok(())
}

async fn deactivate(args: AppDeactivateArgs) -> Result<()> {
    let (mut handle, mut handshake, _host) = open_rsd_tunnel(&args.target).await?;
    let (_apps, resolved) = resolve_installed_apps(&mut handle, &mut handshake, &args.bundle_identifier).await?;
    let (_name, udid, _device_type) = device_identity(&mut handle, &mut handshake).await?;

    // Anything the caller asked to protect is never removed.
    let protect: HashSet<String> = args.protect.into_iter().collect();

    log::info!("Deactivating {resolved}: removing its provisioning profiles from device {udid}");
    let removed = remove_profiles_for_apps(&mut handle, &mut handshake, &resolved, &protect).await?;

    if removed.is_empty() {
        log::warn!("No provisioning profiles found for {resolved}; it was already deactivated");
    } else {
        log::info!(
            "Removed {} provisioning profile(s): {}",
            removed.len(),
            removed.join(", ")
        );
    }
    log::info!(
        "Deactivated {resolved}: the app and its data stay on the device but it won't open until it is activated again"
    );
    Ok(())
}

async fn activate(args: AppActivateArgs) -> Result<()> {
    let (mut handle, mut handshake, _host) = open_rsd_tunnel(&args.target).await?;

    // Installed apps, for the reinstall decision. Read softly so an app that is
    // no longer on the device still activates (by reinstalling it).
    let apps = {
        let mut ip = InstallationProxyClient::connect_rsd(&mut handle, &mut handshake).await?;
        ip.get_apps(Some("User"), None).await?
    };
    let (device_name, device_udid, device_type) = device_identity(&mut handle, &mut handshake).await?;
    let device = Device {
        name: device_name.clone(),
        udid: device_udid.clone(),
        device_id: 0,
        usbmuxd_device: None,
        is_mac: false,
    };

    // Sign the package: copy an .ipa out, or use an .app in place.
    let pkg = if args.package.is_dir() {
        None
    } else {
        Some(Package::new(args.package.clone())?)
    };
    let bundle = match &pkg {
        Some(pkg) => pkg.get_package_bundle()?,
        None => Bundle::new(args.package.clone())?,
    };
    let device_type = bundle
        .get_platform_name()
        .map(|p| DeviceType::from_string(&p))
        .unwrap_or(device_type);

    let session = get_authenticated_account(args.username.clone()).await?;
    let team_id = teams(&session).await?;

    // The bundle identifier the app installs under once signing appends the
    // team id: the same sanitizing modify_bundle applies.
    let original = bundle
        .get_bundle_identifier()
        .unwrap_or_else(|| args.bundle_identifier.clone());
    let clean: String = original
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    let signed_id = format!("{clean}.{team_id}");
    let installed = apps.contains_key(&signed_id)
        || apps.contains_key(&args.bundle_identifier)
        || apps
            .keys()
            .any(|id| id.starts_with(&format!("{}.", args.bundle_identifier)));

    // Activation only reinstalls provisioning profiles. Two cases would need a
    // full re-sign and reinstall, which this command does not do, so it stops
    // with a hint instead of surprising the caller.
    if !installed {
        return Err(anyhow::anyhow!(
            "{signed_id} is not installed on the device, so it can't be activated by reinstalling its profiles"
        ));
    }

    // Reuse the sign flow's certificate handling: this reuses a matching
    // certificate or requests a new one, and rebuilds App IDs + profiles in
    // register_bundle below.
    let mut on_certificate_reset =
        crate::commands::certificate_reset_callback(args.revoke_certificate);
    let identity = CertificateIdentity::new_with_session(
        &session,
        get_data_path(),
        None,
        &team_id,
        false,
        Some(&mut on_certificate_reset),
    )
    .await?;
    if identity.new {
        return Err(anyhow::anyhow!(
            "no matching certificate was found, so activating {signed_id} would need a full re-sign and reinstall"
        ));
    }

    let mut signer = Signer::new(
        Some(identity),
        SignerOptions {
            mode: SignerMode::Pem,
            ..Default::default()
        },
    );
    signer
        .modify_bundle(&bundle, &Some(team_id.clone()))
        .await?;

    log::info!("Registering device: {device_name} ({device_udid})");
    session
        .qh_ensure_device(&team_id, &device_name, &device_udid, Some(device_type))
        .await?;

    // Rebuild App IDs and renew the profiles, then install just those profiles
    // back onto the device. The app on the device keeps its signature.
    signer
        .register_bundle(&bundle, &session, &team_id, true)
        .await?;

    log::info!("Installing renewed profiles for {signed_id} (app not reinstalled)");
    for profile in &signer.provisioning_files {
        device
            .install_profile_rsd(&mut handle, &mut handshake, profile)
            .await?;
    }

    if let Some(pkg) = pkg {
        pkg.remove_package_stage();
    }

    log::info!("SUCCESS: {signed_id} activated");
    Ok(())
}

/// Removes the provisioning profiles of `resolved` and every extension bundled
/// under it. Kept a thin wrapper so `deactivate` stays readable.
async fn remove_profiles_for_apps(
    handle: &mut AdapterHandle,
    handshake: &mut RsdHandshake,
    resolved: &str,
    protect: &HashSet<String>,
) -> Result<Vec<String>> {
    let device = Device {
        name: String::new(),
        udid: String::new(),
        device_id: 0,
        usbmuxd_device: None,
        is_mac: false,
    };
    device
        .remove_profiles_for_apps_rsd(handle, handshake, &[resolved.to_string()], protect)
        .await
        .map_err(Into::into)
}

async fn resolve_bundle_identifier(
    provider: &mut impl idevice::provider::RsdProvider,
    handshake: &mut idevice::rsd::RsdHandshake,
    requested: &str,
) -> Result<String> {
    let mut proxy = match idevice::installation_proxy::InstallationProxyClient::connect_rsd(
        provider, handshake,
    )
    .await
    {
        Ok(proxy) => proxy,
        Err(e) => {
            log::warn!("Failed to connect installation proxy ({e:?}); using '{requested}' as-is");
            return Ok(requested.to_string());
        }
    };
    let apps = match proxy.get_apps(Some("User"), None).await {
        Ok(apps) => apps,
        Err(e) => {
            log::warn!("Failed to list installed apps ({e:?}); using '{requested}' as-is");
            return Ok(requested.to_string());
        }
    };
    match_installed_bundle_id(requested, &apps)
}

fn match_installed_bundle_id(
    requested: &str,
    apps: &HashMap<String, plist::Value>,
) -> Result<String> {
    if apps.contains_key(requested) {
        return Ok(requested.to_string());
    }
    // Signing rewrites the identifier to "{clean_id}.{team_id}", so an
    // installed ID either equals the request or extends it past a '.'.
    let prefix = format!("{requested}.");
    let mut candidates: Vec<&String> = apps.keys().filter(|id| id.starts_with(&prefix)).collect();
    candidates.sort();
    match candidates.len() {
        0 => Err(anyhow::anyhow!(
            "app '{requested}' is not installed (no installed user app ID equals it or starts with '{prefix}')"
        )),
        1 => {
            let matched = candidates[0].clone();
            log::info!("Resolved bundle identifier '{requested}' to installed app '{matched}'");
            Ok(matched)
        }
        _ => {
            let matched = candidates[0].clone();
            log::info!(
                "Bundle identifier '{requested}' matches multiple installed apps ({}); using first match '{matched}'",
                candidates
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            Ok(matched)
        }
    }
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

    fn test_apps() -> HashMap<String, plist::Value> {
        [
            "com.etan.tv.BilibiliLive.A1B2C3D4E5",
            "com.example.other",
            "com.example.other2.X",
        ]
        .into_iter()
        .map(|id| (id.to_string(), plist::Value::Dictionary(Dictionary::new())))
        .collect()
    }

    #[test]
    fn exact_match_wins() {
        let apps = test_apps();
        assert_eq!(
            match_installed_bundle_id("com.example.other", &apps).unwrap(),
            "com.example.other"
        );
    }

    #[test]
    fn prefix_match_resolves_suffixed_id() {
        let apps = test_apps();
        assert_eq!(
            match_installed_bundle_id("com.etan.tv.BilibiliLive", &apps).unwrap(),
            "com.etan.tv.BilibiliLive.A1B2C3D4E5"
        );
    }

    #[test]
    fn prefix_requires_dot_boundary() {
        let apps = test_apps();
        // Without the '.' boundary, "com.exampl" would prefix-match everything.
        assert!(match_installed_bundle_id("com.exampl", &apps).is_err());
        // With the boundary, the team-ID suffix still resolves.
        assert_eq!(
            match_installed_bundle_id("com.example.other2", &apps).unwrap(),
            "com.example.other2.X"
        );
    }

    #[test]
    fn multiple_candidates_use_first_sorted() {
        let apps = test_apps();
        assert_eq!(
            match_installed_bundle_id("com.example", &apps).unwrap(),
            "com.example.other"
        );
    }

    #[test]
    fn no_match_errors() {
        let apps = test_apps();
        assert!(match_installed_bundle_id("com.missing.app", &apps).is_err());
    }
}
