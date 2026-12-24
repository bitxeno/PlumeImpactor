use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::Args;

use idevice::RsdService;
use idevice::lockdown::LockdownClient;
use idevice::mobile_image_mounter::ImageMounter;
use idevice::remote_pairing::{RemotePairingClient, RpPairingFile, RpPairingSocket};
use idevice::rsd::RsdHandshake;
use idevice::tcp::handle::AdapterHandle;
use plist::Value;
use plume_core::{
    CertificateIdentity, MobileProvision, developer::DeveloperSession,
    developer::qh::devices::DeviceType,
};
use plume_utils::{
    Bundle, BundleType, Device, Package, PlistInfoTrait, Signer, SignerMode, SignerOptions,
};
use std::fs;
use std::{net::IpAddr, str::FromStr};

use crate::{
    commands::account::{get_authenticated_account, teams},
    get_data_path,
};

#[derive(Debug, Args)]
#[command(arg_required_else_help = true)]
pub struct SignArgs {
    /// Path to the app bundle or package to sign (.app or .ipa)
    #[arg(long, short, value_name = "PACKAGE")]
    pub package: PathBuf,
    /// PEM files for certificate and private key
    #[arg(long = "pem", value_name = "PEM", num_args = 1..)]
    pub pem_files: Option<Vec<PathBuf>>,
    /// Use Apple ID credentials for signing
    #[arg(long = "apple-id")]
    pub apple_id: bool,
    /// Specify account email to use
    #[arg(short = 'u', long = "username", value_name = "EMAIL")]
    pub username: Option<String>,
    /// Provisioning profile files to embed
    #[arg(long = "provision", value_name = "PROVISION")]
    pub provisioning_files: Option<PathBuf>,
    /// Custom bundle identifier to set
    #[arg(long = "custom-identifier", value_name = "BUNDLE_ID")]
    pub bundle_identifier: Option<String>,
    /// Custom bundle name to set
    #[arg(long = "custom-name", value_name = "NAME")]
    pub name: Option<String>,
    /// Custom bundle version to set
    #[arg(long = "custom-version", value_name = "VERSION")]
    pub version: Option<String>,
    /// Custom app icon to set (image file, e.g. png/jpg)
    #[arg(long = "custom-icon", alias = "icon", value_name = "ICON")]
    pub icon: Option<PathBuf>,
    /// Perform ad-hoc signing (no certificate required)
    #[arg(long, short, num_args = 1..)]
    pub tweaks: Option<Vec<PathBuf>>,
    /// shallow mode means not to recurse into sign nested bundles.
    #[arg(long)]
    pub shallow: bool,
    /// Register device and install after signing
    #[arg(long)]
    pub register_and_install: bool,
    /// Device UDID to register and install to (will prompt if not provided)
    #[arg(long, value_name = "UDID")]
    pub udid: Option<String>,
    /// Device IP address
    #[arg(long = "ip", value_name = "IP")]
    pub ip: String,
    /// Device pairing service port
    #[arg(long = "port", value_name = "PORT")]
    pub port: u16,
    #[arg(long)]
    pub pairing_file: Option<String>,
    /// Output path for signed .ipa (only for .ipa input)
    #[arg(long, short, value_name = "OUTPUT")]
    pub output: Option<PathBuf>,
    /// Output path for provisioning profile (exports the first embedded profile)
    #[arg(long, value_name = "PROVISION_OUTPUT")]
    pub output_provision: Option<PathBuf>,
    /// Remove app extensions before signing
    #[arg(long)]
    pub remove_extensions: bool,
    /// Refresh the app on the device
    #[arg(long)]
    pub refresh: bool,
    /// Serial number of a certificate the user approved revoking when the
    /// account is at its certificate limit. Without it nothing is revoked and
    /// signing fails asking for that approval. The authorization is used at
    /// most once and only if a slot actually has to be freed.
    #[arg(long = "revoke-certificate", value_name = "SERIAL")]
    pub revoke_certificate: Option<String>,
}

pub async fn execute(args: SignArgs) -> Result<()> {
    if !args.package.is_dir() && !args.apple_id && args.output.is_none() {
        return Err(anyhow::anyhow!(
            "-o/--output is required when signing an .ipa without --apple-id (ad-hoc mode)."
        ));
    }
    let pairing_file = if let Some(pairing_file) = args.pairing_file.as_deref() {
        std::path::PathBuf::from(pairing_file)
    } else if let Some(udid) = args.udid.as_deref() {
        get_data_path()
            .join("pairing_files")
            .join(format!("{}.plist", udid))
    } else {
        return Err(anyhow::anyhow!(
            "pairing file is required when ip and port are provided"
        ));
    };
    let ip = IpAddr::from_str(&args.ip)
        .map_err(|e| anyhow::anyhow!("Invalid IP '{}': {}", args.ip, e))?;
    let host_name = hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "plumesign".to_string());

    let mut rpf = RpPairingFile::read_from_file(&pairing_file).await?;
    let conn = tokio::net::TcpStream::connect((ip, args.port)).await?;
    let conn = RpPairingSocket::new(conn);
    let mut rpc = RemotePairingClient::new(conn, &host_name, &mut rpf);

    let (mut handle, mut handshake) = rpc.start_tunnel(&args.ip).await?;

    let mut lockdown = LockdownClient::connect_rsd(&mut handle, &mut handshake).await?;
    let mut value = lockdown.get_value(None, None).await?;
    let devstatus = lockdown
        .get_value(
            Some("DeveloperModeStatus"),
            Some("com.apple.security.mac.amfi"),
        )
        .await?;
    if let Some(dict) = value.as_dictionary_mut() {
        dict.insert("DeveloperModeStatus".to_string(), devstatus);
    }
    let mounted = match ImageMounter::connect_rsd(&mut handle, &mut handshake).await {
        Ok(mut mounter_client) => mounter_client.lookup_image("Personalized").await.is_ok(),
        Err(_) => false,
    };
    print_device_info(&value, mounted);

    // The RSD handshake omits DeviceClass on some devices, which left the
    // platform unknown and made the device register without its tvOS platform.
    // Read it from the lockdown value instead, and fall back to ProductType,
    // which such a device always reports.
    let device_class = value
        .as_dictionary()
        .and_then(|dict| dict.get("DeviceClass"))
        .and_then(|value| value.as_string())
        .unwrap_or_default()
        .to_string();
    let device_type = match DeviceType::from_string(&device_class) {
        DeviceType::Any => {
            let product_type = value
                .as_dictionary()
                .and_then(|dict| dict.get("ProductType"))
                .and_then(|value| value.as_string())
                .unwrap_or_default();
            if product_type.starts_with("AppleTV") {
                DeviceType::Tvos
            } else {
                DeviceType::Any
            }
        }
        device_type => device_type,
    };

    let device = if args.register_and_install {
        Some(Device {
            name: value
                .as_dictionary()
                .and_then(|dict| dict.get("DeviceName"))
                .and_then(|v| v.as_string())
                .unwrap_or_default()
                .to_string(),
            udid: handshake
                .properties
                .get("UniqueDeviceID")
                .and_then(|v| v.as_string())
                .unwrap_or_default()
                .to_string(),
            device_id: 0,
            usbmuxd_device: None,
            is_mac: false,
        })
    } else {
        None
    };

    // A refresh only renews the provisioning profiles of the installed app:
    // signing is skipped, so the payload is never needed. Read the bundle
    // identifiers straight from the package instead of copying and extracting
    // the whole IPA for the signer.
    if args.refresh
        && args.apple_id
        && args.register_and_install
        && args.pem_files.is_none()
        && args.provisioning_files.is_none()
        && args.revoke_certificate.is_none()
        && args.output.is_none()
        && !args.package.is_dir()
    {
        if let Some(ref dev) = device {
            match refresh_profiles_only(&args, dev, &mut handle, &mut handshake, device_type).await
            {
                Ok(()) => return Ok(()),
                // Anisette state is shared by both flows, so falling back
                // would only repeat the same failure after extra work.
                Err(error) if is_anisette_error(&error) => return Err(error),
                Err(error) => log::warn!(
                    "Profile-only refresh failed, falling back to the full refresh flow: {error:#}"
                ),
            }
        }
    }

    let mut options = SignerOptions {
        custom_identifier: args.bundle_identifier,
        custom_name: args.name,
        custom_version: args.version,
        custom_icon: args.icon,
        tweaks: args.tweaks,
        shallow: args.shallow,
        ..Default::default()
    };
    options.embedding.remove_extensions = args.remove_extensions;

    let (bundle, package) = if args.package.is_dir() {
        log::warn!("⚠️  Signing bundle in place: {}", args.package.display());
        if args.output.is_some() {
            log::warn!(
                "Note: -o/--output flag is ignored for .app bundles (in-place signing only)"
            );
        }
        (Bundle::new(&args.package)?, None)
    } else {
        let pkg = Package::new(args.package.clone())?;
        let bundle = pkg.get_package_bundle()?;
        (bundle, Some(pkg))
    };

    if let Ok(app) = bundle.detect_app() {
        log::info!("Detected app type: {:?}", app);
        options.app = app;
    }

    if !bundle.is_platform_compatible_with_device_type(device_type) {
        let platform = bundle
            .get_platform_name()
            .unwrap_or_else(|| "unknown".to_string());
        return Err(anyhow::anyhow!(
            "{} bundle can't install to target device type: {}",
            platform,
            device_class
        ));
    }

    let (mut signer, team_id_opt) = if let Some(ref pem_files) = args.pem_files {
        let cert_identity = CertificateIdentity::new_with_paths(Some(pem_files.clone())).await?;

        options.mode = SignerMode::Pem;
        (Signer::new(Some(cert_identity), options), None)
    } else if args.apple_id {
        let session = get_authenticated_account(args.username.clone()).await?;
        let team_id = teams(&session).await?;
        let mut on_certificate_reset =
            crate::commands::certificate_reset_callback(args.revoke_certificate);
        let cert_identity = CertificateIdentity::new_with_session(
            &session,
            get_data_path(),
            None,
            &team_id,
            false,
            Some(&mut on_certificate_reset),
        )
        .await?;

        options.mode = SignerMode::Pem;
        (
            Signer::new(Some(cert_identity), options),
            Some((session, team_id)),
        )
    } else {
        options.mode = SignerMode::Adhoc;
        (Signer::new(None, options), None)
    };

    if let Some(provision_path) = args.provisioning_files {
        let prov = MobileProvision::load_with_path(&provision_path)?;
        signer.provisioning_files.push(prov.clone());
    }

    if let Some((session, team_id)) = team_id_opt {
        signer
            .modify_bundle(&bundle, &Some(team_id.clone()))
            .await?;

        if let Some(ref dev) = device {
            log::info!("Registering device: {} ({})", dev.name, dev.udid);
            session
                .qh_ensure_device(&team_id, &dev.name, &dev.udid, Some(device_type))
                .await?;
        }

        if args.refresh {
            signer
                .register_bundle(&bundle, &session, &team_id, false)
                .await?;

            log::info!("Skip signing while in refresh mode");
            if let Some(ref dev) = device {
                log::info!("Installing to device: {}", dev.name);
                for provision in &signer.provisioning_files {
                    dev.install_profile_rsd(&mut handle, &mut handshake, provision)
                        .await?
                }
                log::info!("Installation complete!");
            }
        } else {
            signer
                .register_bundle(&bundle, &session, &team_id, false)
                .await?;
            signer.sign_bundle(&bundle).await?;

            if let Some(dev) = device {
                log::info!("Installing to device: {}", dev.name);
                let archived_path = archive_bundle_with_progress(&bundle.bundle_dir())?;
                dev.install_app_rsd(
                    &mut handle,
                    &mut handshake,
                    &archived_path,
                    log_upload_progress,
                    log_installation_progress,
                )
                .await?;

                fs::remove_dir_all(&archived_path).ok();
                log::info!("Installation complete!");
            }
        }
    } else {
        signer.modify_bundle(&bundle, &None).await?;
        signer.sign_bundle(&bundle).await?;

        if let Some(dev) = device {
            log::info!("Installing to device: {}", dev.name);
            let archived_path = archive_bundle_with_progress(&bundle.bundle_dir())?;
            dev.install_app_rsd(
                &mut handle,
                &mut handshake,
                &archived_path,
                log_upload_progress,
                log_installation_progress,
            )
            .await?;

            fs::remove_dir_all(&archived_path).ok();
            log::info!("Installation complete!");
        }
    }

    if let Some(pkg) = package {
        if let Some(output_path) = args.output {
            let archived_path = pkg.get_archive_based_on_path(&bundle.bundle_dir())?;
            tokio::fs::copy(&archived_path, &output_path).await?;
            log::info!("Saved signed package to: {}", output_path.display());
            pkg.remove_package_stage();
        } else {
            pkg.remove_package_stage();
        }
    }

    // Export provisioning profile if requested
    if let Some(output_provision_path) = args.output_provision {
        if let Some(first_provision) = signer.provisioning_files.first() {
            tokio::fs::write(&output_provision_path, &first_provision.data).await?;
        } else {
            log::warn!("No provisioning profile available to export");
        }
    }

    Ok(())
}

/// True when `error` is an anisette failure, including one wrapped in context.
///
/// The profile-only fast path falls back to the full refresh flow for errors it
/// cannot handle, but an anisette rejection affects both flows.  Returning it
/// immediately reports the real cause instead of hiding it behind a fallback
/// warning and failing again later.
fn is_anisette_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<plume_core::Error>()
            .is_some_and(|error| matches!(error, plume_core::Error::Anisette(_)))
    })
}

/// Renews the provisioning profiles of an installed app without copying or
/// extracting its package.
async fn refresh_profiles_only(
    args: &SignArgs,
    device: &Device,
    handle: &mut AdapterHandle,
    handshake: &mut RsdHandshake,
    device_type: DeviceType,
) -> Result<()> {
    let session = get_authenticated_account(args.username.clone()).await?;
    let team_id = teams(&session).await?;

    log::info!("Skip signing while in refresh mode");
    let profiles = renew_profiles(
        &session,
        &team_id,
        &args.package,
        args.bundle_identifier.as_deref(),
        args.remove_extensions,
        device,
        handle,
        handshake,
        device_type,
    )
    .await?;
    log::info!("Installation complete!");

    if let Some(output_provision_path) = args.output_provision.as_deref() {
        if let Some(first_provision) = profiles.first() {
            tokio::fs::write(output_provision_path, &first_provision.data).await?;
        } else {
            log::warn!("No provisioning profile available to export");
        }
    }

    Ok(())
}

/// Renews the provisioning profiles of an installed app and of its extensions
/// without copying, extracting or reading the package's payload.
///
/// The bundle identifiers come from the package's `Info.plist` entries alone
/// (`read_bundle_infos`). An App ID that is missing on the team is registered
/// again from the entitlements of the profile still installed on the device,
/// so no executable has to be read: the profile holds exactly the capabilities
/// and app groups the running app was signed with. The renewed profiles are
/// installed onto the device and returned.
///
/// This is shared by `sign --refresh` and by `app activate`, which are the same
/// operation: hand an installed app fresh profiles while its signature stays.
pub(crate) async fn renew_profiles(
    session: &DeveloperSession,
    team_id: &String,
    package: &Path,
    custom_identifier: Option<&str>,
    remove_extensions: bool,
    device: &Device,
    handle: &mut AdapterHandle,
    handshake: &mut RsdHandshake,
    device_type: DeviceType,
) -> Result<Vec<MobileProvision>> {
    let bundles = Package::read_bundle_infos(package)?;

    let main = bundles
        .first()
        .filter(|bundle| bundle.is_main_app)
        .ok_or_else(|| anyhow::anyhow!("No main app bundle found in package"))?;
    let bundle_device_type = main.platform.as_deref().map(DeviceType::from_string);

    // The identifiers `modify_bundle` would write into the extracted bundle:
    // the main identifier is sanitized and gets the team appended, and every
    // embedded bundle gets the same substring replacement.
    let clean_identifier: String = main
        .identifier
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    let main_identifier = match custom_identifier {
        Some(custom) => custom.to_string(),
        None => format!("{clean_identifier}.{team_id}"),
    };

    let mut identifiers = Vec::new();
    for bundle in &bundles {
        // `--remove-extensions` installs the app without its extensions, so
        // the device has no extension profiles to renew.
        if remove_extensions && bundle.bundle_type == BundleType::AppExtension {
            continue;
        }
        let identifier = if bundle.is_main_app {
            main_identifier.clone()
        } else {
            bundle
                .identifier
                .replace(&main.identifier, &main_identifier)
        };
        if !identifiers
            .iter()
            .any(|(existing, _)| *existing == identifier)
        {
            identifiers.push((identifier, bundle.name.clone()));
        }
    }

    log::info!("Registering device: {} ({})", device.name, device.udid);
    session
        .qh_ensure_device(team_id, &device.name, &device.udid, Some(device_type))
        .await?;

    // One App ID listing covers every bundle. A missing App ID is registered
    // again from the entitlements of the profile still installed on the
    // device: the profile holds exactly the capabilities and app groups the
    // running app was signed with, so they can be restored without the
    // package's executable.
    let app_ids = session.qh_list_app_ids(team_id).await?.app_ids;
    let mut installed_profiles = None;
    let mut profiles = Vec::new();
    for (identifier, name) in &identifiers {
        let app_id_id = match app_ids
            .iter()
            .find(|app_id| app_id.identifier == *identifier)
        {
            Some(app_id) => app_id.app_id_id.clone(),
            None => {
                register_app_id(
                    session,
                    team_id,
                    identifier,
                    name,
                    device,
                    handle,
                    handshake,
                    &mut installed_profiles,
                )
                .await?
            }
        };
        let profile = session
            .qh_get_profile(team_id, &app_id_id, bundle_device_type.clone())
            .await?;
        profiles.push(MobileProvision::load_with_bytes(
            profile
                .provisioning_profile
                .encoded_profile
                .as_ref()
                .to_vec(),
        )?);
    }

    log::info!("Installing to device: {}", device.name);
    for profile in &profiles {
        device
            .install_profile_rsd(handle, handshake, profile)
            .await?;
    }

    Ok(profiles)
}

/// Registers an App ID that is missing on the team again and restores the
/// capabilities and app groups recorded in the profile the app was installed
/// with, so the renewed profile still matches the app on the device.
async fn register_app_id(
    session: &DeveloperSession,
    team_id: &String,
    identifier: &String,
    name: &String,
    device: &Device,
    handle: &mut AdapterHandle,
    handshake: &mut RsdHandshake,
    installed_profiles: &mut Option<Vec<MobileProvision>>,
) -> Result<String> {
    log::info!("App ID {identifier} is not registered, registering it again");
    if installed_profiles.is_none() {
        *installed_profiles = Some(device.installed_profiles_rsd(handle, handshake).await?);
    }
    // The profile lends its entitlements to the new App ID, so it has to come
    // from this team. Several profiles can exist for one identifier; the
    // newest one carries the entitlements of the installed build.
    let installed = installed_profiles
        .as_ref()
        .and_then(|profiles| {
            profiles
                .iter()
                .filter(|profile| profile.bundle_id().as_ref() == Some(identifier))
                .filter(|profile| {
                    profile
                        .entitlements()
                        .get("application-identifier")
                        .and_then(|value| value.as_string())
                        .and_then(|value| value.split_once('.'))
                        .is_some_and(|(profile_team_id, _)| profile_team_id == team_id)
                })
                .max_by_key(|profile| std::time::SystemTime::from(*profile.expiration_date()))
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "App ID {identifier} is not registered on team {team_id} and no installed profile from this team matches it"
            )
        })?;

    let response = session.qh_add_app_id(team_id, name, identifier).await?;
    let app_id_id = response.app_id.app_id_id.clone();
    let entitlements = installed.entitlements().clone();
    session
        .v1_request_capabilities_for_entitlements(team_id, identifier, &entitlements)
        .await?;

    if let Some(app_groups) = entitlements
        .get("com.apple.security.application-groups")
        .and_then(|value| value.as_array())
    {
        let mut app_group_ids = Vec::new();
        for group in app_groups.iter().filter_map(|value| value.as_string()) {
            if !group.starts_with("group.") {
                continue;
            }
            let group_id = session
                .qh_ensure_app_group(team_id, &group.to_string(), &group.to_string())
                .await?;
            app_group_ids.push(group_id.application_group);
        }
        if !app_group_ids.is_empty() {
            session
                .qh_assign_app_group(team_id, &app_id_id, &app_group_ids)
                .await?;
        }
    }

    Ok(app_id_id)
}

fn archive_bundle_with_progress(bundle_dir: &PathBuf) -> Result<PathBuf> {
    let total_files = count_files(bundle_dir)?;
    if total_files == 0 {
        let archived_path = Package::archive_bundle_dir(bundle_dir)?;
        log::info!("Archive bundle progress: 100%");
        return Ok(archived_path);
    }

    let mut processed_files = 0usize;
    let mut next_percent = 5u8;

    Package::archive_bundle_dir_with_progress(bundle_dir, |_| {
        processed_files += 1;

        let current_percent = ((processed_files.saturating_mul(100)) / total_files).min(100) as u8;
        while next_percent <= current_percent {
            log::info!("Archive bundle progress: {}%", next_percent);
            next_percent += 5;
        }
    })
    .map_err(Into::into)
}

async fn log_upload_progress(progress: i32) {
    if progress % 5 == 0 {
        log::info!("AFC upload progress: {}%", progress);
    }
}

async fn log_installation_progress(progress: i32) {
    log::info!("Installation progress: {}%", progress);
}

fn count_files(path: &Path) -> std::io::Result<usize> {
    let metadata = fs::metadata(path)?;
    if metadata.is_file() {
        return Ok(1);
    }

    let mut total = 0usize;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        total = total.saturating_add(count_files(&entry.path())?);
    }

    Ok(total)
}

fn print_device_info(value: &Value, personalized_image_mounted: bool) {
    let dict = value.as_dictionary();
    let product_type = dict
        .and_then(|dict| dict.get("ProductType"))
        .and_then(|value| value.as_string())
        .unwrap_or("unknown");
    let product_version = dict
        .and_then(|dict| dict.get("ProductVersion"))
        .and_then(|value| value.as_string())
        .unwrap_or("unknown");
    let developer_mode_enabled = dict
        .and_then(|dict| dict.get("DeveloperModeStatus"))
        .map(plist_value_as_bool)
        .unwrap_or(false);

    log::info!("Product Type: {product_type}");
    log::info!("Product Version: {product_version}");
    log::info!(
        "Developer Mode: {}",
        if developer_mode_enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    log::info!(
        "Personalized Image: {}",
        if personalized_image_mounted {
            "mounted"
        } else {
            "not mounted"
        }
    );
}

fn plist_value_as_bool(value: &Value) -> bool {
    match value {
        Value::Boolean(enabled) => *enabled,
        Value::Integer(number) => number
            .as_signed()
            .map(|value| value != 0)
            .or_else(|| number.as_unsigned().map(|value| value != 0))
            .unwrap_or(false),
        Value::String(text) => text.eq_ignore_ascii_case("true") || text == "1",
        _ => false,
    }
}
