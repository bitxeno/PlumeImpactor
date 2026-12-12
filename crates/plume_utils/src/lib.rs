mod bundle;
mod cgbi;
mod device;
mod options;
mod package;
mod redact;
mod signer;
mod tweak;

use std::path::Path;

pub use bundle::{Bundle, BundleType}; // Bundle helper
pub use device::{Device, get_device_for_id, install_app_mac, get_device_for_uuid}; // Device helper
pub use options::{
    SignerApp, // Supported app types
    SignerAppReal,
    SignerEmbedding,   // Embedding options
    SignerFeatures,    // Feature support options
    SignerInstallMode, // Installation mode
    SignerMode,        // Signing mode
    SignerOptions,     // Main
};
pub use package::Package; // Package helper
pub use redact::{mask_email, sanitize_emails_in_text}; // Log desensitization
pub use signer::Signer; // Signer
pub use tweak::Tweak; // Tweak helper

use thiserror::Error as ThisError;
#[derive(Debug, ThisError)]
pub enum Error {
    #[error("Info.plist not found")]
    BundleInfoPlistMissing,
    // Device
    #[error("Bundle failed to rename, make sure its available: {0}")]
    BundleFailedToCopy(String),
    // Tweak
    #[error("Invalid tweak file path")]
    TweakInvalidPath,
    #[error("Tweak extraction failed: {0}")]
    TweakExtractionFailed(String),
    #[error("Unsupported file type: {0}")]
    UnsupportedFileType(String),

    #[error("Zip error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("Info.plist not found")]
    PackageInfoPlistMissing,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Plist error: {0}")]
    Plist(#[from] plist::Error),
    #[error("Core error: {0}")]
    Core(#[from] plume_core::Error),
    #[error("Idevice error: {0}")]
    Idevice(#[from] idevice::IdeviceError),
    #[error("Codesign error: {0}")]
    Codesign(#[from] plume_core::AppleCodesignError),
    #[error("Other error: {0}")]
    Other(String),
    #[error("Image error: {0}")]
    Image(#[from] image::ImageError),
}

pub trait PlistInfoTrait {
    fn get_name(&self) -> Option<String>;
    fn get_executable(&self) -> Option<String>;
    fn get_bundle_identifier(&self) -> Option<String>;
    fn get_bundle_name(&self) -> Option<String>;
    fn get_version(&self) -> Option<String>;
    fn get_build_version(&self) -> Option<String>;
    fn get_platform_name(&self) -> Option<String>;
}

/// Reads the platform name from a `CFBundleSupportedPlatforms` value, used when
/// `DTPlatformName` is missing from an Info.plist. Xcode records the platform
/// there with names like `AppleTVOS` or `iPhoneSimulator`; this maps them to
/// the `DTPlatformName` spelling the developer API expects (`appletvos`,
/// `iphoneos`, ...).
pub(crate) fn platform_name_from_supported_platforms(value: &plist::Value) -> Option<String> {
    let candidates: Vec<&str> = match value {
        plist::Value::Array(entries) => entries
            .iter()
            .filter_map(|entry| entry.as_string())
            .collect(),
        other => other.as_string().into_iter().collect(),
    };
    candidates
        .into_iter()
        .find_map(supported_platform_to_dt_platform_name)
        .map(str::to_string)
}

/// Maps one `CFBundleSupportedPlatforms` entry to its `DTPlatformName`.
fn supported_platform_to_dt_platform_name(raw: &str) -> Option<&'static str> {
    let lower = raw.to_ascii_lowercase();
    // Check the simulator first, so `iPhoneSimulator` is not read as `iPhoneOS`.
    if lower.contains("simulator") {
        if lower.contains("appletv") || lower.contains("tvos") {
            Some("appletvsimulator")
        } else if lower.contains("watch") {
            Some("watchsimulator")
        } else if lower.contains("vision") || lower.contains("xr") {
            Some("xrsimulator")
        } else if lower.contains("iphone") || lower.contains("ipad") {
            Some("iphonesimulator")
        } else {
            None
        }
    } else if lower.contains("appletv") || lower.contains("tvos") {
        Some("appletvos")
    } else if lower.contains("watch") {
        Some("watchos")
    } else if lower.contains("vision") || lower.contains("xr") {
        Some("visionos")
    } else if lower.contains("iphone") || lower.contains("ipad") {
        Some("iphoneos")
    } else {
        None
    }
}

pub async fn copy_dir_recursively(src: &Path, dst: &Path) -> Result<(), Error> {
    use tokio::fs;

    fs::create_dir_all(dst).await?;
    let mut entries = fs::read_dir(src).await?;

    while let Some(entry) = entries.next_entry().await? {
        let file_type = entry.file_type().await?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if file_type.is_symlink() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let target = fs::read_link(&src_path).await?;
                symlink(&target, &dst_path)?;
            }
        } else if file_type.is_dir() {
            Box::pin(copy_dir_recursively(&src_path, &dst_path)).await?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path).await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod platform_name_tests {
    use super::platform_name_from_supported_platforms;
    use plist::Value;

    fn supported(entries: &[&str]) -> Value {
        Value::Array(entries.iter().map(|s| Value::String((*s).into())).collect())
    }

    #[test]
    fn maps_cf_bundle_supported_platforms_to_dt_platform_names() {
        let cases = [
            (vec!["AppleTVOS"], Some("appletvos")),
            (vec!["iPhoneOS"], Some("iphoneos")),
            (vec!["iPhoneSimulator"], Some("iphonesimulator")),
            (vec!["AppleTVSimulator"], Some("appletvsimulator")),
            (vec!["WatchOS"], Some("watchos")),
            (vec!["XROS"], Some("visionos")),
            // The first entry the platform can be derived from wins.
            (vec!["Unknown", "AppleTVOS"], Some("appletvos")),
            (vec!["SomethingElse"], None),
        ];
        for (entries, expected) in cases {
            assert_eq!(
                platform_name_from_supported_platforms(&supported(&entries)).as_deref(),
                expected,
                "entries: {entries:?}"
            );
        }
    }

    #[test]
    fn accepts_a_bare_string_value() {
        assert_eq!(
            platform_name_from_supported_platforms(&Value::String("AppleTVOS".into())).as_deref(),
            Some("appletvos")
        );
    }
}
