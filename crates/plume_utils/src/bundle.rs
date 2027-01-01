use super::PlistInfoTrait;
use crate::{Error, SignerApp};
use goblin::mach::{
    fat::FAT_MAGIC,
    header::{MH_MAGIC, MH_MAGIC_64},
};
use plist::Value;
use plume_core::developer::qh::devices::DeviceType;
use std::{fs, path::PathBuf};

#[derive(Debug, Clone)]
pub struct Bundle {
    bundle_dir: PathBuf,
    bundle_type: BundleType,
    info_plist_path: PathBuf,
}

impl Bundle {
    pub fn new<P: Into<PathBuf>>(bundle_path: P) -> Result<Self, Error> {
        let path = bundle_path.into();
        let info_plist_path = path.join("Info.plist");

        if !info_plist_path.exists() {
            return Err(Error::BundleInfoPlistMissing);
        }

        let bundle_type = path
            .extension()
            .and_then(|ext| ext.to_str())
            .and_then(BundleType::from_extension)
            .unwrap_or(BundleType::Unknown);

        Ok(Self {
            bundle_dir: path,
            bundle_type,
            info_plist_path,
        })
    }

    pub fn bundle_dir(&self) -> &PathBuf {
        &self.bundle_dir
    }

    pub fn bundle_type(&self) -> &BundleType {
        &self.bundle_type
    }

    pub fn collect_nested_bundles(&self) -> Result<Vec<Bundle>, Error> {
        collect_embeded_bundles_from_dir(&self.bundle_dir)
    }

    pub fn collect_bundles_sorted(&self) -> Result<Vec<Bundle>, Error> {
        let mut bundles = self.collect_nested_bundles()?;
        bundles.push(self.clone());
        bundles.sort_by_key(|b| b.bundle_dir().components().count());
        bundles.reverse();

        Ok(bundles)
    }
}

impl Bundle {
    pub fn set_info_plist_key<V: Into<Value>>(&self, key: &str, value: V) -> Result<(), Error> {
        let mut plist = Value::from_file(&self.info_plist_path)?;
        if let Some(dict) = plist.as_dictionary_mut() {
            dict.insert(key.to_string(), value.into());
        }
        plist.to_file_xml(&self.info_plist_path)?;

        Ok(())
    }

    pub fn remove_info_plist_key(&self, key: &str) -> Result<(), Error> {
        let mut plist = Value::from_file(&self.info_plist_path)?;
        let removed = plist
            .as_dictionary_mut()
            .and_then(|dict| dict.remove(key))
            .is_some();
        if removed {
            plist.to_file_xml(&self.info_plist_path)?;
        }

        Ok(())
    }

    // TODO: we need to support changing lproj infoplist strings so localized names change as well
    pub fn set_name(&self, new_name: &str) -> Result<(), Error> {
        self.set_info_plist_key("CFBundleDisplayName", new_name)?;
        self.set_info_plist_key("CFBundleName", new_name)
    }

    pub fn set_version(&self, new_version: &str) -> Result<(), Error> {
        self.set_info_plist_key("CFBundleShortVersionString", new_version)?;
        self.set_info_plist_key("CFBundleVersion", new_version)
    }

    pub fn set_bundle_identifier(&self, new_identifier: &str) -> Result<(), Error> {
        self.set_info_plist_key("CFBundleIdentifier", new_identifier)
    }

    pub fn set_bundle_name(&self, new_name: &str) -> Result<(), Error> {
        self.set_info_plist_key("CFBundleName", new_name)
    }

    pub fn set_matching_identifier(
        &self,
        old_identifier: &str,
        new_identifier: &str,
    ) -> Result<(), Error> {
        let mut did_change = false;
        let mut plist = Value::from_file(&self.info_plist_path)?;

        // CFBundleIdentifier
        if let Some(dict) = plist.as_dictionary_mut() {
            if let Some(Value::String(old_value)) = dict.get("CFBundleIdentifier") {
                let new_value = old_value.replace(old_identifier, new_identifier);
                if old_value != &new_value {
                    dict.insert("CFBundleIdentifier".to_string(), Value::String(new_value));
                    did_change = true;
                }
            }

            // WKCompanionAppBundleIdentifier
            if let Some(Value::String(old_value)) = dict.get("WKCompanionAppBundleIdentifier") {
                let new_value = old_value.replace(old_identifier, new_identifier);
                if old_value != &new_value {
                    dict.insert(
                        "WKCompanionAppBundleIdentifier".to_string(),
                        Value::String(new_value),
                    );
                    did_change = true;
                }
            }

            // Keep BGTaskSchedulerPermittedIdentifiers under the new bundle
            // identifier; otherwise background tasks fail to register.
            if let Some(Value::Array(identifiers)) = dict.get("BGTaskSchedulerPermittedIdentifiers")
            {
                // Skip the whole key when any entry is not a string.
                let task_ids: Option<Vec<String>> = identifiers
                    .iter()
                    .map(|item| item.as_string().map(str::to_owned))
                    .collect();
                if let Some(task_ids) = task_ids {
                    let rewritten = rewritten_task_scheduler_identifiers(
                        &task_ids,
                        old_identifier,
                        new_identifier,
                    );
                    if rewritten != task_ids {
                        dict.insert(
                            "BGTaskSchedulerPermittedIdentifiers".to_string(),
                            Value::Array(rewritten.into_iter().map(Value::String).collect()),
                        );
                        did_change = true;
                    }
                }
            }

            // NSExtension → NSExtensionAttributes → WKAppBundleIdentifier
            if let Some(Value::Dictionary(extension_dict)) = dict.get_mut("NSExtension") {
                if let Some(Value::Dictionary(attributes)) =
                    extension_dict.get_mut("NSExtensionAttributes")
                {
                    if let Some(Value::String(old_value)) = attributes.get("WKAppBundleIdentifier")
                    {
                        let new_value = old_value.replace(old_identifier, new_identifier);
                        if old_value != &new_value {
                            attributes.insert(
                                "WKAppBundleIdentifier".to_string(),
                                Value::String(new_value),
                            );
                            did_change = true;
                        }
                    }
                }
            }
        }

        if did_change {
            plist.to_file_xml(&self.info_plist_path)?;
        }

        Ok(())
    }
}

/// Rewrites task identifiers based on the old bundle identifier to use the
/// new one, preserving each task suffix. Other entries are kept as-is.
fn rewritten_task_scheduler_identifiers(
    task_ids: &[String],
    old_identifier: &str,
    new_identifier: &str,
) -> Vec<String> {
    use std::collections::HashSet;
    let mut seen = HashSet::new();
    let mut rewritten = Vec::with_capacity(task_ids.len());
    for task_id in task_ids {
        let new_task_id =
            if task_id == new_identifier || task_id.starts_with(&format!("{new_identifier}.")) {
                task_id.clone()
            } else if task_id == old_identifier {
                new_identifier.to_owned()
            } else if let Some(suffix) = task_id.strip_prefix(&format!("{old_identifier}.")) {
                format!("{new_identifier}.{suffix}")
            } else {
                task_id.clone()
            };
        if seen.insert(new_task_id.clone()) {
            rewritten.push(new_task_id);
        }
    }
    rewritten
}

macro_rules! get_plist_string {
    ($self:ident, $key:expr) => {{
        let plist = Value::from_file(&$self.info_plist_path).ok()?;
        plist
            .as_dictionary()
            .and_then(|dict| dict.get($key))
            .and_then(|v| v.as_string())
            .map(|s| s.to_string())
    }};
}

macro_rules! get_plist_value {
    ($self:ident, $key:expr) => {{
        let plist = Value::from_file(&$self.info_plist_path).ok()?;
        plist
            .as_dictionary()
            .and_then(|dict| dict.get($key))
            .cloned()
    }};
}

impl Bundle {
    pub(crate) fn get_display_name(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleDisplayName")
    }

    pub(crate) fn set_display_name(&self, new_name: &str) -> Result<(), Error> {
        self.set_info_plist_key("CFBundleDisplayName", new_name)
    }
}

impl PlistInfoTrait for Bundle {
    fn get_name(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleDisplayName")
            .or_else(|| get_plist_string!(self, "CFBundleName"))
            .or_else(|| self.get_executable())
    }

    fn get_executable(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleExecutable")
    }

    fn get_bundle_identifier(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleIdentifier")
    }

    fn get_bundle_name(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleName")
    }

    fn get_version(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleShortVersionString")
    }

    fn get_build_version(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleVersion")
    }

    fn get_platform_name(&self) -> Option<String> {
        get_plist_string!(self, "DTPlatformName").or_else(|| {
            // Some IPAs (notably tvOS ones) omit DTPlatformName but still
            // record the platform in CFBundleSupportedPlatforms.
            get_plist_value!(self, "CFBundleSupportedPlatforms")
                .and_then(|value| crate::platform_name_from_supported_platforms(&value))
        })
    }
}

impl Bundle {
    pub fn detect_app(&self) -> Result<SignerApp, Error> {
        let bundles = self
            .collect_bundles_sorted()?
            .into_iter()
            .collect::<Vec<_>>();

        if bundles
            .iter()
            .find(|b| b.bundle_dir().ends_with("SideStoreApp.framework"))
            .is_some()
        {
            Ok(SignerApp::LiveContainerAndSideStore)
        } else {
            Ok(SignerApp::from_bundle_identifier(
                self.get_bundle_identifier().as_deref(),
            ))
        }
    }
}

impl Bundle {
    pub fn is_platform_compatible_with_device_type(&self, device_type: DeviceType) -> bool {
        if let Some(platform) = self.get_platform_name() {
            let s = platform.to_lowercase();

            match device_type {
                DeviceType::Any => true,
                DeviceType::Ios => s.contains("iphone") || s.contains("ipad") || s.contains("ios"),
                DeviceType::Tvos => s.contains("tvos") || s.contains("appletv"),
                DeviceType::Watchos => s.contains("watchos") || s.contains("watch"),
                DeviceType::Visionos => s.contains("visionos") || s.contains("vision"),
            }
        } else {
            // If neither DTPlatformName nor CFBundleSupportedPlatforms is
            // present, assume compatible
            true
        }
    }
}

fn collect_embeded_bundles_from_dir(dir: &PathBuf) -> Result<Vec<Bundle>, Error> {
    let mut bundles = Vec::new();

    fn is_bundle_dir(name: &str) -> bool {
        if let Some((_, ext)) = name.rsplit_once('.') {
            BundleType::from_extension(ext).is_some()
        } else {
            false
        }
    }

    fn is_library_file(name: &str) -> bool {
        name.ends_with(".dylib") || name.ends_with(".so")
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry.map_err(Error::Io)?;
        let path = entry.path();

        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            // Handle library files as bundles (even though they don't have Info.plist)
            if path.is_file()
                && is_library_file(name)
                && !path.is_symlink()
                && is_macho_dylib(&path)
            {
                // Create a pseudo-bundle for dylib files
                bundles.push(Bundle {
                    bundle_dir: path,
                    bundle_type: BundleType::Dylib,
                    info_plist_path: PathBuf::new(), // Empty for dylibs
                });
                continue;
            }

            if is_bundle_dir(name) {
                if let Ok(bundle) = Bundle::new(&path) {
                    bundles.push(bundle.clone());

                    if bundle.bundle_type != BundleType::App {
                        if let Ok(embedded) = bundle.collect_nested_bundles() {
                            bundles.extend(embedded);
                        }
                    }
                    continue;
                }
            }
        }

        if path.is_dir() {
            if let Ok(mut sub_bundles) = collect_embeded_bundles_from_dir(&path) {
                bundles.append(&mut sub_bundles);
            }
        }
    }

    Ok(bundles)
}

fn is_macho_dylib(path: &std::path::Path) -> bool {
    use std::fs::File;
    use std::io::Read;

    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };

    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }

    let be = u32::from_be_bytes(magic);
    let le = u32::from_le_bytes(magic);

    matches!(be, MH_MAGIC | MH_MAGIC_64 | FAT_MAGIC)
        || matches!(le, MH_MAGIC | MH_MAGIC_64 | FAT_MAGIC)
}

#[derive(Debug, Clone, PartialEq)]
pub enum BundleType {
    App,
    AppExtension,
    Framework,
    Dylib,
    Unknown,
}

impl BundleType {
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext {
            "app" => Some(BundleType::App),
            "appex" => Some(BundleType::AppExtension),
            "framework" => Some(BundleType::Framework),
            "dylib" => Some(BundleType::Dylib),
            _ => Some(BundleType::Unknown),
        }
    }

    /// Returns true if this bundle type should be signed with entitlements
    pub fn should_have_entitlements(&self) -> bool {
        matches!(self, BundleType::App | BundleType::AppExtension)
    }

    /// Returns true if this bundle type should be code signed
    pub fn should_be_signed(&self) -> bool {
        !matches!(self, BundleType::Unknown)
    }
}
