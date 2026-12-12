use super::{Bundle, BundleType, PlistInfoTrait};
use crate::{Error, SignerApp, SignerOptions, cgbi};
use plist::Dictionary;
use std::path::{Path, PathBuf};
use std::{env, fs, io::Read};
use uuid::Uuid;
use zip::ZipArchive;
use zip::write::FileOptions;

/// Entries at or above this size must be written with the ZIP64 "large file"
/// option. The margin below the 4 GiB limit covers deflate's worst-case
/// expansion for incompressible data.
const ZIP64_FILE_THRESHOLD: u64 = zip::ZIP64_BYTES_THR - (1 << 20);

/// A bundle of a package, read from its Info.plist entry without extracting
/// the payload.
#[derive(Debug, Clone)]
pub struct PackageBundle {
    pub bundle_type: BundleType,
    pub identifier: String,
    pub name: String,
    pub platform: Option<String>,
    /// Whether this is the package's main app (`Payload/MyApp.app`) rather
    /// than a bundle embedded in it.
    pub is_main_app: bool,
}

#[derive(Debug, Clone)]
pub struct Package {
    package_file: PathBuf,
    stage_dir: PathBuf,
    stage_payload_dir: PathBuf,
    info_plist_dictionary: Dictionary,
    archive_entries: Vec<String>,
    pub app_icon_data: Option<Vec<u8>>,
}

impl Package {
    pub fn new(package_file: PathBuf) -> Result<Self, Error> {
        let stage_dir = env::temp_dir().join(format!(
            "plume_stage_{:08}",
            Uuid::new_v4().to_string().to_uppercase()
        ));
        let out_package_file = stage_dir.join("stage.ipa");

        fs::create_dir_all(&stage_dir).ok();
        fs::copy(&package_file, &out_package_file)?;

        let file = fs::File::open(&out_package_file)?;
        let mut archive = ZipArchive::new(file)?;
        let archive_entries = (0..archive.len())
            .filter_map(|i| archive.by_index(i).ok().map(|f| f.name().to_string()))
            .collect::<Vec<_>>();

        let info_plist_dictionary =
            Self::get_info_plist_from_archive(&out_package_file, &archive_entries)?;

        let app_icon_data = Self::extract_icon_from_archive(
            &out_package_file,
            &archive_entries,
            &info_plist_dictionary,
        );

        Ok(Self {
            package_file: out_package_file,
            stage_dir: stage_dir.clone(),
            stage_payload_dir: stage_dir.join("Payload"),
            info_plist_dictionary,
            archive_entries,
            app_icon_data,
        })
    }

    pub fn package_file(&self) -> &PathBuf {
        &self.package_file
    }

    /// Lists the app and app extension bundles of a package by reading only
    /// their Info.plist entries. A refresh needs their identifiers but not the
    /// payload, and copying and extracting a multi-gigabyte IPA just to learn
    /// them dominates the refresh.
    pub fn read_bundle_infos(package_file: &Path) -> Result<Vec<PackageBundle>, Error> {
        let file = fs::File::open(package_file)?;
        let mut archive = ZipArchive::new(file)?;
        let mut bundles = Vec::new();

        // Pick the candidates from the central directory first: opening every
        // entry of a large package to look at its name would seek once per
        // file.
        let candidates: Vec<String> = archive
            .file_names()
            .filter(|name| name.starts_with("Payload/") && name.ends_with("/Info.plist"))
            .map(str::to_string)
            .collect();

        for name in candidates {
            let Ok(mut entry) = archive.by_name(&name) else {
                continue;
            };
            let Some(directory) = name
                .strip_prefix("Payload/")
                .and_then(|path| path.strip_suffix("/Info.plist"))
            else {
                continue;
            };
            let bundle_type = match directory.rsplit_once('.').map(|(_, extension)| extension) {
                Some("app") => BundleType::App,
                Some("appex") => BundleType::AppExtension,
                _ => continue,
            };
            if is_inside_nested_app(directory) {
                // A nested app (a watch app) is collected itself, but the
                // signer never descends into it, so neither do we.
                continue;
            }

            let mut data = Vec::new();
            if entry.read_to_end(&mut data).is_err() {
                continue;
            }
            let Ok(plist) = plist::from_bytes::<Dictionary>(&data) else {
                continue;
            };
            let Some(identifier) = plist
                .get("CFBundleIdentifier")
                .and_then(|value| value.as_string())
            else {
                continue;
            };

            bundles.push(PackageBundle {
                bundle_type,
                identifier: identifier.to_string(),
                name: plist
                    .get("CFBundleName")
                    .or_else(|| plist.get("CFBundleDisplayName"))
                    .and_then(|value| value.as_string())
                    .unwrap_or(identifier)
                    .to_string(),
                is_main_app: directory.matches('/').count() == 0,
                platform: plist
                    .get("DTPlatformName")
                    .and_then(|value| value.as_string())
                    .map(str::to_string)
                    .or_else(|| {
                        // Some IPAs (notably tvOS ones) omit DTPlatformName but
                        // still record the platform in CFBundleSupportedPlatforms.
                        plist
                            .get("CFBundleSupportedPlatforms")
                            .and_then(|value| crate::platform_name_from_supported_platforms(value))
                    }),
            });
        }

        // The main app first, so callers can take it as `bundles[0]`.
        bundles.sort_by_key(|bundle| !bundle.is_main_app);
        if !bundles.first().is_some_and(|bundle| bundle.is_main_app) {
            return Err(Error::PackageInfoPlistMissing);
        }

        Ok(bundles)
    }

    fn get_info_plist_from_archive(
        archive_path: &PathBuf,
        archive_entries: &[String],
    ) -> Result<Dictionary, Error> {
        let file = fs::File::open(archive_path)?;
        let mut archive = ZipArchive::new(file)?;

        let info_plist_path = archive_entries
            .iter()
            .find(|entry| {
                entry.starts_with("Payload/")
                    && entry.ends_with("/Info.plist")
                    && entry.matches('/').count() == 2
            })
            .ok_or(Error::PackageInfoPlistMissing)?;

        let mut plist_file = archive.by_name(info_plist_path)?;
        let mut plist_data = Vec::new();
        plist_file.read_to_end(&mut plist_data)?;

        Ok(plist::from_bytes(&plist_data)?)
    }

    fn extract_icon_from_archive(
        archive_path: &PathBuf,
        archive_entries: &[String],
        plist: &Dictionary,
    ) -> Option<Vec<u8>> {
        // Collects all candidate icon base names from the plist, in order of preference.
        // CFBundleIcons (iPhone) takes priority, fall back to CFBundleIcons~ipad, then
        // top-level CFBundleIconFiles.
        let mut icon_names: Vec<String> = Vec::new();

        let primary_from = |d: &Dictionary| -> Vec<String> {
            d.get("CFBundlePrimaryIcon")
                .and_then(|v| v.as_dictionary())
                .and_then(|d| d.get("CFBundleIconFiles"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_string())
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };

        if let Some(d) = plist.get("CFBundleIcons").and_then(|v| v.as_dictionary()) {
            icon_names.extend(primary_from(d));
        }
        if let Some(d) = plist
            .get("CFBundleIcons~ipad")
            .and_then(|v| v.as_dictionary())
        {
            for n in primary_from(d) {
                if !icon_names.contains(&n) {
                    icon_names.push(n);
                }
            }
        }
        if let Some(arr) = plist.get("CFBundleIconFiles").and_then(|v| v.as_array()) {
            for n in arr
                .iter()
                .filter_map(|v| v.as_string())
                .map(|s| s.to_string())
            {
                if !icon_names.contains(&n) {
                    icon_names.push(n);
                }
            }
        }

        if icon_names.is_empty() {
            return None;
        }

        let app_prefix = archive_entries
            .iter()
            .find(|e| {
                e.starts_with("Payload/")
                    && e.ends_with("/Info.plist")
                    && e.matches('/').count() == 2
            })?
            .trim_end_matches("/Info.plist");

        let file = fs::File::open(archive_path).ok()?;
        let mut archive = ZipArchive::new(file).ok()?;

        let suffixes = ["@3x.png", "@2x.png", "@1x.png", ".png"];

        for name in &icon_names {
            for suffix in &suffixes {
                let candidate = format!("{app_prefix}/{name}{suffix}");
                if let Ok(mut entry) = archive.by_name(&candidate) {
                    let mut data = Vec::new();
                    if entry.read_to_end(&mut data).is_ok() && !data.is_empty() {
                        return Some(cgbi::normalize(data));
                    }
                }
            }
        }

        None
    }

    pub fn get_package_bundle(&self) -> Result<Bundle, Error> {
        let file = fs::File::open(&self.package_file)?;
        let mut archive = ZipArchive::new(file)?;
        archive.extract(&self.stage_dir)?;

        let app_dir = fs::read_dir(&self.stage_payload_dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.is_dir() && p.extension().and_then(|e| e.to_str()) == Some("app"))
            .ok_or_else(|| Error::PackageInfoPlistMissing)?;

        Ok(Bundle::new(app_dir)?)
    }

    pub fn get_archive_based_on_path(&self, path: &PathBuf) -> Result<PathBuf, Error> {
        if path.is_dir() {
            self.clone().archive_package_bundle()
        } else {
            Ok(self.package_file.clone())
        }
    }

    pub fn archive_bundle_dir(bundle_dir: &PathBuf) -> Result<PathBuf, Error> {
        Self::archive_bundle_dir_with_progress(bundle_dir, |_| {})
    }

    pub fn archive_bundle_dir_with_progress<F>(
        bundle_dir: &PathBuf,
        mut progress_callback: F,
    ) -> Result<PathBuf, Error>
    where
        F: FnMut(&str),
    {
        if !bundle_dir.is_dir() {
            return Err(Error::Other(format!(
                "Bundle directory does not exist: {}",
                bundle_dir.display()
            )));
        }

        let bundle_name = bundle_dir
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .ok_or_else(|| {
                Error::Other(format!(
                    "Invalid bundle directory: {}",
                    bundle_dir.display()
                ))
            })?;

        let stage_dir = env::temp_dir().join(format!(
            "plume_stage_{:08}",
            Uuid::new_v4().to_string().to_uppercase()
        ));
        fs::create_dir_all(&stage_dir)?;

        let zip_file_path = stage_dir.join("resigned.ipa");
        let file = fs::File::create(&zip_file_path)?;
        let mut zip = zip::ZipWriter::new(file);
        let options = FileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        fn add_dir_to_zip<F>(
            zip: &mut zip::ZipWriter<fs::File>,
            path: &Path,
            root: &Path,
            archive_root: &str,
            options: &FileOptions<'_, zip::write::ExtendedFileOptions>,
            progress_callback: &mut F,
        ) -> Result<(), Error>
        where
            F: FnMut(&str),
        {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let entry_path = entry.path();
                let relative_name = entry_path
                    .strip_prefix(root)
                    .map_err(|_| Error::PackageInfoPlistMissing)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let name = format!("{archive_root}/{relative_name}");

                if entry_path.is_file() {
                    let file_name = entry_path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or(&relative_name);
                    let file_options = if fs::metadata(&entry_path)?.len() >= ZIP64_FILE_THRESHOLD {
                        options.clone().large_file(true)
                    } else {
                        options.clone()
                    };
                    zip.start_file(&name, file_options)?;
                    let mut f = fs::File::open(&entry_path)?;
                    std::io::copy(&mut f, zip)?;
                    progress_callback(file_name);
                } else if entry_path.is_dir() {
                    zip.add_directory(format!("{name}/"), options.clone())?;
                    add_dir_to_zip(
                        zip,
                        &entry_path,
                        root,
                        archive_root,
                        options,
                        progress_callback,
                    )?;
                }
            }

            Ok(())
        }

        let archive_root = format!("Payload/{bundle_name}");
        zip.add_directory(format!("{archive_root}/"), options.clone())?;
        add_dir_to_zip(
            &mut zip,
            bundle_dir,
            bundle_dir,
            &archive_root,
            &options,
            &mut progress_callback,
        )?;
        zip.finish()?;

        Ok(zip_file_path)
    }

    fn archive_package_bundle(self) -> Result<PathBuf, Error> {
        let zip_file_path = self.stage_dir.join("resigned.ipa");
        let file = fs::File::create(&zip_file_path)?;
        let mut zip = zip::ZipWriter::new(file);
        let options = FileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        let payload_dir = self.stage_payload_dir;

        fn add_dir_to_zip(
            zip: &mut zip::ZipWriter<fs::File>,
            path: &PathBuf,
            prefix: &PathBuf,
            options: &FileOptions<'_, zip::write::ExtendedFileOptions>,
        ) -> Result<(), Error> {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let entry_path = entry.path();
                let name = entry_path
                    .strip_prefix(prefix)
                    .map_err(|_| Error::PackageInfoPlistMissing)?
                    .to_string_lossy()
                    .replace('\\', "/");

                if entry_path.is_file() {
                    let file_options = if fs::metadata(&entry_path)?.len() >= ZIP64_FILE_THRESHOLD {
                        options.clone().large_file(true)
                    } else {
                        options.clone()
                    };
                    zip.start_file(&name, file_options)?;
                    let mut f = fs::File::open(&entry_path)?;
                    std::io::copy(&mut f, zip)?;
                } else if entry_path.is_dir() {
                    zip.add_directory(&name, options.clone())?;
                    add_dir_to_zip(zip, &entry_path, prefix, options)?;
                }
            }
            Ok(())
        }

        add_dir_to_zip(&mut zip, &payload_dir, &self.stage_dir, &options)?;
        zip.finish()?;

        Ok(zip_file_path)
    }

    pub fn remove_package_stage(self) {
        fs::remove_dir_all(&self.stage_dir).ok();
    }
}

// TODO: make bundle and package share a common trait for plist info access
macro_rules! get_plist_dict_value {
    ($self:ident, $key:expr) => {{
        $self
            .info_plist_dictionary
            .get($key)
            .and_then(|v| v.as_string())
            .map(|s| s.to_string())
    }};
}

impl PlistInfoTrait for Package {
    fn get_name(&self) -> Option<String> {
        get_plist_dict_value!(self, "CFBundleDisplayName")
            .or_else(|| get_plist_dict_value!(self, "CFBundleName"))
            .or_else(|| self.get_executable())
    }

    fn get_executable(&self) -> Option<String> {
        get_plist_dict_value!(self, "CFBundleExecutable")
    }

    fn get_bundle_identifier(&self) -> Option<String> {
        get_plist_dict_value!(self, "CFBundleIdentifier")
    }

    fn get_bundle_name(&self) -> Option<String> {
        get_plist_dict_value!(self, "CFBundleName")
    }

    fn get_version(&self) -> Option<String> {
        get_plist_dict_value!(self, "CFBundleShortVersionString")
    }

    fn get_build_version(&self) -> Option<String> {
        get_plist_dict_value!(self, "CFBundleVersion")
    }

    fn get_platform_name(&self) -> Option<String> {
        get_plist_dict_value!(self, "DTPlatformName").or_else(|| {
            // Fall back to CFBundleSupportedPlatforms when DTPlatformName is
            // missing, so tvOS IPAs that only list `AppleTVOS` still resolve.
            self.info_plist_dictionary
                .get("CFBundleSupportedPlatforms")
                .and_then(|value| crate::platform_name_from_supported_platforms(value))
        })
    }
}

impl Package {
    pub fn load_into_signer_options<'settings, 'slf: 'settings>(
        &'slf self,
        settings: &'settings mut SignerOptions,
    ) {
        let app = if self
            .archive_entries
            .iter()
            .any(|entry| entry.contains("SideStoreApp.framework"))
        {
            SignerApp::LiveContainerAndSideStore
        } else {
            SignerApp::from_bundle_identifier(self.get_bundle_identifier().as_deref())
        };

        let new_settings = SignerOptions::new_for_app(app);
        *settings = new_settings;
    }
}

/// Whether a bundle below `Payload/` sits inside an `.app` other than the main
/// app, which the signer does not descend into. `MyApp.app` itself is not
/// nested; `MyApp.app/Watch/MyWatch.app` is.
fn is_inside_nested_app(directory: &str) -> bool {
    let parts: Vec<&str> = directory.split('/').collect();
    // `parts[0]` is the main app itself, which the signer does descend into.
    parts
        .iter()
        .skip(1)
        .take(parts.len().saturating_sub(2))
        .any(|part| part.ends_with(".app"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn info_plist(identifier: &str, platform: &str) -> Vec<u8> {
        let mut plist = plist::Dictionary::new();
        plist.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(identifier.into()),
        );
        plist.insert(
            "CFBundleName".into(),
            plist::Value::String(identifier.rsplit('.').next().unwrap().into()),
        );
        plist.insert(
            "DTPlatformName".into(),
            plist::Value::String(platform.into()),
        );
        let mut data = Vec::new();
        plist::to_writer_xml(&mut data, &plist::Value::Dictionary(plist)).unwrap();
        data
    }

    /// An Info.plist without DTPlatformName that only lists the platform in
    /// CFBundleSupportedPlatforms, as tvOS IPAs such as Enji do.
    fn info_plist_without_dt_platform_name(identifier: &str, supported: &str) -> Vec<u8> {
        let mut plist = plist::Dictionary::new();
        plist.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(identifier.into()),
        );
        plist.insert(
            "CFBundleName".into(),
            plist::Value::String(identifier.rsplit('.').next().unwrap().into()),
        );
        plist.insert(
            "CFBundleSupportedPlatforms".into(),
            plist::Value::Array(vec![plist::Value::String(supported.into())]),
        );
        let mut data = Vec::new();
        plist::to_writer_xml(&mut data, &plist::Value::Dictionary(plist)).unwrap();
        data
    }

    fn write_package(path: &Path, entries: &[(&str, Vec<u8>)]) {
        let file = std::fs::File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let options = FileOptions::<()>::default();
        for (name, data) in entries {
            zip.start_file(*name, options).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }

    #[test]
    fn read_bundle_infos_reads_app_and_extensions_without_extracting() {
        let dir = std::env::temp_dir().join(format!("plume_package_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let package = dir.join("app.ipa");
        write_package(
            &package,
            &[
                (
                    "Payload/MyApp.app/Info.plist",
                    info_plist("com.example.app", "iphoneos"),
                ),
                (
                    "Payload/MyApp.app/PlugIns/Widget.appex/Info.plist",
                    info_plist("com.example.app.widget", "iphoneos"),
                ),
                (
                    "Payload/MyApp.app/Watch/MyWatch.app/Info.plist",
                    info_plist("com.example.app.watchkitapp", "watchos"),
                ),
                (
                    "Payload/MyApp.app/Watch/MyWatch.app/PlugIns/Widget.appex/Info.plist",
                    info_plist("com.example.app.watchkitapp.widget", "watchos"),
                ),
            ],
        );

        let bundles = Package::read_bundle_infos(&package).unwrap();

        // The signer never descends into a nested app, so its extensions are
        // not part of the signature.
        let identifiers: Vec<&str> = bundles
            .iter()
            .map(|bundle| bundle.identifier.as_str())
            .collect();
        assert_eq!(
            identifiers,
            [
                "com.example.app",
                "com.example.app.widget",
                "com.example.app.watchkitapp"
            ]
        );
        assert!(bundles[0].is_main_app);
        assert_eq!(bundles[0].platform.as_deref(), Some("iphoneos"));
        assert_eq!(bundles[0].name, "app");
        assert_eq!(bundles[1].bundle_type, BundleType::AppExtension);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn read_bundle_infos_requires_a_main_app() {
        let dir = std::env::temp_dir().join(format!("plume_package_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let package = dir.join("app.ipa");
        write_package(&package, &[("Payload/README.txt", b"nothing".to_vec())]);

        assert!(Package::read_bundle_infos(&package).is_err());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn read_bundle_infos_falls_back_to_cf_bundle_supported_platforms() {
        let dir = std::env::temp_dir().join(format!("plume_package_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let package = dir.join("app.ipa");
        write_package(
            &package,
            &[(
                "Payload/MyApp.app/Info.plist",
                info_plist_without_dt_platform_name("com.example.app", "AppleTVOS"),
            )],
        );

        let bundles = Package::read_bundle_infos(&package).unwrap();
        assert_eq!(bundles[0].platform.as_deref(), Some("appletvos"));

        std::fs::remove_dir_all(&dir).ok();
    }
}
