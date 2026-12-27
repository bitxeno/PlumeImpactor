use std::collections::HashMap;
use std::time::SystemTime;

#[cfg(target_os = "linux")]
use std::fs::{self, File};
#[cfg(target_os = "linux")]
use std::io::{self, Cursor, copy};

#[cfg(target_os = "linux")]
use reqwest::Client;
#[cfg(target_os = "linux")]
use zip::ZipArchive;

#[cfg(target_os = "linux")]
use omnisette::AnisetteError;
use omnisette::remote_anisette_v3::RequestProfile;
use omnisette::{AnisetteConfiguration, AnisetteHeaders};
use reqwest::header::{HeaderMap, HeaderValue};

use crate::Error;
use crate::auth::APPLE_SERIAL_NUMBER;

const AUTHKIT_CLIENT_INFO: &str = "com.apple.AuthKit/1 (com.apple.akd/1.0)";

pub(crate) fn normalize_client_info(client_info: &str) -> String {
    match client_info.split('<').nth(3) {
        Some(segment) => {
            let component = segment.split('>').next().unwrap_or(segment);
            if component.is_empty() {
                client_info.to_string()
            } else {
                client_info.replace(component, AUTHKIT_CLIENT_INFO)
            }
        }
        None => client_info.to_string(),
    }
}

#[derive(Debug, Clone)]
pub struct AnisetteData {
    pub base_headers: HashMap<String, String>,
    pub generated_at: SystemTime,
    pub config: AnisetteConfiguration,
    client_info_override: Option<String>,
    request_profile: Option<RequestProfile>,
}

impl AnisetteData {
    pub async fn new(config: AnisetteConfiguration) -> Result<Self, Error> {
        let mut b = AnisetteHeaders::get_anisette_headers_provider(config.clone())?;
        let base_headers = b.provider.get_authentication_headers().await?;
        let request_profile = b.provider.request_profile();

        Ok(AnisetteData {
            base_headers,
            generated_at: SystemTime::now(),
            config,
            client_info_override: None,
            request_profile,
        })
    }

    /// Used by login. A brand-new per-account state is provisioned with the
    /// fixed login identity; a saved state keeps its recorded identity and
    /// recovers the paired request headers from that state.
    pub async fn new_for_login(config: AnisetteConfiguration) -> Result<Self, Error> {
        let mut b = AnisetteHeaders::get_login_anisette_headers_provider(config.clone())?;
        let base_headers = b.provider.get_authentication_headers().await?;
        let request_profile = b.provider.request_profile();

        Ok(AnisetteData {
            base_headers,
            generated_at: SystemTime::now(),
            config,
            client_info_override: None,
            request_profile,
        })
    }

    pub fn set_client_info_override(&mut self, client_info: Option<String>) {
        self.client_info_override = client_info;
    }

    pub(crate) fn effective_client_info(&self) -> Option<String> {
        if let Some(profile) = &self.request_profile {
            return Some(normalize_client_info(&profile.client_info));
        }
        self.client_info_override
            .as_deref()
            .or_else(|| {
                self.base_headers
                    .get("X-Mme-Client-Info")
                    .map(String::as_str)
            })
            .map(normalize_client_info)
    }

    /// User-Agent from the account's persisted request profile. Legacy
    /// providers and shared/legacy states return None so their existing
    /// request behavior is preserved.
    pub fn effective_user_agent(&self) -> Option<&str> {
        self.request_profile
            .as_ref()
            .map(|profile| profile.user_agent.as_str())
    }

    pub fn request_profile(&self) -> Option<&RequestProfile> {
        self.request_profile.as_ref()
    }

    /// Add the remaining Xcode identity headers only when the account has a
    /// persisted request profile. Legacy shared and local SSC/Android requests
    /// keep their prior header set.
    pub fn apply_new_login_headers(&self, headers: &mut HeaderMap) {
        let Some(profile) = &self.request_profile else {
            return;
        };
        headers.insert(
            "User-Agent",
            HeaderValue::from_str(&profile.user_agent).expect("request profile User-Agent is valid"),
        );
        headers.insert(
            "X-Xcode-Version",
            HeaderValue::from_str(&profile.xcode_version)
                .expect("request profile Xcode version is valid"),
        );
        headers.insert(
            "X-Apple-App-Info",
            HeaderValue::from_str(&profile.app_info).expect("request profile App-Info is valid"),
        );
        headers.insert("Connection", HeaderValue::from_static("close"));
        headers.insert(
            "X-Apple-I-SRL-NO",
            HeaderValue::from_static(APPLE_SERIAL_NUMBER),
        );
    }

    pub fn needs_refresh(&self) -> bool {
        let elapsed = self.generated_at.elapsed().unwrap();
        elapsed.as_secs() > 60
    }

    pub fn is_valid(&self) -> bool {
        let elapsed = self.generated_at.elapsed().unwrap();
        elapsed.as_secs() < 90
    }

    pub async fn refresh(&self) -> Result<Self, crate::Error> {
        let mut refreshed = Self::new(self.config.clone()).await?;
        refreshed.client_info_override = self.client_info_override.clone();
        Ok(refreshed)
    }

    pub fn generate_headers(
        &self,
        cpd: bool,
        client_info: bool,
        app_info: bool,
    ) -> HashMap<String, String> {
        if !self.is_valid() {
            panic!("Invalid data!")
        }

        let mut headers = self.base_headers.clone();
        let old_client_info = headers.remove("X-Mme-Client-Info");

        if client_info {
            let client_info = if let Some(profile) = &self.request_profile {
                normalize_client_info(&profile.client_info)
            } else {
                match self
                    .client_info_override
                    .as_deref()
                    .or(old_client_info.as_deref())
                {
                    Some(v) => normalize_client_info(v),
                    None => return headers,
                }
            };
            headers.insert("X-Mme-Client-Info".to_owned(), client_info);
        }

        if app_info {
            headers.insert(
                "X-Apple-App-Info".to_owned(),
                "com.apple.gs.xcode.auth".to_owned(),
            );
            headers.insert("X-Xcode-Version".to_owned(), "11.2 (11B41)".to_owned());
        }

        if cpd {
            headers.insert("bootstrap".to_owned(), "true".to_owned());
            headers.insert("icscrec".to_owned(), "true".to_owned());
            headers.insert("loc".to_owned(), "en_GB".to_owned());
            headers.insert("pbe".to_owned(), "false".to_owned());
            headers.insert("prkgen".to_owned(), "true".to_owned());
            headers.insert("svct".to_owned(), "iCloud".to_owned());
            headers.insert("capp".to_owned(), "Xcode".to_owned());
            if self.request_profile.is_some() {
                headers.insert("loc".to_owned(), "en_US".to_owned());
                headers.remove("X-Apple-I-SRL-NO");
            }
        }

        headers
    }

    pub fn to_plist(&self, cpd: bool, client_info: bool, app_info: bool) -> plist::Dictionary {
        let mut plist = plist::Dictionary::new();
        for (key, value) in self.generate_headers(cpd, client_info, app_info).iter() {
            plist.insert(key.to_owned(), plist::Value::String(value.to_owned()));
        }

        plist
    }

    /// Look up a generated header by name, case-insensitively.
    ///
    /// Only the *name* is folded: values must be returned verbatim.  Apple
    /// validates `X-Mme-Client-Info` byte for byte, and its OS segment is
    /// case sensitive (`<Mac OS X;10.12.6;16G29>`), so a lowercased value
    /// makes GrandSlam answer 403 before SRP even starts.
    pub fn get_header(&self, header: &str) -> Result<String, Error> {
        self.generate_headers(true, true, true)
            .into_iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(header))
            .map(|(_, v)| v)
            .ok_or(Error::DeveloperSessionRequestFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omnisette::adi_proxy::{CLIENT_INFO_HEADER, LEGACY_CLIENT_INFO_HEADER};

    fn data_with_client_info(client_info: &str) -> AnisetteData {
        AnisetteData {
            base_headers: HashMap::from([(
                "X-Mme-Client-Info".to_string(),
                client_info.to_string(),
            )]),
            generated_at: SystemTime::now(),
            config: AnisetteConfiguration::new(),
            client_info_override: None,
            request_profile: None,
        }
    }

    #[test]
    fn provider_identity_is_rewritten_for_apple_requests() {
        let data = data_with_client_info(CLIENT_INFO_HEADER);
        let headers = data.generate_headers(false, true, false);

        assert_eq!(
            headers.get("X-Mme-Client-Info").unwrap(),
            "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        );
    }

    #[test]
    fn override_takes_precedence_over_provider_identity() {
        let mut data = data_with_client_info(CLIENT_INFO_HEADER);
        data.set_client_info_override(Some(LEGACY_CLIENT_INFO_HEADER.to_string()));

        let headers = data.generate_headers(false, true, false);

        assert_eq!(
            headers.get("X-Mme-Client-Info").unwrap(),
            "<Pixel 7> <Android;14;UQ1A.240205.002> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        );
    }

    #[test]
    fn cpd_carries_client_app_name() {
        let data = data_with_client_info(CLIENT_INFO_HEADER);

        assert_eq!(
            data.generate_headers(true, true, false).get("capp").unwrap(),
            "Xcode"
        );
        assert_eq!(
            data.to_plist(true, true, false)
                .get("capp")
                .unwrap()
                .as_string(),
            Some("Xcode")
        );
        assert!(data.generate_headers(false, true, false).get("capp").is_none());
    }

    #[test]
    fn new_login_headers_are_opt_in_and_keep_the_paired_user_agent() {
        let mut data = data_with_client_info(CLIENT_INFO_HEADER);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("User-Agent", HeaderValue::from_static("old-agent"));

        data.apply_new_login_headers(&mut headers);
        assert_eq!(headers.get("user-agent").unwrap(), "old-agent");
        assert!(headers.get("x-xcode-version").is_none());

        let profile = RequestProfile::default();
        data.request_profile = Some(profile.clone());
        data.apply_new_login_headers(&mut headers);
        assert_eq!(headers.get("user-agent").unwrap(), profile.user_agent.as_str());
        assert_eq!(
            headers.get("x-xcode-version").unwrap(),
            profile.xcode_version.as_str()
        );
        assert_eq!(headers.get("x-apple-app-info").unwrap(), profile.app_info.as_str());
        assert_eq!(headers.get("connection").unwrap(), "close");
    }

    #[test]
    fn new_login_profile_forces_fixed_client_info_over_stored_candidate() {
        let mut data = data_with_client_info(CLIENT_INFO_HEADER);
        data.set_client_info_override(Some(LEGACY_CLIENT_INFO_HEADER.to_string()));
        assert_eq!(
            data.effective_client_info().unwrap(),
            "<Pixel 7> <Android;14;UQ1A.240205.002> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        );

        let profile = RequestProfile::default();
        data.request_profile = Some(profile.clone());
        let fixed = normalize_client_info(&profile.client_info);
        assert_eq!(data.effective_client_info().as_deref(), Some(fixed.as_str()));
        assert_eq!(
            data.generate_headers(false, true, true)
                .get("X-Mme-Client-Info")
                .map(String::as_str),
            Some(fixed.as_str())
        );
    }

    #[test]
    fn new_login_cpd_uses_xcode_locale_and_omits_serial() {
        let mut data = data_with_client_info(CLIENT_INFO_HEADER);
        data.base_headers
            .insert("X-Apple-I-SRL-NO".into(), "0".into());

        let legacy = data.to_plist(true, true, false);
        assert_eq!(
            legacy.get("X-Apple-I-SRL-NO").unwrap().as_string(),
            Some("0")
        );

        data.request_profile = Some(RequestProfile::default());
        let fresh = data.to_plist(true, true, false);
        assert_eq!(fresh.get("loc").unwrap().as_string(), Some("en_US"));
        assert_eq!(fresh.get("capp").unwrap().as_string(), Some("Xcode"));
        assert!(fresh.get("X-Apple-I-SRL-NO").is_none());
    }

    #[test]
    fn persisted_request_profile_is_used_after_defaults_change() {
        let old_profile = RequestProfile {
            client_info: "<MacBookPro17,1> <Mac OS X;26.2.2;25C56> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
                .into(),
            user_agent: "old-paired-agent".into(),
            xcode_version: "26.0 (26A0000a)".into(),
            app_info: "com.apple.gs.old-xcode.auth".into(),
        };
        let mut data = data_with_client_info(CLIENT_INFO_HEADER);
        data.request_profile = Some(old_profile.clone());

        let headers = data.generate_headers(false, true, false);
        assert_eq!(
            headers.get("X-Mme-Client-Info").unwrap(),
            old_profile.client_info.as_str()
        );
        let mut applied = HeaderMap::new();
        data.apply_new_login_headers(&mut applied);
        assert_eq!(applied.get("user-agent").unwrap(), old_profile.user_agent.as_str());
        assert_eq!(
            applied.get("x-xcode-version").unwrap(),
            old_profile.xcode_version.as_str()
        );
        assert_eq!(
            applied.get("x-apple-app-info").unwrap(),
            old_profile.app_info.as_str()
        );
    }

    /// Apple rejects a lowercased `X-Mme-Client-Info` with 403, so the lookup
    /// must be case-insensitive on the name only and preserve the value.
    #[test]
    fn header_lookup_preserves_value_case() {
        let data = data_with_client_info(
            "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
        );

        assert_eq!(
            data.get_header("x-mme-client-info").unwrap(),
            "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        );
        // Lookup by name stays case-insensitive.
        assert_eq!(
            data.get_header("X-MME-CLIENT-INFO").unwrap(),
            data.get_header("x-mme-client-info").unwrap()
        );
        assert_eq!(data.get_header("loc").unwrap(), "en_GB");
    }
}
