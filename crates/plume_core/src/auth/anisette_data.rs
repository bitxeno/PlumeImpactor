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
use omnisette::{AnisetteConfiguration, AnisetteHeaders};

use crate::Error;

const AUTHKIT_CLIENT_INFO: &str = "com.apple.AuthKit/1 (com.apple.akd/1.0)";

/// User-Agent sent when no login identity was overridden.
const LEGACY_USER_AGENT: &str = "akd/1.0 CFNetwork/978.0.7 Darwin/18.7.0";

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
}

impl AnisetteData {
    pub async fn new(config: AnisetteConfiguration) -> Result<Self, Error> {
        let mut b = AnisetteHeaders::get_anisette_headers_provider(config.clone())?;
        let base_headers = b.provider.get_authentication_headers().await?;

        Ok(AnisetteData {
            base_headers,
            generated_at: SystemTime::now(),
            config,
            client_info_override: None,
        })
    }

    /// Used by login: provisions a fresh `adi_pb` with the current server
    /// identity instead of reusing the account's existing state.
    pub async fn new_for_login(config: AnisetteConfiguration) -> Result<Self, Error> {
        // Keep login mode on the stored config: `refresh()` rebuilds the data
        // from it, and losing it would silently drop the login identity once
        // the user takes longer than the refresh interval to enter a code.
        let config = config.set_login_mode(true);
        let mut b = AnisetteHeaders::get_login_anisette_headers_provider(config.clone())?;
        let base_headers = b.provider.get_authentication_headers().await?;

        Ok(AnisetteData {
            base_headers,
            generated_at: SystemTime::now(),
            config,
            client_info_override: None,
        })
    }

    pub fn set_client_info_override(&mut self, client_info: Option<String>) {
        self.client_info_override = client_info;
    }

    pub(crate) fn effective_client_info(&self) -> Option<String> {
        self.client_info_override
            .as_deref()
            .or_else(|| {
                self.base_headers
                    .get("X-Mme-Client-Info")
                    .map(String::as_str)
            })
            .map(normalize_client_info)
    }

    /// User-Agent that belongs to the identity these headers carry.
    ///
    /// The provider sets it for an account whose identity has one of its own
    /// (a login override, or an account that logged in with it).  Everything
    /// else keeps [`LEGACY_USER_AGENT`], because Apple binds the token it
    /// issued to the identity it was issued with.
    pub fn grand_slam_user_agent(&self) -> &str {
        self.base_headers
            .get("User-Agent")
            .map(String::as_str)
            .unwrap_or(LEGACY_USER_AGENT)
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
            let client_info = match self
                .client_info_override
                .as_deref()
                .or(old_client_info.as_deref())
            {
                Some(v) => normalize_client_info(v),
                None => {
                    return headers;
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
        }

        headers
    }

    pub fn to_plist(&self, cpd: bool, client_info: bool, app_info: bool) -> plist::Dictionary {
        let mut plist = plist::Dictionary::new();
        for (key, value) in self.generate_headers(cpd, client_info, app_info).iter() {
            // The User-Agent is an HTTP header, not part of the client provided
            // data Apple receives in the request body.
            if key.eq_ignore_ascii_case("user-agent") {
                continue;
            }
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

    /// An account that has not logged in again keeps the User-Agent its token
    /// was issued with, and the User-Agent never reaches the request body.
    #[test]
    fn user_agent_follows_the_headers_and_stays_out_of_the_body() {
        let mut data = data_with_client_info(CLIENT_INFO_HEADER);
        assert_eq!(data.grand_slam_user_agent(), LEGACY_USER_AGENT);

        let current = omnisette::adi_proxy::CURRENT_USER_AGENT;
        data.base_headers
            .insert("User-Agent".to_string(), current.to_string());

        assert_eq!(data.grand_slam_user_agent(), current);
        assert!(!data.to_plist(true, false, false).contains_key("User-Agent"));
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
