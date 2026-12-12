use std::fs;
use std::path::{Path, PathBuf};

use crate::Error;
use crate::utils::TEAM_ID_REGEX;
use plist::{Date, Dictionary, Value};

#[cfg(feature = "tweaks")]
use super::MachO;

#[derive(Clone)]
pub struct MobileProvision {
    pub data: Vec<u8>,
    entitlements: Dictionary,
    expiration_date: Date,
    /// The profile's `UUID`, which is the identifier misagent uses to remove it.
    uuid: Option<String>,
    /// The team the profile was issued to (`com.apple.developer.team-identifier`,
    /// falling back to `TeamIdentifier[0]`).
    team_id: Option<String>,
}

impl MobileProvision {
    pub fn load_with_path<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        let path = path.as_ref();
        let data = fs::read(path)?;

        Self::load_with_bytes(data)
    }

    pub fn load_with_bytes(data: Vec<u8>) -> Result<Self, Error> {
        let (entitlements, expiration_date) = Self::extract_entitlements_from_prov(&data)?;
        let uuid = Self::extract_uuid(&data);
        let team_id = Self::extract_team_id(&data, &entitlements);

        Ok(Self {
            data,
            entitlements,
            expiration_date,
            uuid,
            team_id,
        })
    }

    #[cfg(feature = "tweaks")]
    pub fn merge_entitlements(
        &mut self,
        binary_path: PathBuf,
        new_application_id: &str,
    ) -> Result<(), Error> {
        let macho = MachO::new(&binary_path)?;
        let binary_entitlements = macho
            .entitlements()
            .clone()
            .ok_or(Error::ProvisioningEntitlementsUnknown)?;

        let new_team_id = self
            .entitlements
            .get("com.apple.developer.team-identifier")
            .and_then(Value::as_string)
            .map(|s| s.to_owned());

        crate::utils::merge_entitlements(
            &mut self.entitlements,
            &binary_entitlements,
            &new_team_id,
            &Some(new_application_id.to_string()),
        );

        Ok(())
    }

    pub fn entitlements(&self) -> &Dictionary {
        &self.entitlements
    }

    pub fn expiration_date(&self) -> &Date {
        &self.expiration_date
    }

    pub fn entitlements_as_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut buf = Vec::new();
        Value::Dictionary(self.entitlements.clone()).to_writer_xml(&mut buf)?;
        Ok(buf)
    }

    pub fn bundle_id(&self) -> Option<String> {
        let app_id = self
            .entitlements
            .get("application-identifier")?
            .as_string()?;

        let re = regex::Regex::new(TEAM_ID_REGEX).ok()?;
        let bundle_id = re.replace(app_id, "").to_string();

        Some(bundle_id)
    }

    /// The profile's `UUID`, which is the identifier misagent takes when
    /// removing a profile from a device.
    pub fn uuid(&self) -> Option<&str> {
        self.uuid.as_deref()
    }

    /// The team the profile was issued to. The entitlements carry it for
    /// development profiles; team profiles fall back to `TeamIdentifier[0]`.
    pub fn team_id(&self) -> Option<&str> {
        self.team_id.as_deref()
    }

    fn extract_entitlements_from_prov(data: &[u8]) -> Result<(Dictionary, Date), Error> {
        let dict = Self::top_level_dict(data).ok_or(Error::ProvisioningEntitlementsUnknown)?;

        let expiration_date = dict.get("ExpirationDate").and_then(|v| v.as_date());

        let entitlements = dict
            .get("Entitlements")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or(Error::ProvisioningEntitlementsUnknown);

        Ok((
            entitlements?,
            expiration_date.ok_or(Error::ProvisioningEntitlementsUnknown)?,
        ))
    }

    fn extract_uuid(data: &[u8]) -> Option<String> {
        Self::top_level_dict(data)?
            .get("UUID")?
            .as_string()
            .map(str::to_string)
    }

    fn extract_team_id(data: &[u8], entitlements: &Dictionary) -> Option<String> {
        if let Some(team_id) = entitlements
            .get("com.apple.developer.team-identifier")
            .and_then(|v| v.as_string())
        {
            return Some(team_id.to_string());
        }

        Self::top_level_dict(data)?
            .get("TeamIdentifier")?
            .as_array()?
            .first()?
            .as_string()
            .map(str::to_string)
    }

    /// Parses the embedded XML plist of a `.mobileprovision`, skipping the CMS
    /// envelope that wraps it.
    fn top_level_dict(data: &[u8]) -> Option<Dictionary> {
        let start = data.windows(6).position(|w| w == b"<plist")?;
        let end = data.windows(8).rposition(|w| w == b"</plist>")? + 8;
        plist::Value::from_reader_xml(&data[start..end])
            .ok()?
            .as_dictionary()
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wraps an XML plist the way a real `.mobileprovision` does: some CMS
    /// preamble bytes, then the plist, then a trailer.
    fn wrap(plist: &str) -> Vec<u8> {
        let mut data = b"\x30\x82cms-envelope".to_vec();
        data.extend_from_slice(plist.as_bytes());
        data.extend_from_slice(b"trailing-signature");
        data
    }

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>UUID</key>
    <string>0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0</string>
    <key>ExpirationDate</key>
    <date>2027-03-01T00:00:00Z</date>
    <key>TeamIdentifier</key>
    <array><string>ABCDE12345</string></array>
    <key>Entitlements</key>
    <dict>
        <key>application-identifier</key>
        <string>ABCDE12345.com.example.app.TEAMID</string>
        <key>com.apple.developer.team-identifier</key>
        <string>ABCDE12345</string>
    </dict>
</dict>
</plist>"#;

    #[test]
    fn parses_uuid_bundle_id_and_team() {
        let provision = MobileProvision::load_with_bytes(wrap(SAMPLE)).unwrap();
        assert_eq!(provision.uuid(), Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"));
        assert_eq!(provision.bundle_id().as_deref(), Some("com.example.app.TEAMID"));
        assert_eq!(provision.team_id(), Some("ABCDE12345"));
    }

    #[test]
    fn team_id_falls_back_to_team_identifier_array() {
        let plist = SAMPLE.replace(
            "<key>com.apple.developer.team-identifier</key>\n        <string>ABCDE12345</string>",
            "",
        );
        let provision = MobileProvision::load_with_bytes(wrap(&plist)).unwrap();
        assert_eq!(provision.team_id(), Some("ABCDE12345"));
    }

    #[test]
    fn missing_uuid_is_none() {
        let plist = SAMPLE.replace(
            "<key>UUID</key>\n    <string>0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0</string>",
            "",
        );
        let provision = MobileProvision::load_with_bytes(wrap(&plist)).unwrap();
        assert_eq!(provision.uuid(), None);
    }
}
