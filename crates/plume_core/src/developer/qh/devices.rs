use plist::{Date, Dictionary, Value};
use serde::Deserialize;

use crate::Error;

use super::{DeveloperSession, QHResponseMeta};
use crate::developer_endpoint;

impl DeveloperSession {
    pub async fn qh_list_devices(&self, team_id: &String) -> Result<DevicesResponse, Error> {
        let endpoint = developer_endpoint!("/QH65B2/ios/listDevices.action");

        let mut body = Dictionary::new();
        body.insert("teamId".to_string(), Value::String(team_id.clone()));

        let response = self.qh_send_request(&endpoint, Some(body)).await?;
        let response_data: DevicesResponse = plist::from_value(&Value::Dictionary(response))?;

        Ok(response_data)
    }

    pub async fn qh_add_device(
        &self,
        team_id: &String,
        device_name: &String,
        device_udid: &String,
        device_type: Option<DeviceType>,
    ) -> Result<DeviceResponse, Error> {
        let endpoint = developer_endpoint!("/QH65B2/ios/addDevice.action");

        let mut body = Dictionary::new();
        body.insert("teamId".to_string(), Value::String(team_id.clone()));
        body.insert("name".to_string(), Value::String(device_name.clone()));
        body.insert(
            "deviceNumber".to_string(),
            Value::String(device_udid.clone()),
        );
        if let Some(DeviceType::Tvos) = device_type {
            body.insert(
                "DTDK_Platform".to_string(),
                Value::String("tvos".to_string()),
            );
            body.insert("subPlatform".to_string(), Value::String("tvOS".to_string()));
        }

        let response = self.qh_send_request(&endpoint, Some(body)).await?;
        let response_data: DeviceResponse = plist::from_value(&Value::Dictionary(response))?;

        Ok(response_data)
    }

    pub async fn qh_delete_device(
        &self,
        team_id: &String,
        device_id: &String,
    ) -> Result<DeleteDeviceResponse, Error> {
        let endpoint = developer_endpoint!("/QH65B2/ios/deleteDevice.action");

        let mut body = Dictionary::new();
        body.insert("teamId".to_string(), Value::String(team_id.clone()));
        body.insert("deviceId".to_string(), Value::String(device_id.clone()));

        let response = self.qh_send_request(&endpoint, Some(body)).await?;
        let response_data: DeleteDeviceResponse = plist::from_value(&Value::Dictionary(response))?;

        Ok(response_data)
    }

    pub async fn qh_get_device(
        &self,
        team_id: &String,
        device_udid: &String,
    ) -> Result<Option<Device>, Error> {
        let response_data = self.qh_list_devices(team_id).await?;

        let device = response_data
            .devices
            .into_iter()
            .find(|dev| dev.device_number == *device_udid);

        Ok(device)
    }

    /// Ensures the device is registered on the team, registering it when
    /// missing. A tvOS device that Apple recorded under another device class
    /// is an error: Apple leaves it out of tvOS provisioning profiles, so the
    /// device would reject the signed app at install time.
    ///
    /// Apple may accept addDevice for Vision Pro / RealityDevice and still omit
    /// that UDID from listDevices. A later ensure then retries addDevice and
    /// gets result code 35 ("already exists"). Apple returns no device info in
    /// that case, so treat it as success and skip the device class check.
    pub async fn qh_ensure_device(
        &self,
        team_id: &String,
        device_name: &String,
        device_udid: &String,
        device_type: Option<DeviceType>,
    ) -> Result<(), Error> {
        let device = match self.qh_get_device(team_id, device_udid).await? {
            Some(device) => Some(device),
            None => device_from_add_result(
                device_name,
                device_udid,
                self.qh_add_device(team_id, device_name, device_udid, device_type)
                    .await
                    .map(|response| response.device),
            )?,
        };
        if let Some(device) = device {
            check_device_class(&device, device_type)?;
        }
        Ok(())
    }
}

/// Resolves the device returned by addDevice. `Ok(None)` means Apple answered
/// with result code 35: the device is already registered on the team but no
/// device info was returned, so there is no device class to check.
fn device_from_add_result(
    device_name: &String,
    device_udid: &String,
    result: Result<Device, Error>,
) -> Result<Option<Device>, Error> {
    match result {
        Ok(device) => Ok(Some(device)),
        Err(Error::DeveloperApi {
            result_code,
            message,
            ..
        }) if result_code == 35 => {
            log::warn!(
                "Device {} ({}) is already registered on the team (result code {}, message: {})",
                device_name,
                device_udid,
                result_code,
                message
            );
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Fails when a device expected to be tvOS is registered under another device
/// class.
fn check_device_class(device: &Device, device_type: Option<DeviceType>) -> Result<(), Error> {
    if device_type == Some(DeviceType::Tvos)
        && DeviceType::from_string(&device.device_class) != DeviceType::Tvos
    {
        return Err(Error::DeviceClassMismatch {
            name: device.name.clone(),
            udid: device.device_number.clone(),
            device_class: device.device_class.clone(),
        });
    }
    Ok(())
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DevicesResponse {
    pub devices: Vec<Device>,
    #[serde(flatten)]
    pub meta: QHResponseMeta,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DeviceResponse {
    pub device: Device,
    #[serde(flatten)]
    pub meta: QHResponseMeta,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DeleteDeviceResponse {
    #[serde(flatten)]
    pub meta: QHResponseMeta,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    device_id: String,
    name: String,
    device_number: String,
    device_platform: String,
    status: String,
    device_class: String,
    expiration_date: Option<Date>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceType {
    Any,
    Ios,
    Tvos,
    Watchos,
    Visionos,
}

impl DeviceType {
    pub fn from_string(s: &str) -> Self {
        let s = s.to_lowercase();
        if s.contains("iphone") || s.contains("ipad") || s.contains("ios") {
            Self::Ios
        } else if s.contains("tvos") || s.contains("apple tv") || s.contains("appletv") {
            Self::Tvos
        } else if s.contains("watchos") || s.contains("watch") {
            Self::Watchos
        } else if s.contains("visionos") || s.contains("vision") {
            Self::Visionos
        } else {
            Self::Any
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(device_class: &str) -> Device {
        Device {
            device_id: "3U5FS5RTCU".to_string(),
            name: "Bedroom".to_string(),
            device_number: "2aad01f93080336008ab1bfab3a47a639ce2ebe2".to_string(),
            device_platform: "ios".to_string(),
            status: "c".to_string(),
            device_class: device_class.to_string(),
            expiration_date: None,
        }
    }

    #[test]
    fn tvos_device_registered_as_tvos_passes() {
        assert!(check_device_class(&device("tvOS"), Some(DeviceType::Tvos)).is_ok());
    }

    #[test]
    fn tvos_device_registered_as_ipod_fails() {
        let err = check_device_class(&device("ipod"), Some(DeviceType::Tvos)).unwrap_err();
        assert!(matches!(
            err,
            Error::DeviceClassMismatch { ref device_class, .. } if device_class == "ipod"
        ));
        assert!(err.to_string().starts_with("[device_class_mismatch]"));
    }

    #[test]
    fn other_device_types_are_not_checked() {
        assert!(check_device_class(&device("ipod"), Some(DeviceType::Ios)).is_ok());
        assert!(check_device_class(&device("ipod"), Some(DeviceType::Any)).is_ok());
        assert!(check_device_class(&device("ipod"), None).is_ok());
    }

    fn developer_api_error(result_code: i64) -> Error {
        Error::DeveloperApi {
            url: "https://developerservices2.apple.com/services/QH65B2/ios/addDevice.action"
                .to_string(),
            result_code,
            http_code: Some(200),
            message: "error".to_string(),
        }
    }

    #[test]
    fn add_device_success_returns_device_for_class_check() {
        let name = "Living Room".to_string();
        let udid = "00008120-000123456789ABCD".to_string();
        let resolved = device_from_add_result(&name, &udid, Ok(device("tvOS"))).unwrap();
        let resolved = resolved.expect("successful addDevice should return its device");
        assert!(check_device_class(&resolved, Some(DeviceType::Tvos)).is_ok());
    }

    #[test]
    fn already_registered_error_without_device_info_skips_class_check() {
        let name = "Vision Pro".to_string();
        let udid = "00008120-000123456789ABCD".to_string();
        let resolved =
            device_from_add_result(&name, &udid, Err(developer_api_error(35))).unwrap();
        assert!(
            resolved.is_none(),
            "error 35 carries no device info, so no device class is checked"
        );
    }

    #[test]
    fn other_add_device_errors_are_returned() {
        let name = "Bedroom".to_string();
        let udid = "00008120-000123456789ABCD".to_string();
        let err = device_from_add_result(&name, &udid, Err(developer_api_error(8))).unwrap_err();
        assert!(matches!(
            err,
            Error::DeveloperApi { result_code: 8, .. }
        ));
    }
}
