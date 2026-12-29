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

    /// Returns the team's registration of the device, registering it when
    /// missing. A tvOS device that Apple recorded under another device class
    /// is an error: Apple leaves it out of tvOS provisioning profiles, so the
    /// device would reject the signed app at install time.
    ///
    /// Apple may accept addDevice for Vision Pro / RealityDevice and still omit
    /// that UDID from listDevices. A later ensure then retries addDevice and
    /// gets result code 35 ("already exists"). Treat that as success so refresh
    /// can continue.
    pub async fn qh_ensure_device(
        &self,
        team_id: &String,
        device_name: &String,
        device_udid: &String,
        device_type: Option<DeviceType>,
    ) -> Result<Device, Error> {
        let device = match self.qh_get_device(team_id, device_udid).await? {
            Some(device) => device,
            None => match self
                .qh_add_device(team_id, device_name, device_udid, device_type)
                .await
            {
                Ok(response) => response.device,
                Err(Error::DeveloperApi {
                    result_code: 35, ..
                }) => {
                    log::warn!(
                        "Device {} ({}) already exists on the team but was missing from listDevices; continuing",
                        device_name,
                        device_udid
                    );
                    Device {
                        device_id: String::new(),
                        name: device_name.clone(),
                        device_number: device_udid.clone(),
                        device_platform: "ios".to_string(),
                        status: "c".to_string(),
                        device_class: match device_type {
                            Some(DeviceType::Tvos) => "tvOS".to_string(),
                            Some(DeviceType::Visionos) => "RealityDevice".to_string(),
                            Some(DeviceType::Watchos) => "watchOS".to_string(),
                            Some(DeviceType::Ios) => "iPhone".to_string(),
                            Some(DeviceType::Any) | None => "iOS".to_string(),
                        },
                        expiration_date: None,
                    }
                }
                Err(err) => return Err(err),
            },
        };
        check_device_class(&device, device_type)?;
        Ok(device)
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
}
