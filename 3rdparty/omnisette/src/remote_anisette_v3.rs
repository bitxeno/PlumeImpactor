// Implementing the SideStore Anisette v3 protocol

use std::{
    collections::HashMap,
    fs,
    io::Cursor,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::adi_proxy::{AKD_USER_AGENT, LOOKUP_CLIENT_INFO};
use async_trait::async_trait;
use base64::engine::general_purpose;
use base64::Engine;
use chrono::{DateTime, SubsecRound, Utc};
use futures_util::{stream::StreamExt, SinkExt};
use log::{debug, warn};
use plist::{Data, Dictionary};
use rand::Rng;
use reqwest::{Client, ClientBuilder, RequestBuilder, Response};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt::Write;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use uuid::Uuid;

use crate::{
    anisette_headers_provider::AnisetteHeadersProvider, AnisetteError, APPLE_CLIENT_APP_NAME,
    APPLE_CLIENT_BUNDLE_ID, APPLE_SERIAL_NUMBER,
};

fn plist_to_string<T: serde::Serialize>(value: &T) -> Result<String, AnisetteError> {
    let buf = plist_to_buf(value)?;
    String::from_utf8(buf).map_err(|err| {
        AnisetteError::ProvisioningFailed(format!(
            "could not encode provisioning request as UTF-8: {err}"
        ))
    })
}

fn plist_to_buf<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, plist::Error> {
    let mut buf: Vec<u8> = Vec::new();
    let writer = Cursor::new(&mut buf);
    plist::to_writer_xml(writer, &value)?;
    Ok(buf)
}

fn bin_serialize<S>(x: &[u8], s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    s.serialize_bytes(x)
}

fn bin_serialize_opt<S>(x: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    x.clone().map(|i| Data::new(i)).serialize(s)
}

fn bin_deserialize_opt<'de, D>(d: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    let s: Option<Data> = Deserialize::deserialize(d)?;
    Ok(s.map(|i| i.into()))
}

fn bin_deserialize_16<'de, D>(d: D) -> Result<[u8; 16], D::Error>
where
    D: Deserializer<'de>,
{
    let s: Data = Deserialize::deserialize(d)?;
    let s: Vec<u8> = s.into();
    Ok(s.try_into().unwrap())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        write!(&mut s, "{:02x}", b).unwrap();
    }
    s
}
fn base64_encode(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

fn base64_decode(data: &str) -> Result<Vec<u8>, base64::DecodeError> {
    general_purpose::STANDARD.decode(data.trim())
}

#[derive(Deserialize)]
struct AnisetteClientInfo {
    client_info: String,
    user_agent: String,
}

/// The identity used when a state does not record one of its own.
///
/// Apple binds the developer session token (`xcode_gs_token`) to the
/// `X-Mme-Client-Info` that was used when the token was issued.  States
/// written before the identity was recorded have no value stored, so they
/// fall back to this one.  macOS is the default because it is the identity
/// the anisette servers advertise and the one most accounts were created
/// with; Windows and Pixel 7 are probed after it by the session layer.
pub const DEFAULT_CLIENT_INFO: &str =
    "<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
pub const DEFAULT_USER_AGENT: &str = "akd/1.0 CFNetwork/808.1.4";

/// Legacy replacement identity used when the anisette server advertises an
/// OS written as `macOS`. Keep this pair for existing account behavior.
///
/// Apple answers SRP init with HTTP 503 when `X-Mme-Client-Info` writes the
/// OS as `macOS`, and accepts `Mac OS X`.  mac-ani.jkcoxson.com started
/// advertising `<Mac15,7> <macOS;27.0;26A5378j>` in December 2026, so every
/// new login through it failed (bitxeno/atvloadly#340). This pair remains
/// unchanged for states outside the new-login path.
pub const MAC_OS_X_CLIENT_INFO: &str =
    "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
pub const MAC_OS_X_USER_AGENT: &str = "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0";

/// Identity currently accepted by Apple for brand-new GrandSlam login states.
/// Keep it separate from [`MAC_OS_X_CLIENT_INFO`] so changing the new-login
/// profile cannot change provisioning behavior for saved accounts.
pub const NEW_LOGIN_CLIENT_INFO: &str =
    "<MacBookPro17,1> <Mac OS X;26.2.2;25C56> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
pub const NEW_LOGIN_USER_AGENT: &str = MAC_OS_X_USER_AGENT;
pub const NEW_LOGIN_XCODE_VERSION: &str = "27.0 (27A5218g)";
pub const NEW_LOGIN_APP_INFO: &str = "com.apple.gs.xcode.auth";

/// Request-header profile assembled for an account with its own anisette
/// state. The identity pair itself is stored once in the state's
/// `client_info` / `user_agent` fields.
///
/// `xcode_version` and `app_info` are client software headers, not anisette
/// identity, so they intentionally follow the current defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestProfile {
    pub client_info: String,
    pub user_agent: String,
    pub xcode_version: String,
    pub app_info: String,
}

impl Default for RequestProfile {
    fn default() -> Self {
        RequestProfile {
            client_info: NEW_LOGIN_CLIENT_INFO.to_string(),
            user_agent: NEW_LOGIN_USER_AGENT.to_string(),
            xcode_version: NEW_LOGIN_XCODE_VERSION.to_string(),
            app_info: NEW_LOGIN_APP_INFO.to_string(),
        }
    }
}

/// True when `client_info` writes the OS as `macOS`, which Apple refuses at
/// login.  The OS is the second `<...>` component.
fn writes_os_as_macos(client_info: &str) -> bool {
    client_info
        .split('<')
        .nth(2)
        .is_some_and(|os| os.trim_start().starts_with("macOS;"))
}

/// Identity to provision a new state with, given the one the server
/// advertises.  Anything Apple accepts is used as it is.
fn provisioning_identity(info: AnisetteClientInfo) -> AnisetteClientInfo {
    if !writes_os_as_macos(&info.client_info) {
        return info;
    }
    warn!(
        "Anisette server advertises {}, which Apple refuses at login; using {} instead",
        info.client_info, MAC_OS_X_CLIENT_INFO
    );
    AnisetteClientInfo {
        client_info: MAC_OS_X_CLIENT_INFO.to_string(),
        user_agent: MAC_OS_X_USER_AGENT.to_string(),
    }
}

/// Whether a request keeps the identity the state recorded.
///
/// A refresh always does: the account's token is bound to it.  A login does
/// unless the recorded identity writes the OS as `macOS`.  Apple refuses such
/// a login, so no token can be bound to it, and keeping it would make every
/// login of the account fail the same way.
fn keeps_recorded_identity(state: &AnisetteState, login_mode: bool) -> bool {
    state.has_recorded_identity() && !(login_mode && writes_os_as_macos(state.identity().0))
}

/// Whether a login should use the fixed Mac OS X identity instead of adopting
/// the anisette server's advertised one.
///
/// A login opts in to provisioning the fixed identity unless its state has an
/// identity to keep, see [`keeps_recorded_identity`]. Accounts with their own
/// state file use the matching request-header profile separately, while legacy
/// shared/local states keep their old behavior.
fn uses_login_identity_override(
    state: &AnisetteState,
    login_mode: bool,
    account_scoped: bool,
) -> bool {
    login_mode && account_scoped && !keeps_recorded_identity(state, login_mode)
}

#[derive(Serialize, Deserialize)]
pub struct AnisetteState {
    #[serde(
        serialize_with = "bin_serialize",
        deserialize_with = "bin_deserialize_16"
    )]
    keychain_identifier: [u8; 16],
    #[serde(
        serialize_with = "bin_serialize_opt",
        deserialize_with = "bin_deserialize_opt",
        default
    )]
    adi_pb: Option<Vec<u8>>,
    /// Identity this `adi_pb` was provisioned with.  `None` for states written
    /// by older versions, which are treated as [`DEFAULT_CLIENT_INFO`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_info: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_agent: Option<String>,
    /// Email address associated with this per-account state.  Missing in older
    /// state files, which remain readable as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<String>,
}

impl Default for AnisetteState {
    fn default() -> Self {
        AnisetteState {
            keychain_identifier: rand::rng().random::<[u8; 16]>(),
            adi_pb: None,
            client_info: None,
            user_agent: None,
            email: None,
        }
    }
}

impl AnisetteState {
    pub fn new() -> AnisetteState {
        AnisetteState::default()
    }

    pub fn with_identifier(keychain_identifier: [u8; 16]) -> AnisetteState {
        AnisetteState {
            keychain_identifier,
            ..AnisetteState::default()
        }
    }

    pub fn is_provisioned(&self) -> bool {
        self.adi_pb.is_some()
    }

    /// Identity to use for Apple requests, falling back to the default one
    /// (macOS) for states that predate identity tracking.
    fn identity(&self) -> (&str, &str) {
        (
            self.client_info.as_deref().unwrap_or(DEFAULT_CLIENT_INFO),
            self.user_agent.as_deref().unwrap_or(DEFAULT_USER_AGENT),
        )
    }

    /// Record the identity that was used to provision `adi_pb`.
    pub fn set_identity(&mut self, client_info: String, user_agent: String) {
        self.client_info = Some(client_info);
        self.user_agent = Some(user_agent);
    }

    /// Associate this state with an account email.
    pub fn set_email(&mut self, email: String) {
        self.email = Some(email);
    }

    /// Header profile assembled from this state's recorded identity pair.
    pub fn request_profile(&self) -> RequestProfile {
        let (client_info, user_agent) = self.identity();
        RequestProfile {
            client_info: client_info.to_string(),
            user_agent: user_agent.to_string(),
            xcode_version: NEW_LOGIN_XCODE_VERSION.to_string(),
            app_info: NEW_LOGIN_APP_INFO.to_string(),
        }
    }

    /// True for states written by versions that did not track identity.
    pub fn has_recorded_identity(&self) -> bool {
        self.client_info.is_some()
    }

    #[doc(hidden)]
    pub fn identity_for_test(&self) -> (&str, &str) {
        self.identity()
    }

    #[doc(hidden)]
    pub fn device_id_for_test(&self) -> String {
        self.device_id()
    }

    #[doc(hidden)]
    pub fn set_adi_pb_for_test(&mut self, adi_pb: Vec<u8>) {
        self.adi_pb = Some(adi_pb);
    }

    fn md_lu(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.keychain_identifier);
        hasher.finalize().into()
    }

    fn device_id(&self) -> String {
        Uuid::from_bytes(self.keychain_identifier).to_string()
    }
}
pub struct AnisetteClient {
    client_info: AnisetteClientInfo,
    url: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ProvisionBodyData {
    header: Dictionary,
    request: Dictionary,
}

#[derive(Debug)]
pub struct AnisetteData {
    machine_id: String,
    one_time_password: String,
    routing_info: String,
    device_description: String,
    local_user_id: String,
    device_unique_identifier: String,
}

impl AnisetteData {
    pub fn get_headers(&self, serial: String) -> HashMap<String, String> {
        let dt: DateTime<Utc> = Utc::now().round_subsecs(0);

        HashMap::from_iter(
            [
                (
                    "X-Apple-I-Client-Time".to_string(),
                    dt.format("%+").to_string().replace("+00:00", "Z"),
                ),
                ("X-Apple-I-SRL-NO".to_string(), serial),
                ("X-Apple-I-TimeZone".to_string(), "UTC".to_string()),
                ("X-Apple-Locale".to_string(), "en_US".to_string()),
                ("X-Apple-I-MD-RINFO".to_string(), self.routing_info.clone()),
                ("X-Apple-I-MD-LU".to_string(), self.local_user_id.clone()),
                (
                    "X-Mme-Device-Id".to_string(),
                    self.device_unique_identifier.clone(),
                ),
                ("X-Apple-I-MD".to_string(), self.one_time_password.clone()),
                ("X-Apple-I-MD-M".to_string(), self.machine_id.clone()),
                (
                    "X-Mme-Client-Info".to_string(),
                    self.device_description.clone(),
                ),
            ]
            .into_iter(),
        )
    }
}

/// Wire format of a stored `adi_pb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdiFormat {
    /// `ADIB` bundle, produced by newer servers (adid_anisette).
    Adib,
    /// Pre-ADIB ADI blob (`00 00 00 01 ...`), produced by older servers.
    Legacy,
    /// Anything else (for example a server-specific JSON envelope); kept on
    /// the configured server because only that server knows how to read it.
    Unknown,
}

impl AdiFormat {
    pub fn of(adi_pb: &[u8]) -> AdiFormat {
        if adi_pb.starts_with(b"ADIB") {
            AdiFormat::Adib
        } else if adi_pb.starts_with(&[0, 0, 0, 1]) {
            AdiFormat::Legacy
        } else {
            AdiFormat::Unknown
        }
    }
}

/// How often a request is attempted before giving up.
const HTTP_ATTEMPTS: usize = 3;

/// Delay between attempts.  The anisette servers are occasionally fronted by
/// a proxy that answers 502 with an empty body, so a short retry is enough.
const HTTP_RETRY_DELAY: Duration = Duration::from_secs(3);

/// Per-connection timeout.  Without it an unreachable anisette server waits
/// for the OS TCP timeout (~75s on macOS) on every attempt.
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Decode a JSON body, turning an empty or malformed body into a readable
/// error instead of a bare "error decoding response body".
async fn decode_json<T: serde::de::DeserializeOwned>(
    response: Response,
    what: &str,
) -> Result<T, AnisetteError> {
    let status = response.status();
    let text = response.text().await?;
    if text.trim().is_empty() {
        return Err(AnisetteError::InvalidArgument(format!(
            "anisette server returned an empty body for {what} (HTTP {status}); \
             please try again later"
        )));
    }
    serde_json::from_str::<T>(&text).map_err(|err| {
        AnisetteError::InvalidArgument(format!(
            "anisette server returned an unexpected body for {what} (HTTP {status}); \
             please try again later: {err}"
        ))
    })
}

/// Send a request, retrying on transport errors and 5xx responses.
async fn send_with_retry(build: impl Fn() -> RequestBuilder) -> Result<Response, AnisetteError> {
    let mut last_error: Option<AnisetteError> = None;
    for attempt in 0..HTTP_ATTEMPTS {
        if attempt > 0 {
            warn!(
                "retrying anisette request (attempt {}/{}) in {}s",
                attempt + 1,
                HTTP_ATTEMPTS,
                HTTP_RETRY_DELAY.as_secs()
            );
            tokio::time::sleep(HTTP_RETRY_DELAY).await;
        }
        match build().send().await {
            Ok(response) if response.status().is_server_error() => {
                debug!(
                    "anisette server returned {} (attempt {}/{})",
                    response.status(),
                    attempt + 1,
                    HTTP_ATTEMPTS
                );
                last_error = Some(AnisetteError::InvalidArgument(format!(
                    "anisette server returned HTTP {}; please try again later",
                    response.status()
                )));
            }
            Ok(response) => return response.error_for_status().map_err(Into::into),
            Err(err) => {
                debug!(
                    "anisette request failed: {err} (attempt {}/{})",
                    attempt + 1,
                    HTTP_ATTEMPTS
                );
                last_error = Some(AnisetteError::InvalidArgument(format!(
                    "anisette request failed; please try again later: {err}"
                )));
            }
        }
    }
    Err(last_error.unwrap_or(AnisetteError::Misc))
}

fn make_reqwest() -> Result<Client, AnisetteError> {
    Ok(ClientBuilder::new()
        .http1_title_case_headers()
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .danger_accept_invalid_certs(true) // TODO: pin the apple certificate
        .build()?)
}

/// Normalize a user-supplied anisette server URL.
///
/// Trailing slashes are dropped so appending `/v3/...` cannot produce `//`,
/// and non-HTTP values are rejected here rather than failing mid-login.
fn normalize_base_url(raw: &str) -> Result<String, AnisetteError> {
    let url = raw.trim().trim_end_matches('/');
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(AnisetteError::InvalidArgument(format!(
            "anisette server URL must start with http:// or https://: {raw}"
        )));
    }
    if url.len() <= "https://".len() {
        return Err(AnisetteError::InvalidArgument(format!(
            "anisette server URL is missing a host: {raw}"
        )));
    }
    Ok(url.to_string())
}

/// Map an HTTP base URL to the WebSocket scheme used by the provisioning
/// socket.  A self-hosted server on plain HTTP has to become `ws://`, not
/// stay `http://`, or the handshake fails with an unsupported scheme.
fn websocket_base_url(base: &str) -> String {
    if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        base.to_string()
    }
}

/// Turn the `message` of a `/v3/get_headers` `GetHeadersError` into an error.
///
/// `-45061` (this server does not know the stored `adi_pb`) and `-80045`
/// (Apple rejects the identity the `adi_pb` was provisioned with) each get
/// their own variant and keep the server's raw message instead of collapsing
/// onto [`AnisetteError::AnisetteNotProvisioned`], which only describes a
/// state that has no local `adi_pb` at all.  Neither is recovered from
/// automatically: the stored state is left untouched and the error is
/// reported to the caller.
fn get_headers_error(message: String) -> AnisetteError {
    if message.contains("-45061") {
        AnisetteError::AnisetteServerRejected(message)
    } else if message.contains("-80045") {
        AnisetteError::AnisetteIdentityRejected(message)
    } else {
        AnisetteError::InvalidArgument(message)
    }
}

fn provisioning_failed(stage: &'static str, detail: impl Into<String>) -> AnisetteError {
    AnisetteError::ProvisioningFailed(format!("{stage}: {}", detail.into()))
}

fn parse_apple_dictionary(
    stage: &'static str,
    http_status: reqwest::StatusCode,
    body: &str,
) -> Result<Dictionary, AnisetteError> {
    let value = plist::Value::from_reader(Cursor::new(body.as_bytes())).map_err(|err| {
        provisioning_failed(
            stage,
            format!("HTTP {http_status}: response is not a valid property list: {err}"),
        )
    })?;
    match value {
        plist::Value::Dictionary(dictionary) => Ok(dictionary),
        _ => Err(provisioning_failed(
            stage,
            format!("HTTP {http_status}: response property list is not a dictionary"),
        )),
    }
}

/// Read a non-zero `ec`/`em` pair from an Apple status dictionary.
fn status_error(stage: &'static str, status: &Dictionary) -> Option<AnisetteError> {
    let Some(code_value) = status.get("ec") else {
        return None;
    };
    let Some(code) = code_value.as_signed_integer() else {
        return Some(provisioning_failed(
            stage,
            "Apple status field 'ec' is not an integer",
        ));
    };
    if code == 0 {
        return None;
    }
    let message = status
        .get("em")
        .and_then(plist::Value::as_string)
        .unwrap_or("Apple returned no error message");
    Some(AnisetteError::AppleProvisioningRejected {
        stage,
        code,
        message: message.to_string(),
    })
}

/// Turn an Apple `Status` refusal into an error carrying its code and message.
///
/// The status can be at the top level (for example a refused
/// `midFinishProvisioning`, which has no `Response` at all) or nested in a
/// `Response` dictionary.
fn check_apple_response(stage: &'static str, response: &Dictionary) -> Result<(), AnisetteError> {
    if let Some(status_value) = response.get("Status") {
        let status = status_value.as_dictionary().ok_or_else(|| {
            provisioning_failed(stage, "Apple response field 'Status' is not a dictionary")
        })?;
        if let Some(error) = status_error(stage, status) {
            return Err(error);
        }
    } else if let Some(error) = status_error(stage, response) {
        return Err(error);
    }

    if let Some(response_value) = response.get("Response") {
        let nested = response_value.as_dictionary().ok_or_else(|| {
            provisioning_failed(stage, "Apple response field 'Response' is not a dictionary")
        })?;
        if let Some(status_value) = nested.get("Status") {
            let status = status_value.as_dictionary().ok_or_else(|| {
                provisioning_failed(
                    stage,
                    "Apple response field 'Response.Status' is not a dictionary",
                )
            })?;
            if let Some(error) = status_error(stage, status) {
                return Err(error);
            }
        } else if let Some(error) = status_error(stage, nested) {
            return Err(error);
        }
    }
    Ok(())
}

fn dictionary_field<'a>(
    stage: &'static str,
    parent: &'a Dictionary,
    key: &str,
) -> Result<&'a Dictionary, AnisetteError> {
    match parent.get(key) {
        Some(plist::Value::Dictionary(dictionary)) => Ok(dictionary),
        Some(_) => Err(provisioning_failed(
            stage,
            format!("field '{key}' is not a dictionary"),
        )),
        None => Err(provisioning_failed(
            stage,
            format!("missing dictionary field '{key}'"),
        )),
    }
}

fn string_field<'a>(
    stage: &'static str,
    parent: &'a Dictionary,
    key: &str,
) -> Result<&'a str, AnisetteError> {
    match parent.get(key) {
        Some(plist::Value::String(value)) => Ok(value.as_str()),
        Some(_) => Err(provisioning_failed(
            stage,
            format!("field '{key}' is not a string"),
        )),
        None => Err(provisioning_failed(
            stage,
            format!("missing string field '{key}'"),
        )),
    }
}

/// Parse the `GsService2/lookup` response and return the two provisioning URLs.
fn parse_lookup_response(
    http_status: reqwest::StatusCode,
    body: &str,
) -> Result<(String, String), AnisetteError> {
    const STAGE: &str = "lookup";
    let response = parse_apple_dictionary(STAGE, http_status, body)?;
    check_apple_response(STAGE, &response)?;
    let urls = dictionary_field(STAGE, &response, "urls")?;
    let start = string_field(STAGE, urls, "midStartProvisioning")?.to_string();
    let finish = string_field(STAGE, urls, "midFinishProvisioning")?.to_string();
    Ok((start, finish))
}

/// Parse Apple's answer to the first provisioning request (`spim`).
fn parse_start_provisioning_response(
    http_status: reqwest::StatusCode,
    body: &str,
) -> Result<String, AnisetteError> {
    const STAGE: &str = "midStartProvisioning";
    let response = parse_apple_dictionary(STAGE, http_status, body)?;
    check_apple_response(STAGE, &response)?;
    let payload = dictionary_field(STAGE, &response, "Response")?;
    Ok(string_field(STAGE, payload, "spim")?.to_string())
}

/// Parse Apple's answer to the second provisioning request (`ptm` and `tk`).
///
/// A refusal can carry only a top-level `Status` and no `Response`; it is
/// returned as [`AnisetteError::AppleProvisioningRejected`] with Apple's `ec`
/// and `em` instead of panicking on the missing fields.
fn parse_finish_provisioning_response(
    http_status: reqwest::StatusCode,
    body: &str,
) -> Result<(String, String), AnisetteError> {
    const STAGE: &str = "midFinishProvisioning";
    let response = parse_apple_dictionary(STAGE, http_status, body)?;
    check_apple_response(STAGE, &response)?;
    let payload = dictionary_field(STAGE, &response, "Response")?;
    let ptm = string_field(STAGE, payload, "ptm")?.to_string();
    let tk = string_field(STAGE, payload, "tk")?.to_string();
    Ok((ptm, tk))
}

#[derive(Debug, Deserialize)]
#[serde(tag = "result")]
enum ProvisionMessage {
    GiveIdentifier,
    GiveStartProvisioningData,
    GiveEndProvisioningData {
        cpim: String,
    },
    ProvisioningSuccess {
        adi_pb: String,
    },
    Timeout,
    InvalidIdentifier,
    StartProvisioningError {
        #[serde(default)]
        message: Option<String>,
    },
    EndProvisioningError {
        #[serde(default)]
        message: Option<String>,
    },
    #[serde(other)]
    Unknown,
}

fn excerpt(text: &str) -> String {
    const MAX_CHARS: usize = 256;
    if text.chars().count() <= MAX_CHARS {
        text.to_string()
    } else {
        let mut short: String = text.chars().take(MAX_CHARS).collect();
        short.push_str("...");
        short
    }
}

fn parse_provision_message(text: &str) -> Result<ProvisionMessage, AnisetteError> {
    serde_json::from_str(text).map_err(|err| {
        provisioning_failed(
            "provisioning_session",
            format!(
                "unexpected message from anisette server: {err}; message: {}",
                excerpt(text)
            ),
        )
    })
}

impl AnisetteClient {
    pub async fn new(url: String) -> Result<AnisetteClient, AnisetteError> {
        // The URL is user configurable, so tolerate a trailing slash and
        // report a malformed value before the request is attempted.
        let url = normalize_base_url(&url)?;
        let path = format!("{url}/v3/client_info");
        let http_client = make_reqwest()?;
        let response = send_with_retry(|| http_client.get(&path)).await?;
        let client_info = decode_json::<AnisetteClientInfo>(response, "/v3/client_info").await?;
        Ok(AnisetteClient { client_info, url })
    }

    /// Identity advertised by the anisette server.  Only used when provisioning
    /// a fresh state; existing states keep the identity they were provisioned
    /// with so that tokens stay valid.
    pub fn server_identity(&self) -> (&str, &str) {
        (&self.client_info.client_info, &self.client_info.user_agent)
    }

    fn build_apple_request(
        &self,
        state: &AnisetteState,
        builder: RequestBuilder,
        client_info: &str,
        user_agent: &str,
        profile: Option<&RequestProfile>,
    ) -> RequestBuilder {
        let dt: DateTime<Utc> = Utc::now().round_subsecs(0);

        let builder = builder
            .header("X-Mme-Client-Info", client_info)
            .header("User-Agent", user_agent)
            .header("Content-Type", "text/x-xml-plist")
            .header("X-Apple-I-MD-LU", encode_hex(&state.md_lu()))
            .header("X-Mme-Device-Id", state.device_id())
            .header("X-Apple-I-Client-Time", dt.format("%+").to_string())
            .header("X-Apple-I-TimeZone", "UTC")
            .header("X-Apple-Locale", "en_US");

        if let Some(profile) = profile {
            builder
                .header("Accept", "text/x-xml-plist")
                .header("X-Apple-Client-App-Name", APPLE_CLIENT_APP_NAME)
                .header("X-Apple-I-Client-Bundle-Id", APPLE_CLIENT_BUNDLE_ID)
                .header("X-Xcode-Version", profile.xcode_version.as_str())
                .header("X-Apple-App-Info", profile.app_info.as_str())
                .header("X-Apple-I-SRL-NO", APPLE_SERIAL_NUMBER)
                .header("Connection", "close")
        } else {
            builder
        }
    }

    pub async fn get_headers(&self, state: &AnisetteState) -> Result<AnisetteData, AnisetteError> {
        let path = format!("{}/v3/get_headers", self.url);
        let http_client = make_reqwest()?;

        #[derive(Serialize)]
        struct GetHeadersBody {
            identifier: String,
            adi_pb: String,
        }
        let body = GetHeadersBody {
            identifier: base64_encode(&state.keychain_identifier),
            adi_pb: base64_encode(
                state
                    .adi_pb
                    .as_ref()
                    .ok_or(AnisetteError::AnisetteNotProvisioned)?,
            ),
        };

        #[derive(Deserialize)]
        #[serde(tag = "result")]
        enum AnisetteHeaders {
            GetHeadersError {
                message: String,
            },
            Headers {
                #[serde(rename = "X-Apple-I-MD-M")]
                machine_id: String,
                #[serde(rename = "X-Apple-I-MD")]
                one_time_password: String,
                #[serde(rename = "X-Apple-I-MD-RINFO")]
                routing_info: String,
            },
        }

        let response = send_with_retry(|| http_client.post(&path).json(&body)).await?;
        let headers = decode_json::<AnisetteHeaders>(response, "/v3/get_headers").await?;
        match headers {
            AnisetteHeaders::GetHeadersError { message } => {
                let error = get_headers_error(message);
                warn!("anisette server /v3/get_headers returned an error: {error}");
                Err(error)
            }
            AnisetteHeaders::Headers {
                machine_id,
                one_time_password,
                routing_info,
            } => Ok(AnisetteData {
                machine_id,
                one_time_password,
                routing_info,
                device_description: state.identity().0.to_string(),
                local_user_id: encode_hex(&state.md_lu()),
                device_unique_identifier: state.device_id(),
            }),
        }
    }

    /// Provision a new `adi_pb` using `client_info`/`user_agent`.
    ///
    /// The identity is baked into the resulting `adi_pb`, so callers must pass
    /// the identity the account's token was issued with.  A brand-new login
    /// uses the fixed new-login profile; other logins use the server identity
    /// and refreshing reuses the stored one.
    pub async fn provision(
        &self,
        state: &mut AnisetteState,
        client_info: &str,
        user_agent: &str,
        profile: Option<&RequestProfile>,
    ) -> Result<(), AnisetteError> {
        debug!("Provisioning Anisette");

        let http_client = make_reqwest()?;
        let resp = self
            .build_apple_request(
                &state,
                http_client.get("https://gsa.apple.com/grandslam/GsService2/lookup"),
                if profile.is_some() {
                    client_info
                } else {
                    LOOKUP_CLIENT_INFO
                },
                if profile.is_some() {
                    user_agent
                } else {
                    AKD_USER_AGENT
                },
                profile,
            )
            .send()
            .await?;
        let http_status = resp.status();
        let text = resp.text().await?;

        let (start_provisioning_url, end_provisioning_url) =
            parse_lookup_response(http_status, &text)?;
        debug!(
            "Got provisioning urls: {} and {}",
            start_provisioning_url, end_provisioning_url
        );

        let provision_ws_url = format!(
            "{}/v3/provisioning_session",
            websocket_base_url(&self.url)
        );
        let (mut connection, _) = tokio::time::timeout(
            HTTP_CONNECT_TIMEOUT,
            connect_async(&provision_ws_url),
        )
        .await
        .map_err(|_| {
            AnisetteError::InvalidArgument(format!(
                "anisette server connection timed out after {}s: {provision_ws_url}",
                HTTP_CONNECT_TIMEOUT.as_secs()
            ))
        })??;

        loop {
            let data = match connection.next().await {
                Some(Ok(data)) => data,
                Some(Err(err)) => return Err(AnisetteError::WsError(err)),
                None => {
                    return Err(provisioning_failed(
                        "provisioning_session",
                        "anisette server closed the connection before ProvisioningSuccess",
                    ));
                }
            };
            if data.is_close() {
                return Err(provisioning_failed(
                    "provisioning_session",
                    "anisette server closed the connection before ProvisioningSuccess",
                ));
            }
            if data.is_text() {
                let txt = data.to_text().map_err(|err| {
                    provisioning_failed(
                        "provisioning_session",
                        format!("anisette server sent an unreadable text message: {err}"),
                    )
                })?;
                let msg = parse_provision_message(txt)?;
                match msg {
                    ProvisionMessage::GiveIdentifier => {
                        #[derive(Serialize)]
                        struct Identifier {
                            identifier: String, // base64
                        }
                        let identifier = Identifier {
                            identifier: base64_encode(&state.keychain_identifier),
                        };
                        connection
                            .send(Message::Text(serde_json::to_string(&identifier)?.into()))
                            .await?;
                    }
                    ProvisionMessage::GiveStartProvisioningData => {
                        let http_client = make_reqwest()?;
                        let body_data = ProvisionBodyData {
                            header: Dictionary::new(),
                            request: Dictionary::new(),
                        };
                        let resp = self
                            .build_apple_request(
                                state,
                                http_client.post(&start_provisioning_url),
                                client_info,
                                user_agent,
                                profile,
                            )
                            .body(plist_to_string(&body_data)?)
                            .send()
                            .await?;
                        let http_status = resp.status();
                        let text = resp.text().await?;
                        let spim = parse_start_provisioning_response(http_status, &text)?;

                        debug!("GiveStartProvisioningData");
                        #[derive(Serialize)]
                        struct Spim {
                            spim: String, // base64
                        }
                        let spim = Spim { spim };
                        connection
                            .send(Message::Text(serde_json::to_string(&spim)?.into()))
                            .await?;
                    }
                    ProvisionMessage::GiveEndProvisioningData { cpim } => {
                        let http_client = make_reqwest()?;
                        let body_data = ProvisionBodyData {
                            header: Dictionary::new(),
                            request: Dictionary::from_iter([("cpim", cpim)].into_iter()),
                        };
                        let resp = self
                            .build_apple_request(
                                state,
                                http_client.post(&end_provisioning_url),
                                client_info,
                                user_agent,
                                profile,
                            )
                            .body(plist_to_string(&body_data)?)
                            .send()
                            .await?;
                        let http_status = resp.status();
                        let text = resp.text().await?;
                        let (ptm, tk) = parse_finish_provisioning_response(http_status, &text)?;

                        debug!("GiveEndProvisioningData");

                        #[derive(Serialize)]
                        struct EndProvisioning<'t> {
                            ptm: &'t str,
                            tk: &'t str,
                        }
                        let end_provisioning = EndProvisioning { ptm: &ptm, tk: &tk };
                        connection
                            .send(Message::Text(
                                serde_json::to_string(&end_provisioning)?.into(),
                            ))
                            .await?;
                    }
                    ProvisionMessage::ProvisioningSuccess { adi_pb } => {
                        debug!("ProvisioningSuccess");
                        let adi_pb = base64_decode(&adi_pb).map_err(|err| {
                            provisioning_failed(
                                "provisioning_session",
                                format!("anisette server returned invalid adi_pb: {err}"),
                            )
                        })?;
                        state.adi_pb = Some(adi_pb);
                        state.set_identity(client_info.to_string(), user_agent.to_string());
                        if let Err(err) = connection.close(None).await {
                            debug!("failed to close the provisioning socket cleanly: {err}");
                        }
                        break;
                    }
                    ProvisionMessage::Timeout => {
                        return Err(provisioning_failed(
                            "provisioning_session",
                            "anisette server timed out waiting for the next provisioning step",
                        ));
                    }
                    ProvisionMessage::InvalidIdentifier => {
                        return Err(provisioning_failed(
                            "provisioning_session",
                            "anisette server rejected the device identifier",
                        ));
                    }
                    ProvisionMessage::StartProvisioningError { message } => {
                        return Err(provisioning_failed(
                            "provisioning_session",
                            format!(
                                "anisette server could not start provisioning: {}",
                                message.as_deref().unwrap_or("no message provided by server")
                            ),
                        ));
                    }
                    ProvisionMessage::EndProvisioningError { message } => {
                        return Err(provisioning_failed(
                            "provisioning_session",
                            format!(
                                "anisette server could not finish provisioning: {}",
                                message.as_deref().unwrap_or("no message provided by server")
                            ),
                        ));
                    }
                    ProvisionMessage::Unknown => {
                        return Err(provisioning_failed(
                            "provisioning_session",
                            format!(
                                "anisette server sent an unrecognised message: {}",
                                excerpt(txt)
                            ),
                        ));
                    }
                }
            }
        }

        Ok(())
    }
}

/// State of a login while the account may still have a token, which only works
/// with the state it was issued to. See [`keep_login_state`].
pub const LOGIN_STATE_FILE: &str = "login.plist";

pub struct RemoteAnisetteProviderV3 {
    client_url: String,
    client: Option<AnisetteClient>,
    pub state: Option<AnisetteState>,
    configuration_path: PathBuf,
    serial: String,
    /// True when this provider is used for a login.  A login may adopt the
    /// server identity only for states that cannot be used as-is; an account
    /// that already has a working `adi_pb` keeps it.
    login_mode: bool,
    /// Data root holding legacy `state.plist` / `identifier` / `adi.pb`.
    legacy_root: Option<PathBuf>,
    /// Whether `configuration_path` is the account's own directory.  Legacy
    /// shared files must never be overwritten.
    account_scoped: bool,
    /// Fallback for pre-ADIB `adi_pb` data while the built-in default server
    /// is configured.  Custom servers are always used as configured.
    legacy_server_url: Option<String>,
    /// Email for the account-scoped state file, if available.
    account_email: Option<String>,
    /// True when state was loaded from or written to this account's own
    /// `state.plist`. Only such accounts use the new request-header profile;
    /// legacy shared/local states keep their old behavior.
    owns_state: bool,
}

impl RemoteAnisetteProviderV3 {
    pub fn new(
        url: String,
        configuration_path: PathBuf,
        serial: String,
    ) -> RemoteAnisetteProviderV3 {
        Self::with_mode(url, configuration_path, serial, false, None, None)
    }

    pub fn with_mode(
        url: String,
        configuration_path: PathBuf,
        serial: String,
        login_mode: bool,
        legacy_root: Option<PathBuf>,
        legacy_server_url: Option<String>,
    ) -> RemoteAnisetteProviderV3 {
        Self::with_account_email(
            url,
            configuration_path,
            serial,
            login_mode,
            legacy_root,
            legacy_server_url,
            None,
        )
    }

    pub fn with_account_email(
        url: String,
        configuration_path: PathBuf,
        serial: String,
        login_mode: bool,
        legacy_root: Option<PathBuf>,
        legacy_server_url: Option<String>,
        account_email: Option<String>,
    ) -> RemoteAnisetteProviderV3 {
        let account_scoped = configuration_path_is_account_dir(&configuration_path);
        RemoteAnisetteProviderV3 {
            client_url: url,
            client: None,
            state: None,
            configuration_path,
            serial,
            login_mode,
            // Scoped only when the state path is the per-account directory;
            // otherwise it is the legacy shared root and must stay read-only.
            account_scoped,
            legacy_root,
            legacy_server_url,
            account_email,
            owns_state: false,
        }
    }

    /// Load state for this account.
    ///
    /// Order: the account's own `state.plist`; the legacy shared `state.plist`
    /// (older versions kept a single global state); the legacy local layout
    /// (`identifier` + `adi.pb`).  Legacy files are read only and never
    /// rewritten, so downgrading keeps working.  A login first looks for the
    /// state of an earlier login that did not get as far as the account.
    fn load_state(&mut self) -> Result<(), AnisetteError> {
        self.owns_state = false;
        let own = self.configuration_path.join("state.plist");
        if self.login_mode && self.account_scoped {
            let login = self.configuration_path.join(LOGIN_STATE_FILE);
            if let Ok(state) = plist::from_file::<_, AnisetteState>(&login) {
                self.state = Some(state);
                self.owns_state = true;
                return Ok(());
            }
        }
        if let Ok(state) = plist::from_file::<_, AnisetteState>(&own) {
            self.state = Some(state);
            self.owns_state = true;
            return Ok(());
        }

        // A login starts a new device identity for this account.  Falling back
        // to the legacy shared state here would make the account inherit the
        // previous global identifier, which is not what "log in" means once
        // state is per account.
        if self.login_mode && self.account_scoped {
            self.state = Some(AnisetteState::new());
            return Ok(());
        }

        if let Some(root) = &self.legacy_root {
            let legacy_global = root.join("state.plist");
            if let Ok(state) = plist::from_file::<_, AnisetteState>(&legacy_global) {
                self.state = Some(state);
                return Ok(());
            }

            let legacy_identifier = root.join("identifier");
            let legacy_adi = root.join("adi.pb");
            if let (Ok(identifier), Ok(adi_pb)) = (
                std::fs::read(&legacy_identifier),
                std::fs::read(&legacy_adi),
            ) {
                if identifier.len() == 16 {
                    let mut keychain_identifier = [0u8; 16];
                    keychain_identifier.copy_from_slice(&identifier);
                    let mut state = AnisetteState::with_identifier(keychain_identifier);
                    state.adi_pb = Some(adi_pb);
                    self.state = Some(state);
                    return Ok(());
                }
            }
        }

        self.state = Some(AnisetteState::new());
        Ok(())
    }
}

#[async_trait]
impl AnisetteHeadersProvider for RemoteAnisetteProviderV3 {
    async fn get_anisette_headers(
        &mut self,
        _skip_provisioning: bool,
    ) -> Result<HashMap<String, String>, AnisetteError> {
        if self.state.is_none() {
            self.load_state()?;
        }

        // With the built-in default server, a stored pre-ADIB `adi_pb` goes
        // to the legacy fallback.  A custom server is always used as
        // configured, whatever format the stored state has.
        self.ensure_client().await?;

        let (needs_provision, identity, profile) = {
            let state = self.state.as_ref().unwrap();
            let has_adi = state.is_provisioned();
            let keep_identity = keeps_recorded_identity(state, self.login_mode);
            let use_login_override =
                uses_login_identity_override(state, self.login_mode, self.account_scoped);
            // Any account with its own state uses the new request profile.
            // Its identity stays the recorded pair; only a login that cannot
            // keep it picks up the current default pair.
            let profile = if use_login_override {
                Some(RequestProfile::default())
            } else if self.owns_state {
                Some(state.request_profile())
            } else {
                None
            };

            // An account that already has a working `adi_pb` keeps it, on
            // login as well as on refresh.  Provisioning happens only when
            // there is no adi yet, or when a login has to adopt the server
            // identity (no recorded identity, or one that writes macOS).
            let needs_provision = !has_adi || (self.login_mode && !keep_identity);

            let identity = if let Some(profile) = &profile {
                (profile.client_info.clone(), profile.user_agent.clone())
            } else if keep_identity {
                let (ci, ua) = state.identity();
                (ci.to_string(), ua.to_string())
            } else {
                // A shared/legacy state being provisioned still adopts the
                // identity advertised by this server. Only rewrite it here,
                // when it is actually selected for provisioning; refreshing
                // an existing state must not emit this warning.
                let (ci, ua) = self.client.as_ref().unwrap().server_identity();
                let identity = provisioning_identity(AnisetteClientInfo {
                    client_info: ci.to_string(),
                    user_agent: ua.to_string(),
                });
                (identity.client_info, identity.user_agent)
            };
            (needs_provision, identity, profile)
        };

        if needs_provision {
            let client = self.client.as_ref().unwrap();
            let state = self.state.as_mut().unwrap();
            client
                .provision(state, &identity.0, &identity.1, profile.as_ref())
                .await?;
            self.persist_state()?;
        }

        // A server rejection such as -45061 is returned to the caller as-is.
        // The stored state is not reset automatically; resetting it is an
        // explicit `plumesign anisette reset` action.
        let data = self.get_headers_from_state().await?;
        Ok(data.get_headers(self.serial.clone()))
    }

    fn request_profile(&self) -> Option<RequestProfile> {
        if !self.owns_state {
            return None;
        }
        let state = self.state.as_ref()?;
        Some(state.request_profile())
    }
}

impl RemoteAnisetteProviderV3 {
    /// Make sure a client for the server appropriate to the loaded state
    /// exists.  A custom server is always used; only states on the built-in
    /// default server can fall back to the legacy server for a pre-ADIB
    /// `adi_pb`.
    async fn ensure_client(&mut self) -> Result<(), AnisetteError> {
        if self.client.is_none() {
            let url = self.effective_server_url();
            self.client = Some(AnisetteClient::new(url).await?);
        }
        Ok(())
    }

    /// Server to talk to for the state currently loaded.
    ///
    /// An explicitly configured custom server is always honoured, whatever
    /// format the stored `adi_pb` has: only that server knows which states it
    /// issued or can consume.  The legacy fallback exists solely for states
    /// provisioned against the built-in default server, which no longer
    /// accepts pre-ADIB blobs.
    fn effective_server_url(&self) -> String {
        if self.uses_default_server() {
            let legacy_adi = self
                .state
                .as_ref()
                .and_then(|s| s.adi_pb.as_deref())
                .map(|adi| AdiFormat::of(adi) == AdiFormat::Legacy)
                .unwrap_or(false);
            if legacy_adi {
                if let Some(url) = &self.legacy_server_url {
                    return url.clone();
                }
            }
        }
        self.client_url.clone()
    }

    /// Whether the configured server is the built-in default.  Anything else
    /// is a custom server and must be used unconditionally.
    fn uses_default_server(&self) -> bool {
        self.client_url.trim().trim_end_matches('/') == crate::DEFAULT_ANISETTE_URL_V3
    }

    async fn get_headers_from_state(&self) -> Result<AnisetteData, AnisetteError> {
        let client = self.client.as_ref().unwrap();
        let state = self.state.as_ref().unwrap();
        client.get_headers(state).await
    }

    fn persist_state(&mut self) -> Result<(), AnisetteError> {
        if !self.account_scoped {
            // Legacy shared location: read only, so older versions and
            // accounts that have not logged in again keep working.
            return Ok(());
        }
        fs::create_dir_all(&self.configuration_path)?;
        if let Some(state) = &mut self.state {
            if let Some(email) = &self.account_email {
                // The selected account is authoritative: update stale or
                // missing email metadata when an old state is reused.
                state.email = Some(email.clone());
            }
            let own = self.configuration_path.join("state.plist");
            let login = self.configuration_path.join(LOGIN_STATE_FILE);
            let has_legacy_state = self.legacy_root.as_ref().is_some_and(|root| {
                root.join("state.plist").exists() || root.join("adi.pb").exists()
            });
            let separate =
                self.login_mode && (own.exists() || login.exists() || has_legacy_state);
            plist::to_file_xml(if separate { login } else { own }, state)?;
            self.owns_state = true;
        }
        Ok(())
    }
}

/// Replace the state in `state_dir` with that of the login whose token was
/// just saved.
pub fn keep_login_state(state_dir: &Path) -> std::io::Result<()> {
    match fs::rename(state_dir.join(LOGIN_STATE_FILE), state_dir.join("state.plist")) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Write a brand-new state to `path`: fresh random `keychain_identifier` and
/// no `adi_pb`.
///
/// This is "reset anisette data" in the destructive sense: the next use
/// provisions as a different device.  Writing the file (rather than deleting
/// it) also stops the loader from falling back to the legacy shared state,
/// which would otherwise resurrect the old identity.
pub fn reset_state_file(path: &PathBuf) -> Result<(), AnisetteError> {
    reset_state_file_with_email(path, None)
}

/// Reset an account's state while preserving its email in the new plist.
pub fn reset_state_file_for_account(path: &PathBuf, email: &str) -> Result<(), AnisetteError> {
    reset_state_file_with_email(path, Some(email))
}

fn reset_state_file_with_email(path: &PathBuf, email: Option<&str>) -> Result<(), AnisetteError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        match fs::remove_file(parent.join(LOGIN_STATE_FILE)) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err.into()),
            _ => {}
        }
    }
    let mut state = AnisetteState::new();
    if let Some(email) = email {
        state.set_email(email.to_owned());
    }
    plist::to_file_xml(path, &state)?;
    Ok(())
}

/// True when the path looks like `<root>/anisette/<account>`.
fn configuration_path_is_account_dir(path: &PathBuf) -> bool {
    path.parent()
        .and_then(|p| p.file_name())
        .map(|name| name == crate::ANISETTE_ACCOUNT_DIR)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use crate::anisette_headers_provider::AnisetteHeadersProvider;
    use crate::remote_anisette_v3::RemoteAnisetteProviderV3;
    use crate::{AnisetteError, DEFAULT_ANISETTE_URL_V3};
    use log::info;
    use uuid::Uuid;

    #[test]
    fn server_url_is_normalized() {
        assert_eq!(
            super::normalize_base_url(" https://mac-ani.jkcoxson.com/ ").unwrap(),
            "https://mac-ani.jkcoxson.com"
        );
        assert_eq!(
            super::normalize_base_url("http://192.168.1.10:6969").unwrap(),
            "http://192.168.1.10:6969"
        );
        assert!(super::normalize_base_url("mac-ani.jkcoxson.com").is_err());
        assert!(super::normalize_base_url("https://").is_err());
    }

    #[test]
    fn websocket_scheme_follows_http_scheme() {
        assert_eq!(
            super::websocket_base_url("https://mac-ani.jkcoxson.com"),
            "wss://mac-ani.jkcoxson.com"
        );
        assert_eq!(
            super::websocket_base_url("http://192.168.1.10:6969"),
            "ws://192.168.1.10:6969"
        );
    }

    #[test]
    fn state_without_identity_uses_macos_default() {
        let state = super::AnisetteState::new();
        assert!(!state.has_recorded_identity());
        assert_eq!(state.identity().0, super::DEFAULT_CLIENT_INFO);
        assert_eq!(state.identity().1, super::DEFAULT_USER_AGENT);
        assert!(state.identity().0.contains("<MacBookPro13,2>"));
        assert!(state.identity().0.contains("<macOS;"));
    }

    #[test]
    fn recorded_identity_is_kept() {
        let mut state = super::AnisetteState::new();
        state.set_identity("<PC> <Windows;6.2(0,0);9200> <x>".into(), "ua".into());
        assert!(state.has_recorded_identity());
        assert_eq!(state.identity().0, "<PC> <Windows;6.2(0,0);9200> <x>");
        assert_eq!(state.identity().1, "ua");
    }

    /// mac-ani.jkcoxson.com's identity since December 2026 (atvloadly#340).
    const JKCOXSON_CLIENT_INFO: &str =
        "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
    /// new.ani.sidestore.io's and ani3.stikstore.app's identity.
    const SIDESTORE_CLIENT_INFO: &str =
        "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";

    #[test]
    fn os_is_read_from_its_own_component() {
        assert!(super::writes_os_as_macos(JKCOXSON_CLIENT_INFO));
        assert!(super::writes_os_as_macos(super::DEFAULT_CLIENT_INFO));
        assert!(!super::writes_os_as_macos(SIDESTORE_CLIENT_INFO));
        assert!(!super::writes_os_as_macos(super::MAC_OS_X_CLIENT_INFO));
        assert!(!super::writes_os_as_macos(
            "<PC> <Windows;6.2(0,0);9200> <x>"
        ));
        assert!(!super::writes_os_as_macos("<macOS;1;2> <Mac OS X;1;2> <x>"));
        assert!(!super::writes_os_as_macos(""));
    }

    #[test]
    fn macos_server_identity_is_swapped_for_mac_os_x() {
        let identity = super::provisioning_identity(super::AnisetteClientInfo {
            client_info: JKCOXSON_CLIENT_INFO.into(),
            user_agent: "akd/1.0 CFNetwork/808.1.4".into(),
        });
        assert_eq!(identity.client_info, super::MAC_OS_X_CLIENT_INFO);
        assert_eq!(identity.user_agent, super::MAC_OS_X_USER_AGENT);
    }

    #[test]
    fn mac_os_x_server_identity_is_kept() {
        let identity = super::provisioning_identity(super::AnisetteClientInfo {
            client_info: SIDESTORE_CLIENT_INFO.into(),
            user_agent: "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0".into(),
        });
        assert_eq!(identity.client_info, SIDESTORE_CLIENT_INFO);
        assert_eq!(
            identity.user_agent,
            "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"
        );
    }

    #[tokio::test]
    async fn client_info_fetch_keeps_raw_server_identity() -> Result<(), AnisetteError> {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let body = format!(
            r#"{{"client_info":"{JKCOXSON_CLIENT_INFO}","user_agent":"akd/1.0 CFNetwork/808.1.4"}}"#
        );
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client info request");
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .expect("write client info response");
        });

        let client = super::AnisetteClient::new(format!("http://{address}")).await?;
        assert_eq!(
            client.server_identity(),
            (JKCOXSON_CLIENT_INFO, "akd/1.0 CFNetwork/808.1.4")
        );
        handle.join().expect("mock server stopped cleanly");
        Ok(())
    }

    /// A state provisioned through the server before the swap recorded the
    /// refused identity.  A login has to provision past it; a refresh keeps
    /// whatever the account's token was issued with.
    #[test]
    fn login_drops_a_recorded_macos_identity() {
        let mut state = super::AnisetteState::new();
        state.set_identity(
            JKCOXSON_CLIENT_INFO.into(),
            "akd/1.0 CFNetwork/808.1.4".into(),
        );
        assert!(!super::keeps_recorded_identity(&state, true));
        assert!(super::keeps_recorded_identity(&state, false));
    }

    #[test]
    fn login_keeps_a_recorded_mac_os_x_identity() {
        let mut state = super::AnisetteState::new();
        state.set_identity(SIDESTORE_CLIENT_INFO.into(), "ua".into());
        assert!(super::keeps_recorded_identity(&state, true));
        assert!(super::keeps_recorded_identity(&state, false));
    }

    /// A state from before identities were recorded has nothing to keep; it
    /// still falls back to the macOS default on refresh, as before.
    #[test]
    fn legacy_state_has_no_identity_to_keep() {
        let state = super::AnisetteState::new();
        assert!(!super::keeps_recorded_identity(&state, true));
        assert!(!super::keeps_recorded_identity(&state, false));
        assert_eq!(state.identity().0, super::DEFAULT_CLIENT_INFO);
    }

    #[test]
    fn fixed_identity_is_only_selected_for_a_login_without_one_to_keep() {
        let fresh = super::AnisetteState::new();
        assert!(super::uses_login_identity_override(&fresh, true, true));
        assert!(!super::uses_login_identity_override(&fresh, false, true));
        assert!(!super::uses_login_identity_override(&fresh, true, false));

        let mut recorded_android = super::AnisetteState::new();
        recorded_android.set_identity(
            crate::adi_proxy::LEGACY_CLIENT_INFO_HEADER.into(),
            "legacy-android-agent".into(),
        );
        recorded_android.set_adi_pb_for_test(vec![1, 2, 3]);
        assert!(!super::uses_login_identity_override(
            &recorded_android,
            true,
            true
        ));

        let mut existing_mac = super::AnisetteState::new();
        existing_mac.set_identity(
            super::MAC_OS_X_CLIENT_INFO.into(),
            super::MAC_OS_X_USER_AGENT.into(),
        );
        existing_mac.set_adi_pb_for_test(vec![1, 2, 3]);
        assert!(!super::uses_login_identity_override(&existing_mac, true, true));
    }

    #[test]
    fn fixed_identity_replaces_one_apple_refuses_at_login() {
        let mut macos = super::AnisetteState::new();
        macos.set_identity(JKCOXSON_CLIENT_INFO.into(), "ua".into());
        macos.set_adi_pb_for_test(vec![1, 2, 3]);
        assert!(super::uses_login_identity_override(&macos, true, true));
        assert!(!super::uses_login_identity_override(&macos, false, true));
        assert!(!super::uses_login_identity_override(&macos, true, false));

        // From before identities were recorded.
        let mut unrecorded = super::AnisetteState::new();
        unrecorded.set_adi_pb_for_test(vec![1, 2, 3]);
        assert!(super::uses_login_identity_override(&unrecorded, true, true));
        assert!(!super::uses_login_identity_override(&unrecorded, false, true));
    }

    #[test]
    fn own_state_uses_recorded_identity_in_new_profile_after_reload() -> Result<(), AnisetteError> {
        let root = std::env::temp_dir().join(format!("omnisette-{}", Uuid::new_v4()));
        let account_dir = root.join("anisette").join("account-hash");
        std::fs::create_dir_all(&account_dir)?;

        let old_client_info =
            "<MacBookPro17,1> <Mac OS X;25.1.1;24A000> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
        let mut state = super::AnisetteState::new();
        state.set_identity(old_client_info.to_string(), "old-paired-agent".to_string());
        state.set_adi_pb_for_test(vec![1, 2, 3]);
        let state_path = account_dir.join("state.plist");
        plist::to_file_xml(&state_path, &state)?;
        let original = std::fs::read(&state_path)?;

        for login_mode in [false, true] {
            let mut provider = RemoteAnisetteProviderV3::with_account_email(
                DEFAULT_ANISETTE_URL_V3.to_string(),
                account_dir.clone(),
                "0".to_string(),
                login_mode,
                Some(root.clone()),
                None,
                Some("user@example.com".to_string()),
            );
            provider.load_state()?;
            let profile = provider.request_profile().expect("profile persisted");
            assert_eq!(profile.client_info, old_client_info);
            assert_eq!(profile.user_agent, "old-paired-agent");
            assert_eq!(profile.xcode_version, super::NEW_LOGIN_XCODE_VERSION);
            assert_eq!(profile.app_info, super::NEW_LOGIN_APP_INFO);
        }

        assert_eq!(std::fs::read(&state_path)?, original);
        let saved: super::AnisetteState = plist::from_file(&state_path)?;
        let plist = plist::to_value(&saved)?;
        let dict = plist.as_dictionary().expect("state is a dictionary");
        assert!(!dict.contains_key("new_login_profile"));
        assert!(!dict.contains_key("request_profile"));

        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn own_state_without_recorded_identity_uses_identity_fallback() -> Result<(), AnisetteError> {
        let root = std::env::temp_dir().join(format!("omnisette-{}", Uuid::new_v4()));
        let account_dir = root.join("anisette").join("account-hash");
        std::fs::create_dir_all(&account_dir)?;

        let mut state = super::AnisetteState::new();
        state.set_adi_pb_for_test(vec![1, 2, 3]);
        plist::to_file_xml(account_dir.join("state.plist"), &state)?;

        let mut provider = RemoteAnisetteProviderV3::with_account_email(
            DEFAULT_ANISETTE_URL_V3.to_string(),
            account_dir,
            "0".to_string(),
            false,
            Some(root.clone()),
            None,
            None,
        );
        provider.load_state()?;
        let profile = provider.request_profile().expect("own state profile");
        assert_eq!(profile.client_info, super::DEFAULT_CLIENT_INFO);
        assert_eq!(profile.user_agent, super::DEFAULT_USER_AGENT);

        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn legacy_shared_state_without_own_state_keeps_old_identity() -> Result<(), AnisetteError> {
        let root = std::env::temp_dir().join(format!("omnisette-{}", Uuid::new_v4()));
        let account_dir = root.join("anisette").join("account-hash");
        std::fs::create_dir_all(&account_dir)?;

        // The account directory exists but has no state of its own: the
        // provider still falls back to the legacy shared `state.plist`.
        let mut shared = super::AnisetteState::new();
        shared.set_identity(
            super::MAC_OS_X_CLIENT_INFO.to_string(),
            super::MAC_OS_X_USER_AGENT.to_string(),
        );
        shared.set_adi_pb_for_test(vec![1, 2, 3]);
        plist::to_file_xml(root.join("state.plist"), &shared)?;

        let mut provider = RemoteAnisetteProviderV3::with_account_email(
            DEFAULT_ANISETTE_URL_V3.to_string(),
            account_dir,
            "0".to_string(),
            false,
            Some(root.clone()),
            None,
            None,
        );
        provider.load_state()?;
        assert_eq!(provider.request_profile(), None);

        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn xcode_provisioning_headers_are_limited_to_new_login_identity() {
        let client = super::AnisetteClient {
            client_info: super::AnisetteClientInfo {
                client_info: super::NEW_LOGIN_CLIENT_INFO.into(),
                user_agent: super::NEW_LOGIN_USER_AGENT.into(),
            },
            url: "https://ani.example.test".into(),
        };
        let state = super::AnisetteState::new();
        let http = reqwest::Client::new();

        let profile = super::RequestProfile::default();
        let request = client
            .build_apple_request(
                &state,
                http.get("https://gsa.apple.com/grandslam/GsService2/lookup"),
                super::NEW_LOGIN_CLIENT_INFO,
                super::NEW_LOGIN_USER_AGENT,
                Some(&profile),
            )
            .build()
            .unwrap();
        let headers = request.headers();
        assert_eq!(
            headers.get("x-apple-client-app-name").unwrap(),
            crate::APPLE_CLIENT_APP_NAME
        );
        assert_eq!(
            headers.get("x-apple-i-client-bundle-id").unwrap(),
            crate::APPLE_CLIENT_BUNDLE_ID
        );
        assert_eq!(
            headers.get("x-apple-i-srl-no").unwrap(),
            crate::APPLE_SERIAL_NUMBER
        );
        assert_eq!(
            headers.get("x-xcode-version").unwrap(),
            profile.xcode_version.as_str()
        );

        let legacy_request = client
            .build_apple_request(
                &state,
                http.get("https://gsa.apple.com/grandslam/GsService2/lookup"),
                super::LOOKUP_CLIENT_INFO,
                super::AKD_USER_AGENT,
                None,
            )
            .build()
            .unwrap();
        assert!(legacy_request
            .headers()
            .get("x-apple-client-app-name")
            .is_none());
        assert!(legacy_request.headers().get("x-apple-i-srl-no").is_none());
    }

    #[test]
    fn old_state_without_email_remains_readable() {
        let mut state = super::AnisetteState::new();
        state.set_identity("client".into(), "agent".into());
        let mut plist = plist::to_value(&state).unwrap();
        plist.as_dictionary_mut().unwrap().remove("email");

        let old_state: super::AnisetteState = plist::from_value(&plist).unwrap();
        assert_eq!(old_state.email, None);
        assert_eq!(old_state.identity(), ("client", "agent"));
    }

    #[test]
    fn state_email_round_trips_through_plist() {
        let mut state = super::AnisetteState::new();
        state.set_email("user@example.com".into());

        let plist = plist::to_value(&state).unwrap();
        let restored: super::AnisetteState = plist::from_value(&plist).unwrap();
        assert_eq!(restored.email.as_deref(), Some("user@example.com"));
    }

    #[test]
    fn account_state_persistence_records_email() -> Result<(), AnisetteError> {
        let dir = std::env::temp_dir().join(format!("omnisette-{}", Uuid::new_v4()));
        let account_dir = dir.join("anisette").join("account-hash");
        let email = "user@example.com".to_string();
        let mut provider = RemoteAnisetteProviderV3::with_account_email(
            DEFAULT_ANISETTE_URL_V3.to_string(),
            account_dir.clone(),
            "0".into(),
            false,
            Some(dir.clone()),
            None,
            Some(email.clone()),
        );
        provider.state = Some(super::AnisetteState::new());
        provider.persist_state()?;

        let saved: super::AnisetteState = plist::from_file(account_dir.join("state.plist"))?;
        assert_eq!(saved.email.as_deref(), Some(email.as_str()));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn resetting_account_state_preserves_email() -> Result<(), AnisetteError> {
        let dir = std::env::temp_dir().join(format!("omnisette-{}", Uuid::new_v4()));
        let path = dir.join("state.plist");
        let email = "reset@example.com";

        super::reset_state_file_for_account(&path, email)?;
        let state: super::AnisetteState = plist::from_file(&path)?;
        assert_eq!(state.email.as_deref(), Some(email));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn get_headers_error_keeps_45061_server_message() {
        let message = "not provisioned for this server (-45061); \
                       reprovision required: adi_pb is not modern-profile state";
        let err = super::get_headers_error(message.to_string());

        match &err {
            AnisetteError::AnisetteServerRejected(raw) => assert_eq!(raw, message),
            other => panic!("expected AnisetteServerRejected, got {other:?}"),
        }
        let shown = err.to_string();
        assert!(shown.contains("server rejected the stored anisette data"));
        assert!(shown.contains("Please reset anisette data and log in again"));
        assert!(shown.contains("-45061"));
        assert!(shown.contains("not modern-profile state"));
        assert!(!shown.contains("Anisette not provisioned!"));
    }

    #[test]
    fn get_headers_error_keeps_80045_server_message() {
        let message = "identity rejected while generating headers (-80045): upstream detail";
        let err = super::get_headers_error(message.to_string());

        match &err {
            AnisetteError::AnisetteIdentityRejected(raw) => assert_eq!(raw, message),
            other => panic!("expected AnisetteIdentityRejected, got {other:?}"),
        }
        let shown = err.to_string();
        assert!(shown.contains("identity rejected by Apple"));
        assert!(shown.contains("-80045"));
        assert!(shown.contains("upstream detail"));
        assert!(!shown.contains("Anisette not provisioned!"));
    }

    #[test]
    fn rejected_server_and_identity_errors_keep_their_own_variants() {
        assert!(matches!(
            super::get_headers_error("not provisioned (-45061)".to_string()),
            AnisetteError::AnisetteServerRejected(_)
        ));
        assert!(matches!(
            super::get_headers_error("identity rejected (-80045)".to_string()),
            AnisetteError::AnisetteIdentityRejected(_)
        ));
    }

    #[test]
    fn other_get_headers_errors_are_not_reported_as_not_provisioned() {
        let err = super::get_headers_error("some other server failure".to_string());
        match &err {
            AnisetteError::InvalidArgument(raw) => assert_eq!(raw, "some other server failure"),
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
        assert_eq!(err.to_string(), "Invalid argument some other server failure");
    }

    #[test]
    fn missing_local_adi_is_still_not_provisioned() {
        // The generic error is now reserved for a state without a local adi_pb,
        // not for an adi_pb the server or Apple explicitly rejected.
        assert_eq!(
            AnisetteError::AnisetteNotProvisioned.to_string(),
            "Anisette not provisioned!"
        );
        assert!(!matches!(
            super::get_headers_error("-45061".to_string()),
            AnisetteError::AnisetteNotProvisioned
        ));
        assert!(!matches!(
            super::get_headers_error("-80045".to_string()),
            AnisetteError::AnisetteNotProvisioned
        ));
    }

    /// Minimal HTTP server for the two endpoints a refresh with an existing
    /// state calls: `/v3/client_info` and `/v3/get_headers`.  It answers
    /// `-45061` to the latter and records the request lines it received.
    fn spawn_rejecting_anisette_server() -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::{Arc, Mutex};

        const EXPECTED_REQUESTS: usize = 2;

        fn read_request(stream: &mut TcpStream) -> String {
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let read = stream.read(&mut chunk).expect("read request");
                assert!(read > 0, "client closed before sending request headers");
                buffer.extend_from_slice(&chunk[..read]);
                let Some(header_end) = buffer.windows(4).position(|window| window == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().expect("content length"))
                    })
                    .unwrap_or(0);
                let total = header_end + 4 + content_length;
                while buffer.len() < total {
                    let read = stream.read(&mut chunk).expect("read request body");
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                }
                return headers;
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock anisette server");
        let address = listener.local_addr().expect("mock server address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let handle = std::thread::spawn(move || {
            for _ in 0..EXPECTED_REQUESTS {
                let (mut stream, _) = listener.accept().expect("accept request");
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .ok();
                let headers = read_request(&mut stream);
                let request_line = headers.lines().next().unwrap_or_default().to_string();
                recorded.lock().unwrap().push(request_line.clone());
                let body = if request_line.starts_with("GET /v3/client_info ") {
                    r#"{"client_info":"<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>","user_agent":"akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0"}"#
                } else if request_line.starts_with("POST /v3/get_headers ") {
                    r#"{"result":"GetHeadersError","message":"not provisioned for this server (-45061); reprovision required: adi_pb is not modern-profile state"}"#
                } else {
                    r#"{"result":"Unexpected"}"#
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream
                    .write_all(response.as_bytes())
                    .expect("write response");
                stream.flush().ok();
            }
        });
        (format!("http://{address}"), requests, handle)
    }

    #[tokio::test]
    async fn server_rejection_is_reported_without_resetting_stored_state(
    ) -> Result<(), AnisetteError> {
        let (url, requests, server) = spawn_rejecting_anisette_server();
        let root = std::env::temp_dir().join(format!("omnisette-{}", Uuid::new_v4()));
        let account_dir = root.join("anisette").join("account-hash");
        std::fs::create_dir_all(&account_dir)?;

        let mut stored = super::AnisetteState::with_identifier([7u8; 16]);
        stored.set_identity(
            super::MAC_OS_X_CLIENT_INFO.to_string(),
            super::MAC_OS_X_USER_AGENT.to_string(),
        );
        stored.set_adi_pb_for_test(vec![1, 2, 3, 4]);
        stored.set_email("user@example.com".into());
        let state_path = account_dir.join("state.plist");
        plist::to_file_xml(&state_path, &stored)?;
        let original_file = std::fs::read(&state_path)?;
        let original_device = stored.device_id_for_test();

        let mut provider = RemoteAnisetteProviderV3::with_account_email(
            url,
            account_dir.clone(),
            "0".to_string(),
            false,
            Some(root.clone()),
            None,
            Some("user@example.com".to_string()),
        );

        let error = provider
            .get_anisette_headers(false)
            .await
            .expect_err("-45061 must be reported to the caller");
        match &error {
            AnisetteError::AnisetteServerRejected(raw) => {
                assert!(raw.contains("-45061"));
                assert!(raw.contains("not modern-profile state"));
            }
            other => panic!("expected AnisetteServerRejected, got {other:?}"),
        }
        assert!(error.to_string().contains("-45061"));

        let state = provider.state.as_ref().expect("state loaded");
        assert_eq!(state.device_id_for_test(), original_device);
        assert_eq!(
            state.identity_for_test(),
            (super::MAC_OS_X_CLIENT_INFO, super::MAC_OS_X_USER_AGENT)
        );
        assert_eq!(state.adi_pb.as_deref(), Some(&[1u8, 2, 3, 4][..]));
        assert_eq!(state.email.as_deref(), Some("user@example.com"));
        assert_eq!(std::fs::read(&state_path)?, original_file);

        server.join().expect("mock server stopped cleanly");
        assert_eq!(
            *requests.lock().unwrap(),
            vec![
                "GET /v3/client_info HTTP/1.1".to_string(),
                "POST /v3/get_headers HTTP/1.1".to_string(),
            ]
        );

        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn json_adi_envelope_stays_on_the_configured_server() {
        let configured = "http://192.168.1.1:6969".to_string();
        let mut provider = RemoteAnisetteProviderV3::with_mode(
            configured.clone(),
            std::env::temp_dir()
                .join("omnisette-test")
                .join("anisette")
                .join("account"),
            "0".to_string(),
            false,
            None,
            Some(crate::LEGACY_ANISETTE_URL_V3.to_string()),
        );
        let mut state = super::AnisetteState::new();
        state.set_adi_pb_for_test(br#"{"provider":"macos-adid","version":1}"#.to_vec());
        provider.state = Some(state);

        assert_eq!(provider.effective_server_url(), configured);
    }

    #[test]
    fn legacy_adi_blob_on_default_server_routes_to_the_legacy_server() {
        let mut provider = RemoteAnisetteProviderV3::with_mode(
            DEFAULT_ANISETTE_URL_V3.to_string(),
            std::env::temp_dir()
                .join("omnisette-test")
                .join("anisette")
                .join("account"),
            "0".to_string(),
            false,
            None,
            Some(crate::LEGACY_ANISETTE_URL_V3.to_string()),
        );
        let mut state = super::AnisetteState::new();
        state.set_adi_pb_for_test(vec![0, 0, 0, 1, 2, 3]);
        provider.state = Some(state);

        assert_eq!(
            provider.effective_server_url(),
            crate::LEGACY_ANISETTE_URL_V3
        );
    }

    #[test]
    fn legacy_adi_blob_on_custom_server_stays_on_configured_server() {
        let configured = "http://192.168.1.1:6969".to_string();
        let mut provider = RemoteAnisetteProviderV3::with_mode(
            configured.clone(),
            std::env::temp_dir()
                .join("omnisette-test")
                .join("anisette")
                .join("account"),
            "0".to_string(),
            false,
            None,
            Some(crate::LEGACY_ANISETTE_URL_V3.to_string()),
        );
        let mut state = super::AnisetteState::new();
        state.set_adi_pb_for_test(vec![0, 0, 0, 1, 2, 3]);
        provider.state = Some(state);

        assert_eq!(provider.effective_server_url(), configured);
    }

    #[test]
    fn legacy_adi_blob_on_default_server_with_trailing_slash_routes_to_legacy() {
        let mut provider = RemoteAnisetteProviderV3::with_mode(
            format!("{DEFAULT_ANISETTE_URL_V3}/"),
            std::env::temp_dir()
                .join("omnisette-test")
                .join("anisette")
                .join("account"),
            "0".to_string(),
            false,
            None,
            Some(crate::LEGACY_ANISETTE_URL_V3.to_string()),
        );
        let mut state = super::AnisetteState::new();
        state.set_adi_pb_for_test(vec![0, 0, 0, 1, 2, 3]);
        provider.state = Some(state);

        assert_eq!(
            provider.effective_server_url(),
            crate::LEGACY_ANISETTE_URL_V3
        );
    }

    fn apple_plist(entries: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict>{entries}</dict></plist>"#
        )
    }

    #[test]
    fn finish_provisioning_refusal_returns_apple_code_and_message() {
        let body = apple_plist(
            r#"<key>Status</key><dict>
                <key>ec</key><integer>-22410</integer>
                <key>em</key><string>Provisioning is not allowed for this device.</string>
            </dict>"#,
        );

        let err = super::parse_finish_provisioning_response(reqwest::StatusCode::OK, &body)
            .expect_err("a refusal without Response/ptm must be an error, not a panic");
        match &err {
            AnisetteError::AppleProvisioningRejected {
                stage,
                code,
                message,
            } => {
                assert_eq!(*stage, "midFinishProvisioning");
                assert_eq!(*code, -22410);
                assert_eq!(message, "Provisioning is not allowed for this device.");
            }
            other => panic!("expected AppleProvisioningRejected, got {other:?}"),
        }
        let shown = err.to_string();
        assert!(shown.contains("midFinishProvisioning"));
        assert!(shown.contains("-22410"));
        assert!(shown.contains("Provisioning is not allowed for this device."));
    }

    #[test]
    fn finish_provisioning_refusal_inside_response_is_reported() {
        let body = apple_plist(
            r#"<key>Response</key><dict>
                <key>Status</key><dict>
                    <key>ec</key><integer>-12345</integer>
                    <key>em</key><string>Nested refusal</string>
                </dict>
            </dict>"#,
        );

        let err = super::parse_finish_provisioning_response(reqwest::StatusCode::OK, &body)
            .expect_err("a nested refusal must be reported");
        match err {
            AnisetteError::AppleProvisioningRejected {
                stage,
                code,
                message,
            } => {
                assert_eq!(stage, "midFinishProvisioning");
                assert_eq!(code, -12345);
                assert_eq!(message, "Nested refusal");
            }
            other => panic!("expected AppleProvisioningRejected, got {other:?}"),
        }
    }

    #[test]
    fn finish_provisioning_success_returns_ptm_and_tk() {
        let body = apple_plist(
            r#"<key>Status</key><dict><key>ec</key><integer>0</integer></dict>
            <key>Response</key><dict>
                <key>Status</key><dict><key>ec</key><integer>0</integer></dict>
                <key>ptm</key><string>ptm-value</string>
                <key>tk</key><string>tk-value</string>
            </dict>"#,
        );

        let (ptm, tk) =
            super::parse_finish_provisioning_response(reqwest::StatusCode::OK, &body).unwrap();
        assert_eq!(ptm, "ptm-value");
        assert_eq!(tk, "tk-value");
    }

    #[test]
    fn finish_provisioning_missing_ptm_is_an_error_not_a_panic() {
        let body = apple_plist(
            r#"<key>Response</key><dict>
                <key>tk</key><string>tk-value</string>
            </dict>"#,
        );

        let err = super::parse_finish_provisioning_response(reqwest::StatusCode::OK, &body)
            .expect_err("missing ptm must be reported");
        let shown = err.to_string();
        assert!(matches!(err, AnisetteError::ProvisioningFailed(_)));
        assert!(shown.contains("midFinishProvisioning"));
        assert!(shown.contains("ptm"));
    }

    #[test]
    fn start_provisioning_refusal_returns_apple_code_and_message() {
        let body = apple_plist(
            r#"<key>Status</key><dict>
                <key>ec</key><integer>-45061</integer>
                <key>em</key><string>Start refused</string>
            </dict>"#,
        );

        let err = super::parse_start_provisioning_response(reqwest::StatusCode::OK, &body)
            .expect_err("a refused start must be reported");
        match err {
            AnisetteError::AppleProvisioningRejected {
                stage,
                code,
                message,
            } => {
                assert_eq!(stage, "midStartProvisioning");
                assert_eq!(code, -45061);
                assert_eq!(message, "Start refused");
            }
            other => panic!("expected AppleProvisioningRejected, got {other:?}"),
        }
    }

    #[test]
    fn start_provisioning_success_returns_spim() {
        let body = apple_plist(
            r#"<key>Response</key><dict>
                <key>spim</key><string>spim-value</string>
            </dict>"#,
        );

        assert_eq!(
            super::parse_start_provisioning_response(reqwest::StatusCode::OK, &body).unwrap(),
            "spim-value"
        );
    }

    #[test]
    fn lookup_refusal_returns_apple_code_and_message() {
        let body = apple_plist(
            r#"<key>Status</key><dict>
                <key>ec</key><integer>-20101</integer>
                <key>em</key><string>Lookup refused</string>
            </dict>"#,
        );

        let err = super::parse_lookup_response(reqwest::StatusCode::OK, &body)
            .expect_err("a refused lookup must be reported");
        match err {
            AnisetteError::AppleProvisioningRejected {
                stage,
                code,
                message,
            } => {
                assert_eq!(stage, "lookup");
                assert_eq!(code, -20101);
                assert_eq!(message, "Lookup refused");
            }
            other => panic!("expected AppleProvisioningRejected, got {other:?}"),
        }
    }

    #[test]
    fn lookup_success_returns_both_provisioning_urls() {
        let body = apple_plist(
            r#"<key>urls</key><dict>
                <key>midStartProvisioning</key><string>https://example.test/start</string>
                <key>midFinishProvisioning</key><string>https://example.test/finish</string>
            </dict>"#,
        );

        let (start, finish) =
            super::parse_lookup_response(reqwest::StatusCode::OK, &body).unwrap();
        assert_eq!(start, "https://example.test/start");
        assert_eq!(finish, "https://example.test/finish");
    }

    #[test]
    fn non_plist_provisioning_response_reports_http_status_and_stage() {
        let err = super::parse_finish_provisioning_response(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            "<html><body>upstream error</body></html>",
        )
        .expect_err("HTML must not be treated as a valid Apple response");

        let shown = err.to_string();
        assert!(matches!(err, AnisetteError::ProvisioningFailed(_)));
        assert!(shown.contains("midFinishProvisioning"));
        assert!(shown.contains("500"));
        assert!(shown.contains("not a valid property list"));
    }

    #[test]
    fn malformed_apple_status_is_reported_without_panicking() {
        let body = apple_plist(
            r#"<key>Status</key><dict>
                <key>ec</key><string>not-an-integer</string>
                <key>em</key><string>Broken status</string>
            </dict>"#,
        );

        let err = super::parse_finish_provisioning_response(reqwest::StatusCode::OK, &body)
            .expect_err("a malformed status must be reported");
        let shown = err.to_string();
        assert!(matches!(err, AnisetteError::ProvisioningFailed(_)));
        assert!(shown.contains("midFinishProvisioning"));
        assert!(shown.contains("ec"));
    }

    #[test]
    fn provisioning_server_error_messages_are_parsed() {
        match super::parse_provision_message(
            r#"{"result":"StartProvisioningError","message":"apple said no"}"#,
        )
        .unwrap()
        {
            super::ProvisionMessage::StartProvisioningError { message } => {
                assert_eq!(message.as_deref(), Some("apple said no"));
            }
            other => panic!("expected StartProvisioningError, got {other:?}"),
        }
        match super::parse_provision_message(
            r#"{"result":"EndProvisioningError","message":"apple said no again"}"#,
        )
        .unwrap()
        {
            super::ProvisionMessage::EndProvisioningError { message } => {
                assert_eq!(message.as_deref(), Some("apple said no again"));
            }
            other => panic!("expected EndProvisioningError, got {other:?}"),
        }
        assert!(matches!(
            super::parse_provision_message(r#"{"result":"Timeout"}"#).unwrap(),
            super::ProvisionMessage::Timeout
        ));
        assert!(matches!(
            super::parse_provision_message(r#"{"result":"SomeFutureReply"}"#).unwrap(),
            super::ProvisionMessage::Unknown
        ));
        assert!(matches!(
            super::parse_provision_message("not json"),
            Err(AnisetteError::ProvisioningFailed(_))
        ));
    }

    #[test]
    fn invalid_adi_pb_base64_is_an_error_not_a_panic() {
        assert!(super::base64_decode("not valid base64!").is_err());
    }

    #[tokio::test]
    async fn fetch_anisette_remote_v3() -> Result<(), AnisetteError> {
        crate::tests::init_logger();

        let mut provider = RemoteAnisetteProviderV3::new(
            DEFAULT_ANISETTE_URL_V3.to_string(),
            "anisette_test".into(),
            "0".to_string(),
        );
        info!(
            "Remote headers: {:?}",
            (&mut provider as &mut dyn AnisetteHeadersProvider)
                .get_authentication_headers()
                .await?
        );
        Ok(())
    }
}
