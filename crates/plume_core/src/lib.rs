pub mod auth;
pub mod developer;
mod utils;

pub use apple_codesign::{AppleCodesignError, SettingsScope, SigningSettings, UnifiedSigner};

pub use omnisette::remote_anisette_v3::{
    LOGIN_STATE_FILE, keep_login_state, reset_state_file, reset_state_file_for_account,
};
pub use omnisette::{
    AnisetteConfiguration, DEFAULT_ANISETTE_URL_V3, LEGACY_ANISETTE_URL_V3, account_dir_name,
};

pub use utils::{CertificateIdentity, CertificateReset, MobileProvision, write_private};
#[cfg(feature = "tweaks")]
pub use utils::{MachO, MachOExt};

use crate::developer::qh::certs::Cert;

use thiserror::Error as ThisError;
#[derive(Debug, ThisError)]
pub enum Error {
    #[error("Executable not found")]
    BundleExecutableMissing,
    #[error("Entitlements not found")]
    ProvisioningEntitlementsUnknown,
    #[error("Missing certificate PEM data")]
    CertificatePemMissing,
    #[error("Certificate error: {0}")]
    Certificate(String),
    #[error(
        "[certificate_reset_required] The certificate limit of this account is reached and \
         revoking a certificate was not authorized. Ask the user which certificate to revoke, \
         then retry with that authorization."
    )]
    CertificateResetRequired(Vec<Cert>),
    #[error(
        "[device_class_mismatch] Apple registered device {name} ({udid}) as \"{device_class}\" \
         instead of tvOS, so its tvOS provisioning profile will not include it. Delete the device \
         from the account and install again; if Apple registers it the same way, contact Apple \
         Developer Support or use another Apple ID."
    )]
    DeviceClassMismatch {
        name: String,
        udid: String,
        device_class: String,
    },
    #[error("Developer API error {result_code} (HTTP {http_code:?}): {message} [URL: {url}]")]
    DeveloperApi {
        url: String,
        result_code: i64,
        http_code: Option<u16>,
        message: String,
    },
    /// We don't print out the response content because it generally does not matter too much,
    /// and if we display this in a menu then it will probably be way too big.
    /// I leave it in for ease of debugging.
    #[error("HTTP request error {status} attempting to connect to {url}")]
    GeneralHttpError {
        url: String,
        status: u16,
        // body: String,
    },
    #[error("Request to developer session failed")]
    DeveloperSessionRequestFailed,
    #[error("Authentication SRP error {0}: {1}")]
    AuthSrpWithMessage(i64, String),
    #[error("Authentication extra step required: {0}")]
    ExtraStep(String),
    #[error("Bad 2FA code")]
    Bad2faCode,
    #[error("Failed to parse")]
    Parse, // TODO: better parsing errors
    #[error(
        "Not enough free space in the Mach-O load commands to add a dylib: need {needed} bytes \
         but only {available} bytes are available before the first section"
    )]
    LoadCommandNoRoom { needed: usize, available: usize },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Plist error: {0}")]
    Plist(#[from] plist::Error),
    #[error("Codesign error: {0}")]
    Codesign(#[from] apple_codesign::AppleCodesignError),
    #[error("CodeSignBuilder error: {0}")]
    CodeSignBuilder(#[from] apple_codesign::UniversalMachOError),
    #[error("Certificate PEM error: {0}")]
    Pem(#[from] pem::PemError),
    #[error("X509 certificate error: {0}")]
    X509(#[from] x509_certificate::X509CertificateError),
    #[error("Reqwest error: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("Anisette error: {0}")]
    Anisette(#[from] omnisette::AnisetteError),
    #[error("Serde JSON error: {0}")]
    SerdeJson(#[from] serde_json::Error),
    #[error("RSA error: {0}")]
    Rsa(#[from] rsa::Error),
    #[error("PKCS1 RSA error: {0}")]
    PKCS1(#[from] rsa::pkcs1::Error),
    #[error("PKCS8 RSA error: {0}")]
    PKCS8(#[from] rsa::pkcs8::Error),
    #[error("RCGen error: {0}")]
    RcGen(#[from] rcgen::Error),
    #[error("AES-GCM error: {0}")]
    AesGcm(#[from] aes_gcm::Error),
    #[error("AES-GCM slice error: {0}")]
    Slice(#[from] std::array::TryFromSliceError),
    #[error("Invalid key length for AES-GCM: {0}")]
    SHA2(#[from] sha2::digest::InvalidLength),
}

pub fn client() -> Result<reqwest::Client, Error> {
    const APPLE_ROOT: &[u8] = include_bytes!("./apple_root.der");
    let client = reqwest::ClientBuilder::new()
        .add_root_certificate(reqwest::Certificate::from_der(APPLE_ROOT)?)
        // uncomment when debugging w/ charles proxy
        // .danger_accept_invalid_certs(true)
        .http1_title_case_headers()
        .connection_verbose(true)
        .pool_max_idle_per_host(0)
        .build()?;

    Ok(client)
}
