use omnisette::AnisetteConfiguration;
use omnisette::remote_anisette_v3::RequestProfile;
use plist::{Dictionary, Value};
use reqwest::header::{HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};
use srp::groups::G2048;

use crate::Error;

use crate::auth::account::{check_error, parse_response};
use crate::auth::anisette_data::AnisetteData;
use crate::auth::{
    APPLE_CLIENT_APP_NAME, APPLE_CLIENT_BUNDLE_ID, APPLE_SERIAL_NUMBER, Account, ChallengeRequest,
    ChallengeRequestBody, GSA_ENDPOINT, InitRequest, InitRequestBody, LoginState, RequestHeader,
    TrustedPhoneNumber, TwoFactorAction, TwoFactorMethod, TwoFactorRequest,
};

/// Password hashing protocols advertised to GrandSlam in `ps`.  The server
/// answers with the one it wants in `sp`.
///
/// * `s2k` – the SRP password is the raw SHA-256 digest of the password.
/// * `s2k_fo` – the SRP password is the lowercase hex *string* of that digest,
///   which Apple uses to be robust against clients that mangle binary data.
const S2K: &str = "s2k";
const S2K_FO: &str = "s2k_fo";

/// Client identity sent with the GrandSlam password exchange (`init` and
/// `complete`); see [`APPLE_CLIENT_APP_NAME`] and [`APPLE_CLIENT_BUNDLE_ID`].
/// Apple rejects an exchange that names no client with -20970 before checking
/// the account's password.
fn login_exchange_headers(client_info: &str, profile: Option<&RequestProfile>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("Content-Type", HeaderValue::from_static("text/x-xml-plist"));
    headers.insert("Accept", HeaderValue::from_static("*/*"));
    headers.insert(
        "User-Agent",
        HeaderValue::from_static("akd/1.0 CFNetwork/978.0.7 Darwin/18.7.0"),
    );
    headers.insert(
        "X-MMe-Client-Info",
        HeaderValue::from_str(client_info).unwrap(),
    );
    headers.insert(
        "X-Apple-I-Client-Bundle-Id",
        HeaderValue::from_static(APPLE_CLIENT_BUNDLE_ID),
    );
    headers.insert(
        "X-Apple-Client-App-Name",
        HeaderValue::from_static(APPLE_CLIENT_APP_NAME),
    );
    headers.insert("X-Apple-I-SRL-NO", HeaderValue::from_static(APPLE_SERIAL_NUMBER));
    if let Some(profile) = profile {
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
    }
    headers
}

#[macro_export]
macro_rules! plist_get_string {
    ($base:expr, $( $path:literal )+, $final_key:literal) => {{
        let mut current_val = $base;
        $(
            current_val = current_val
                .get($path)
                .expect(concat!("Missing dictionary key: ", $path))
                .as_dictionary()
                .expect(concat!("Key value is not a dictionary: ", $path));
        )+
        current_val
            .get($final_key)
            .expect(concat!("Missing string key: ", $final_key))
            .as_string()
            .expect(concat!("Value is not a string: ", $final_key))
            .to_string()
    }};

    ($base:expr, $key:literal) => {{
        $base
            .get($key)
            .expect(concat!("Missing key: ", $key))
            .as_string()
            .expect(concat!("Value is not a string: ", $key))
            .to_string()
    }};
}

/// Turns the plaintext password into the byte string that PBKDF2 is fed, based
/// on the protocol GrandSlam selected.
///
/// `s2k` feeds the raw SHA-256 digest; `s2k_fo` feeds the hex-encoded digest as
/// ASCII (Apple's "for other" variant, which survives transports that cannot
/// carry arbitrary bytes).
fn password_hash_for_protocol(protocol: &str, password: &str) -> Result<Vec<u8>, Error> {
    let digest = Sha256::digest(password.as_bytes());
    match protocol {
        S2K => Ok(digest.to_vec()),
        S2K_FO => Ok(hex::encode(digest).into_bytes()),
        other => Err(Error::AuthSrpWithMessage(
            0,
            format!("Unsupported password protocol selected by server: {other}"),
        )),
    }
}

impl Account {
    pub async fn login(
        appleid_closure: impl Fn() -> Result<(String, String), String>,
        tfa_closure: impl Fn(TwoFactorRequest) -> Result<TwoFactorAction, String>,
        config: AnisetteConfiguration,
    ) -> Result<Account, Error> {
        // Login keeps a reusable account state; a brand-new per-account state
        // is provisioned with the fixed login identity. The resulting token is
        // bound to that identity, which later requests keep using.
        let anisette = AnisetteData::new_for_login(config).await?;
        Account::login_with_anisette(appleid_closure, tfa_closure, anisette).await
    }

    pub async fn login_with_anisette<
        F: Fn() -> Result<(String, String), String>,
        G: Fn(TwoFactorRequest) -> Result<TwoFactorAction, String>,
    >(
        appleid_closure: F,
        tfa_closure: G,
        anisette: AnisetteData,
    ) -> Result<Account, Error> {
        let mut _self = Account::new_with_anisette(anisette)?;
        let (username, password) = appleid_closure().map_err(|e| {
            Error::AuthSrpWithMessage(0, format!("Failed to get Apple ID credentials: {}", e))
        })?;

        let mut response = _self.login_email_pass(&username, &password).await?;
        // Cached so the caller can be offered an SMS fallback even when a trusted
        // device handled the push. Fetched lazily the first time 2FA is needed.
        let mut trusted_phone_numbers: Vec<TrustedPhoneNumber> = Vec::new();

        loop {
            match response {
                LoginState::NeedsDevice2FA => {
                    response = _self.send_2fa_to_devices().await?;
                    if trusted_phone_numbers.is_empty() {
                        if let Ok(extras) = _self.get_auth_extras().await {
                            trusted_phone_numbers = extras.trusted_phone_numbers;
                        }
                    }
                }
                LoginState::Needs2FAVerification => {
                    if trusted_phone_numbers.is_empty() {
                        if let Ok(extras) = _self.get_auth_extras().await {
                            trusted_phone_numbers = extras.trusted_phone_numbers;
                        }
                    }
                    let request = TwoFactorRequest {
                        method: TwoFactorMethod::Device,
                        trusted_phone_numbers: trusted_phone_numbers.clone(),
                    };
                    match tfa_closure(request).map_err(|e| {
                        Error::AuthSrpWithMessage(0, format!("Failed to get 2FA code: {}", e))
                    })? {
                        TwoFactorAction::SubmitCode(code) => {
                            response = _self.verify_2fa(code).await?
                        }
                        TwoFactorAction::SendSms(id) => {
                            response = _self.send_sms_2fa_to_devices(id).await?
                        }
                    }
                }
                LoginState::NeedsSMS2FA => {
                    // Fetching the phone list is a GET /auth, which itself sends an
                    // SMS (status 201). If that happened we must not PUT again: a
                    // second code would invalidate the first, producing the
                    // "two SMS but neither works" behaviour.
                    let mut already_sent = None;
                    if trusted_phone_numbers.is_empty() {
                        if let Ok(extras) = _self.get_auth_extras().await {
                            trusted_phone_numbers = extras.trusted_phone_numbers;
                            already_sent = extras.new_state;
                        }
                    }
                    if let Some(LoginState::NeedsSMS2FAVerification(body)) = already_sent {
                        log::info!(
                            "SMS 2FA code already sent while fetching phone numbers; awaiting code"
                        );
                        response = LoginState::NeedsSMS2FAVerification(body);
                    } else {
                        let id = trusted_phone_numbers.first().map(|p| p.id).unwrap_or(1);
                        response = _self.send_sms_2fa_to_devices(id).await?;
                    }
                }
                LoginState::NeedsSMS2FAVerification(body) => {
                    let request = TwoFactorRequest {
                        method: TwoFactorMethod::Sms,
                        trusted_phone_numbers: trusted_phone_numbers.clone(),
                    };
                    match tfa_closure(request).map_err(|e| {
                        Error::AuthSrpWithMessage(0, format!("Failed to get SMS 2FA code: {}", e))
                    })? {
                        TwoFactorAction::SubmitCode(code) => {
                            response = _self.verify_sms_2fa(code, body).await?
                        }
                        TwoFactorAction::SendSms(id) => {
                            response = _self.send_sms_2fa_to_devices(id).await?
                        }
                    }
                }
                LoginState::NeedsLogin => {
                    response = _self.login_email_pass(&username, &password).await?
                }
                LoginState::LoggedIn => return Ok(_self),
                LoginState::NeedsExtraStep(step) => {
                    if _self.get_pet().is_some() {
                        return Ok(_self);
                    } else {
                        return Err(Error::ExtraStep(step));
                    }
                }
            }
        }
    }

    pub async fn login_email_pass(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<LoginState, Error> {
        let username_for_spd = username.to_string().to_lowercase();
        let srp_client = srp::Client::<G2048, Sha256>::new_with_options(false);
        let a: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
        let a_pub = srp_client.compute_public_ephemeral(&a);

        let anisette = self.get_anisette().await?;

        let mut gsa_headers = login_exchange_headers(
            &anisette.get_header("x-mme-client-info")?,
            anisette.request_profile(),
        );

        let header = RequestHeader {
            version: "1.0.1".to_string(),
        };
        let init_body = InitRequestBody {
            a_pub: plist::Value::Data(a_pub),
            cpd: anisette.to_plist(true, false, false),
            operation: "init".to_string(),
            ps: vec![S2K.to_string(), S2K_FO.to_string()],
            username: username_for_spd.clone(),
        };

        let init_packet = InitRequest {
            header: header.clone(),
            request: init_body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &init_packet)?;

        let res = self
            .client
            .post(GSA_ENDPOINT)
            .headers(gsa_headers.clone())
            .body(buffer)
            .send()
            .await;

        let res = parse_response(res).await?;
        check_error(&res)?;

        let salt = res.get("s").unwrap().as_data().unwrap();
        let b_pub = res.get("B").unwrap().as_data().unwrap();
        let iters = res.get("i").unwrap().as_signed_integer().unwrap();
        let c = res.get("c").unwrap().as_string().unwrap();

        // Apple picks the hashing scheme out of the `ps` list we advertised and
        // echoes it back as `sp`.  Older/other endpoints may omit it, in which
        // case the historical `s2k` behaviour is kept.
        let protocol = match res.get("sp").and_then(|v| v.as_string()) {
            Some(sp) => sp.to_string(),
            None => {
                log::warn!("GSA response did not select a password protocol; assuming {S2K}");
                S2K.to_string()
            }
        };
        log::debug!("GSA selected password protocol {protocol} with {iters} PBKDF2 iterations");

        let password_hash = password_hash_for_protocol(&protocol, password)?;

        let mut password_buf = [0u8; 32];
        pbkdf2::pbkdf2::<hmac::Hmac<Sha256>>(
            &password_hash,
            salt,
            iters as u32,
            &mut password_buf,
        )?;

        let verifier = srp_client
            .process_reply(&a, username_for_spd.as_bytes(), &password_buf, salt, b_pub)
            .unwrap();

        let challenge_body = ChallengeRequestBody {
            m: plist::Value::Data(verifier.proof().to_vec()),
            c: c.to_string(),
            cpd: anisette.to_plist(true, false, false),
            operation: "complete".to_string(),
            username: username_for_spd.clone(),
        };

        let challenge_packet = ChallengeRequest {
            header,
            request: challenge_body,
        };

        let mut buffer = Vec::new();
        plist::to_writer_xml(&mut buffer, &challenge_packet)?;

        gsa_headers.insert("Connection", HeaderValue::from_static("close"));

        let res = self
            .client
            .post(GSA_ENDPOINT)
            .headers(gsa_headers)
            .body(buffer)
            .send()
            .await;

        let res = parse_response(res).await?;
        check_error(&res)?;

        let m2 = res.get("M2").unwrap().as_data().unwrap();
        verifier.verify_server(m2).unwrap();

        let spd_encrypted = res.get("spd").unwrap().as_data().unwrap();
        let spd_decrypted = super::decrypt_cbc(&verifier, spd_encrypted);
        let mut spd: Dictionary = plist::from_bytes(&spd_decrypted).unwrap();

        if !spd.contains_key("appleId") {
            spd.insert(
                "appleId".to_string(),
                plist::Value::String(username_for_spd),
            );
        }

        self.spd = Some(spd);

        let status = res.get("Status").unwrap().as_dictionary().unwrap();
        if let Some(Value::String(auth_type)) = status.get("au") {
            return match auth_type.as_str() {
                "trustedDeviceSecondaryAuth" => Ok(LoginState::NeedsDevice2FA),
                "secondaryAuth" => Ok(LoginState::NeedsSMS2FA),
                other => Ok(LoginState::NeedsExtraStep(other.to_string())),
            };
        }

        if status.get("hsc").and_then(|v| v.as_signed_integer()) == Some(409) {
            return Ok(LoginState::Needs2FAVerification);
        }

        Ok(LoginState::LoggedIn)
    }

    pub fn get_pet(&self) -> Option<String> {
        let base = self.spd.as_ref().unwrap();
        let token = base.get("t")?.as_dictionary()?;

        Some(plist_get_string!(token, "com.apple.gs.idms.pet", "token"))
    }

    pub fn get_name(&self) -> (String, String) {
        let base = self.spd.as_ref().unwrap();
        (plist_get_string!(base, "fn"), plist_get_string!(base, "ln"))
    }

    pub async fn get_anisette(&self) -> Result<AnisetteData, Error> {
        let mut locked = self.anisette.lock().await;
        if locked.needs_refresh() {
            *locked = locked.refresh().await?;
        }
        Ok(locked.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_exchange_headers_identify_the_client() {
        let headers = login_exchange_headers(
            "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            None,
        );

        assert_eq!(
            headers
                .get("x-apple-i-client-bundle-id")
                .unwrap()
                .to_str()
                .unwrap(),
            APPLE_CLIENT_BUNDLE_ID
        );
        assert_eq!(
            headers
                .get("x-apple-client-app-name")
                .unwrap()
                .to_str()
                .unwrap(),
            APPLE_CLIENT_APP_NAME
        );
    }

    #[test]
    fn login_exchange_headers_keep_existing_headers() {
        let headers = login_exchange_headers("client-info", None);

        assert_eq!(headers.get("content-type").unwrap(), "text/x-xml-plist");
        assert_eq!(headers.get("accept").unwrap(), "*/*");
        assert_eq!(
            headers.get("user-agent").unwrap(),
            "akd/1.0 CFNetwork/978.0.7 Darwin/18.7.0"
        );
        assert_eq!(headers.get("x-mme-client-info").unwrap(), "client-info");
        assert_eq!(headers.get("x-apple-i-srl-no").unwrap(), "C02000010000");
    }

    #[test]
    fn new_login_exchange_uses_the_paired_xcode_environment() {
        let profile = RequestProfile::default();
        let headers = login_exchange_headers(
            "<MacBookPro17,1> <Mac OS X;26.2.2;25C56> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            Some(&profile),
        );

        assert_eq!(
            headers.get("user-agent").unwrap(),
            profile.user_agent.as_str()
        );
        assert_eq!(
            headers.get("x-xcode-version").unwrap(),
            profile.xcode_version.as_str()
        );
        assert_eq!(
            headers.get("x-apple-app-info").unwrap(),
            profile.app_info.as_str()
        );
        assert_eq!(headers.get("connection").unwrap(), "close");
    }
}
