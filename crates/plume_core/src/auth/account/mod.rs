mod login;
mod token;
mod two_factor_auth;

use aes::cipher::BlockModeDecrypt;
use cbc::cipher::{KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Response;
use sha2::Sha256;
use srp::ClientVerifier;

use crate::Error;

pub async fn parse_response(
    res: Result<Response, reqwest::Error>,
) -> Result<plist::Dictionary, Error> {
    let res = res?;
    let status = res.status();
    let res = res.text().await?;
    if !status.is_success() {
        let mut error = plist::Dictionary::new();
        error.insert(
            "ec".to_string(),
            plist::Value::Integer(status.as_u16().into()),
        );

        // Try to extract the HTML <title> from the response body to use as the error message.
        let mut em_msg = "Possibly triggered Apple's risk control.".to_string();
        if let Some(start_tag) = res.find("<title") {
            if let Some(gt_pos) = res[start_tag..].find('>') {
                let content_start = start_tag + gt_pos + 1;
                if content_start < res.len() {
                    if let Some(end_rel) = res[content_start..].find("</title>") {
                        let end = content_start + end_rel;
                        let title = res[content_start..end].trim().to_string();
                        if !title.is_empty() {
                            em_msg = format!("{}. {}", title, em_msg);
                        }
                    }
                }
            }
        }

        error.insert("em".to_string(), plist::Value::String(em_msg));
        return Ok(error);
    }
    let res: plist::Dictionary = plist::from_bytes(res.as_bytes())?;
    let res: plist::Value = res.get("Response").unwrap().to_owned();
    match res {
        plist::Value::Dictionary(dict) => Ok(dict),
        _ => Err(crate::Error::Parse),
    }
}

/// GrandSlam's error code for a request whose client identity Apple refuses.
const CLIENT_REJECTED: i64 = -20970;

/// Appended to the [`CLIENT_REJECTED`] message.  That error is returned before
/// the account's password is looked at, so nothing can be fixed locally.
const CLIENT_REJECTED_HINT: &str =
    "The cause is most likely on Apple's side; too many attempts can lock the account. \
     Try again later.";

pub fn check_error(res: &plist::Dictionary) -> Result<(), Error> {
    let res = match res.get("Status") {
        Some(plist::Value::Dictionary(d)) => d,
        _ => &res,
    };

    let code = res.get("ec").unwrap().as_signed_integer().unwrap();
    if code != 0 {
        let mut message = res.get("em").unwrap().as_string().unwrap().to_owned();
        if code == CLIENT_REJECTED {
            message = format!("{message} - {CLIENT_REJECTED_HINT}");
        }
        return Err(Error::AuthSrpWithMessage(code, message));
    }

    Ok(())
}

pub fn decrypt_cbc(usr: &ClientVerifier<Sha256>, data: &[u8]) -> Vec<u8> {
    let extra_data_key = create_session_key(usr, "extra data key:");
    let extra_data_iv = create_session_key(usr, "extra data iv:");
    let extra_data_iv = &extra_data_iv[..16];

    cbc::Decryptor::<aes::Aes256>::new_from_slices(&extra_data_key, extra_data_iv)
        .unwrap()
        .decrypt_padded_vec::<Pkcs7>(&data)
        .unwrap()
}

pub fn create_session_key(usr: &ClientVerifier<Sha256>, name: &str) -> Vec<u8> {
    Hmac::<Sha256>::new_from_slice(&usr.key())
        .unwrap()
        .chain_update(name.as_bytes())
        .finalize()
        .into_bytes()
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error_response(code: i64, message: &str) -> plist::Dictionary {
        let mut status = plist::Dictionary::new();
        status.insert("ec".to_string(), plist::Value::Integer(code.into()));
        status.insert("em".to_string(), plist::Value::String(message.to_string()));

        let mut res = plist::Dictionary::new();
        res.insert("Status".to_string(), plist::Value::Dictionary(status));
        res
    }

    fn code_and_message(err: Error) -> (i64, String) {
        match err {
            Error::AuthSrpWithMessage(code, message) => (code, message),
            other => panic!("expected an AuthSrpWithMessage, got {other}"),
        }
    }

    #[test]
    fn client_rejected_error_explains_the_cause() {
        let err = check_error(&error_response(
            CLIENT_REJECTED,
            "Your request could not be completed because of a problem with the request.",
        ))
        .unwrap_err();
        let (code, message) = code_and_message(err);

        assert_eq!(code, CLIENT_REJECTED);
        assert!(message.starts_with("Your request could not be completed"));
        assert!(message.ends_with(CLIENT_REJECTED_HINT));
    }

    #[test]
    fn other_authentication_errors_keep_their_message() {
        let err = check_error(&error_response(-20101, "Incorrect credentials.")).unwrap_err();
        let (code, message) = code_and_message(err);

        assert_eq!(code, -20101);
        assert_eq!(message, "Incorrect credentials.");
    }
}
