
use std::collections::HashMap;

use crate::AnisetteError;

#[cfg_attr(feature = "async", async_trait::async_trait)]
pub trait AnisetteHeadersProvider: Send + Sync {
    #[cfg_attr(not(feature = "async"), remove_async_await::remove_async_await)]
    async fn get_anisette_headers(
        &mut self,
        skip_provisioning: bool,
    ) -> Result<HashMap<String, String>, AnisetteError>;

    #[cfg_attr(not(feature = "async"), remove_async_await::remove_async_await)]
    async fn get_authentication_headers(&mut self) -> Result<HashMap<String, String>, AnisetteError> {
        let headers = self.get_anisette_headers(false).await?;
        Ok(self.normalize_headers(headers))
    }

    /// Persisted request-header profile for an account with independent
    /// anisette state. Local/legacy providers leave this unset so callers can
    /// keep their historical defaults.
    #[cfg(feature = "remote-anisette-v3")]
    fn request_profile(&self) -> Option<crate::remote_anisette_v3::RequestProfile> {
        None
    }

    /// Normalizes headers to ensure that all the required headers are given.
    fn normalize_headers(
        &mut self,
        mut headers: HashMap<String, String>,
    ) -> HashMap<String, String> {
        if let Some(client_info) = headers.remove("X-MMe-Client-Info") {
            headers.insert("X-Mme-Client-Info".to_string(), client_info);
        }

        headers
    }
}
