use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use plume_core::{Error, keep_login_state, write_private};

use crate::{GsaAccount, RefreshDevice, anisette_paths::account_dir};

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct AccountStore {
    selected_account: Option<String>,      // Email
    accounts: HashMap<String, GsaAccount>, // Email -> GsaAccount
    #[serde(default)]
    refreshes: HashMap<String, RefreshDevice>, // UDID -> RefreshDevice (apps?)
    #[serde(default)]
    locale: Option<String>, // None = system locale
    #[serde(skip)]
    path: Option<PathBuf>,
}

impl AccountStore {
    pub async fn load(path: &Option<PathBuf>) -> Result<Self, Error> {
        if let Some(path) = path {
            let mut settings = if !path.exists() {
                Self::default()
            } else {
                let contents = tokio::fs::read_to_string(path).await?;
                serde_json::from_str(&contents)?
            };
            settings.path = Some(path.clone());
            Ok(settings)
        } else {
            Ok(Self::default())
        }
    }

    pub fn load_sync(path: &Option<PathBuf>) -> Result<Self, Error> {
        if let Some(path) = path {
            let mut settings = if !path.exists() {
                Self::default()
            } else {
                let contents = std::fs::read_to_string(path)?;
                serde_json::from_str(&contents)?
            };
            settings.path = Some(path.clone());
            Ok(settings)
        } else {
            Ok(Self::default())
        }
    }

    pub async fn save(&self) -> Result<(), Error> {
        self.save_sync()
    }

    pub fn save_sync(&self) -> Result<(), Error> {
        if let Some(path) = &self.path {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }

            write_private(path, serde_json::to_string_pretty(self)?)?;
        }
        Ok(())
    }

    pub fn accounts(&self) -> &HashMap<String, GsaAccount> {
        &self.accounts
    }

    pub fn path(&self) -> Option<PathBuf> {
        self.path.clone()
    }

    /// Look up a saved account by email. Matching is case-insensitive so a
    /// caller that only knows a differently-cased address (for example an app
    /// record saved before the casing changed) still finds the account; an
    /// exact match is preferred when the store holds more than one case
    /// variant. The returned account keeps its stored email, which the caller
    /// uses for Apple authentication.
    pub fn get_account(&self, email: &str) -> Option<&GsaAccount> {
        if let Some(account) = self.accounts.get(email) {
            return Some(account);
        }
        self.accounts
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(email))
            .map(|(_, account)| account)
    }

    pub async fn accounts_add(&mut self, account: GsaAccount) -> Result<(), Error> {
        self.accounts_add_sync(account)
    }

    pub fn accounts_add_sync(&mut self, account: GsaAccount) -> Result<(), Error> {
        let email = account.email().clone();
        self.accounts.insert(email.clone(), account);
        self.selected_account = Some(email.clone());
        self.save_sync()?;

        if let Some(data_root) = self.path.as_ref().and_then(|path| path.parent()) {
            keep_login_state(&account_dir(data_root, &email))?;
        }
        Ok(())
    }

    pub async fn accounts_remove(&mut self, email: &str) -> Result<(), Error> {
        self.accounts.remove(email);
        if self.selected_account.as_ref() == Some(&email.to_string()) {
            self.selected_account = None;
        }
        self.save().await
    }

    pub fn accounts_remove_sync(&mut self, email: &str) -> Result<(), Error> {
        self.accounts.remove(email);
        if self.selected_account.as_ref() == Some(&email.to_string()) {
            self.selected_account = None;
        }
        self.save_sync()
    }

    pub async fn account_select(&mut self, email: &str) -> Result<(), Error> {
        if self.accounts.contains_key(email) {
            self.selected_account = Some(email.to_string());
            self.save().await
        } else {
            Err(Error::Parse) // we need better errors
        }
    }

    pub fn account_select_sync(&mut self, email: &str) -> Result<(), Error> {
        if self.accounts.contains_key(email) {
            self.selected_account = Some(email.to_string());
            self.save_sync()
        } else {
            Err(Error::Parse) // we need better errors
        }
    }

    pub fn selected_account(&self) -> Option<&GsaAccount> {
        if let Some(email) = &self.selected_account {
            self.accounts.get(email)
        } else {
            None
        }
    }

    pub fn locale(&self) -> Option<&str> {
        self.locale.as_deref()
    }

    pub fn set_locale_sync(&mut self, locale: Option<String>) -> Result<(), Error> {
        self.locale = locale;
        self.save_sync()
    }

    pub async fn accounts_add_from_session(
        &mut self,
        email: String,
        account: plume_core::auth::Account,
    ) -> Result<(), Error> {
        let first_name = account.get_name().0;
        let s =
            plume_core::developer::DeveloperSession::using_account(email.clone(), account).await?;
        let teams_response = s.qh_list_teams().await?;
        let adsid = s.adsid().clone();
        let xcode_gs_token = s.xcode_gs_token().clone();

        let team_id = if teams_response.teams.is_empty() {
            "".to_string()
        } else {
            teams_response.teams[0].team_id.clone()
        };

        let account = GsaAccount::new(email, first_name, adsid, xcode_gs_token, team_id);

        self.accounts_add(account).await?;

        Ok(())
    }

    pub async fn update_account_team(&mut self, email: &str, team_id: String) -> Result<(), Error> {
        if let Some(account) = self.accounts.get_mut(email) {
            account.set_team_id(team_id);
            self.save().await
        } else {
            Err(Error::Parse)
        }
    }

    pub fn update_account_team_sync(&mut self, email: &str, team_id: String) -> Result<(), Error> {
        if let Some(account) = self.accounts.get_mut(email) {
            account.set_team_id(team_id);
            self.save_sync()
        } else {
            Err(Error::Parse)
        }
    }

    pub fn refreshes(&self) -> &HashMap<String, RefreshDevice> {
        &self.refreshes
    }

    pub fn get_refresh_device(&self, udid: &str) -> Option<&RefreshDevice> {
        self.refreshes.get(udid)
    }

    pub async fn add_or_update_refresh_device(
        &mut self,
        device: RefreshDevice,
    ) -> Result<(), Error> {
        self.refreshes.insert(device.udid.clone(), device);
        self.save().await
    }

    pub fn add_or_update_refresh_device_sync(
        &mut self,
        device: RefreshDevice,
    ) -> Result<(), Error> {
        self.refreshes.insert(device.udid.clone(), device);
        self.save_sync()
    }

    pub async fn remove_refresh_device(&mut self, udid: &str) -> Result<(), Error> {
        self.refreshes.remove(udid);
        self.save().await
    }

    pub fn remove_refresh_device_sync(&mut self, udid: &str) -> Result<(), Error> {
        self.refreshes.remove(udid);
        self.save_sync()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(email: &str) -> GsaAccount {
        GsaAccount::new(
            email.to_string(),
            "Name".to_string(),
            "adsid".to_string(),
            "token".to_string(),
            "TEAM".to_string(),
        )
    }

    #[test]
    fn saving_an_account_keeps_the_state_of_its_login() {
        let root = std::env::temp_dir().join(format!("plume-login-state-{}", std::process::id()));
        let state = |email: &str, name: &str| account_dir(&root, email).join(name);
        for email in ["user@example.com", "other@example.com"] {
            std::fs::create_dir_all(account_dir(&root, email)).unwrap();
            std::fs::write(state(email, "state.plist"), "old").unwrap();
            std::fs::write(state(email, "login.plist"), "new").unwrap();
        }

        let path = Some(root.join("accounts.json"));
        let mut store = AccountStore::load_sync(&path).unwrap();
        store
            .accounts_add_sync(account("User@Example.com"))
            .unwrap();
        // Without a login there is nothing to keep.
        store
            .accounts_add_sync(account("user@example.com"))
            .unwrap();

        let read = |email, name| std::fs::read_to_string(state(email, name)).ok();
        assert_eq!(read("user@example.com", "state.plist").unwrap(), "new");
        assert_eq!(read("user@example.com", "login.plist"), None);
        assert_eq!(read("other@example.com", "state.plist").unwrap(), "old");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn get_account_matches_email_case_insensitively() {
        let mut store = AccountStore::default();
        store
            .accounts_add_sync(account("User@Example.com"))
            .unwrap();

        // An exact match is returned as-is.
        assert_eq!(
            store
                .get_account("User@Example.com")
                .map(|a| a.email().as_str()),
            Some("User@Example.com")
        );
        // A differently-cased address still finds the account, and the account
        // keeps its stored email so Apple auth uses the original casing.
        assert_eq!(
            store
                .get_account("user@example.com")
                .map(|a| a.email().as_str()),
            Some("User@Example.com")
        );
        assert_eq!(
            store
                .get_account("USER@EXAMPLE.COM")
                .map(|a| a.email().as_str()),
            Some("User@Example.com")
        );
        // An address that is not saved at all is still not found.
        assert!(store.get_account("other@example.com").is_none());
    }

    #[test]
    fn get_account_prefers_exact_case_when_variants_exist() {
        let mut store = AccountStore::default();
        store
            .accounts_add_sync(account("user@example.com"))
            .unwrap();
        store
            .accounts_add_sync(account("User@Example.com"))
            .unwrap();

        // With both case variants stored, an exact key wins.
        assert_eq!(
            store
                .get_account("user@example.com")
                .map(|a| a.email().as_str()),
            Some("user@example.com")
        );
        assert_eq!(
            store
                .get_account("User@Example.com")
                .map(|a| a.email().as_str()),
            Some("User@Example.com")
        );
    }
}
