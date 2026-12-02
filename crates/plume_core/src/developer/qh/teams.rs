use plist::{Date, Integer, Value};
use serde::Deserialize;

use crate::Error;

use super::{DeveloperSession, QHResponseMeta};
use crate::developer_endpoint;

impl DeveloperSession {
    pub async fn qh_list_teams(&self) -> Result<TeamsResponse, Error> {
        let endpoint = developer_endpoint!("/QH65B2/listTeams.action");

        let response = self.qh_send_request(&endpoint, None).await?;
        let response_data: TeamsResponse = plist::from_value(&Value::Dictionary(response))?;

        Ok(response_data)
    }

    /// Returns the teams of the account, reusing the listing of the session
    /// validation instead of asking Apple again.
    pub async fn qh_teams(&self) -> Result<Vec<Team>, Error> {
        if let Some(teams) = self.teams.get() {
            return Ok(teams.clone());
        }

        let teams = self.qh_list_teams().await?.teams;
        Ok(self.teams.get_or_init(|| async { teams }).await.clone())
    }
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TeamsResponse {
    pub teams: Vec<Team>,
    #[serde(flatten)]
    pub meta: QHResponseMeta,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Team {
    pub status: String,
    pub name: String,
    pub team_id: String,
    #[serde(rename = "type")]
    pub _type: String,
    team_agent: Option<TeamMember>,
    memberships: Vec<Membership>,
    current_team_member: TeamMember,
    date_created: Option<Date>,
    xcode_free_only: bool,
    team_provisioning_settings: Option<TeamProvisionSettings>,
}

/// The membership product identifier of an Xcode free provisioning team.
const FREE_MEMBERSHIP_PRODUCT_ID: &str = "fp22";

impl Team {
    /// Reports whether the team is a free (personal team) account, which Apple
    /// limits to 10 App IDs. A team is free when it is an individual team with
    /// exactly one membership of the Xcode free provisioning program; paid
    /// individual and organization teams have no such membership. The check
    /// mirrors SideStore and SideSign, and falls back to the product identifier
    /// for the membership response variants that omit the name.
    pub fn is_free(&self) -> bool {
        if self._type != "Individual" || self.memberships.len() != 1 {
            return false;
        }
        let membership = &self.memberships[0];
        membership.membership_product_id == FREE_MEMBERSHIP_PRODUCT_ID
            || membership
                .name
                .as_deref()
                .is_some_and(|name| name.to_lowercase().contains("free"))
    }
}

#[allow(dead_code)]
#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
struct Membership {
    membership_id: String,
    membership_product_id: String,
    name: Option<String>,
    status: String,
    in_ios_reset_window: Option<bool>,
    in_renewal_window: bool,
    date_start: Option<Date>,
    platform: String,
    delete_devices_on_expiry: bool,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
struct TeamMember {
    team_member_id: String,
    person_id: Integer,
    first_name: String,
    last_name: String,
    email: String,
    developer_status: Option<String>,
    // privileges: ...
    roles: Option<Vec<String>>,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
struct TeamProvisionSettings {
    can_developer_role_register_devices: bool,
    can_developer_role_add_app_ids: bool,
    can_developer_role_update_app_ids: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn team(_type: &str, memberships: Vec<Membership>) -> Team {
        Team {
            status: "active".into(),
            name: "Team".into(),
            team_id: "TEAM".into(),
            _type: _type.into(),
            team_agent: None,
            memberships,
            current_team_member: TeamMember {
                team_member_id: "MEMBER".into(),
                person_id: Integer::from(1),
                first_name: "A".into(),
                last_name: "B".into(),
                email: "a@example.com".into(),
                developer_status: None,
                roles: None,
            },
            date_created: None,
            xcode_free_only: false,
            team_provisioning_settings: None,
        }
    }

    fn membership(product_id: &str, name: Option<&str>) -> Membership {
        Membership {
            membership_id: "MEMBERSHIP".into(),
            membership_product_id: product_id.into(),
            name: name.map(str::to_owned),
            status: "activeNeverExpire".into(),
            in_ios_reset_window: None,
            in_renewal_window: false,
            date_start: None,
            platform: "ios".into(),
            delete_devices_on_expiry: false,
        }
    }

    #[test]
    fn free_team_is_an_individual_with_the_free_membership() {
        let free = team(
            "Individual",
            vec![membership("fp22", Some("Xcode Free Provisioning Program"))],
        );
        assert!(free.is_free());

        // The membership name is the only signal of the older response shape.
        let named_only = team(
            "Individual",
            vec![membership("", Some("Free Provisioning"))],
        );
        assert!(named_only.is_free());

        // The product identifier is the only signal when the name is absent.
        let product_only = team("Individual", vec![membership("fp22", None)]);
        assert!(product_only.is_free());
    }

    #[test]
    fn paid_team_is_not_free() {
        let paid_individual = team(
            "Individual",
            vec![membership("fp40", Some("Apple Developer Program"))],
        );
        assert!(!paid_individual.is_free());

        let organization = team(
            "Company/Organization",
            vec![membership("fp22", Some("Xcode Free Provisioning Program"))],
        );
        assert!(!organization.is_free());

        // A paid team that also joined the free program has two memberships.
        let both = team(
            "Individual",
            vec![
                membership("fp22", Some("Xcode Free Provisioning Program")),
                membership("fp40", Some("Apple Developer Program")),
            ],
        );
        assert!(!both.is_free());

        assert!(!team("Individual", vec![]).is_free());
    }
}
