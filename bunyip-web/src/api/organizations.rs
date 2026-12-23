//! Typed calls to the `/v1/organization/*` surface.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{error_from, ok_data, parse, Api, ApiError};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OrganizationResponse {
    pub id: String,
    pub name: String,
    pub owner_bunyip_user_id: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TeamResponse {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TeamMemberResponse {
    pub team_id: String,
    pub bunyip_user_id: String,
    pub role: String,
    pub joined_at: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OrganizationRefResponse {
    pub id: String,
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MembershipResponse {
    pub organization: OrganizationRefResponse,
    pub role: String,
}

/// GET /v1/organization: `None` means the caller owns no organization.
pub async fn get_my_organization(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Option<OrganizationResponse>, ApiError> {
    let resp = api.get("/organization", cookie).await?;
    if resp.status == 404 {
        return Ok(None);
    }
    if !resp.ok() {
        return Err(error_from(&resp));
    }
    Ok(Some(parse(resp)?))
}

pub async fn create_my_organization(
    api: &Api,
    cookie: Option<&str>,
    name: &str,
) -> Result<OrganizationResponse, ApiError> {
    parse(
        api.post("/organization", cookie, Some(json!({ "name": name })))
            .await?,
    )
}

pub async fn update_my_organization(
    api: &Api,
    cookie: Option<&str>,
    name: &str,
) -> Result<OrganizationResponse, ApiError> {
    parse(
        api.put("/organization", cookie, Some(json!({ "name": name })))
            .await?,
    )
}

pub async fn list_teams(api: &Api, cookie: Option<&str>) -> Result<Vec<TeamResponse>, ApiError> {
    parse(api.get("/organization/teams", cookie).await?)
}

pub async fn create_team(
    api: &Api,
    cookie: Option<&str>,
    name: &str,
    description: Option<&str>,
) -> Result<TeamResponse, ApiError> {
    let mut body = json!({ "name": name });
    if let Some(d) = description {
        body["description"] = Value::String(d.to_string());
    }
    parse(api.post("/organization/teams", cookie, Some(body)).await?)
}

pub async fn update_team(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
    name: Option<&str>,
    description: Option<&str>,
) -> Result<TeamResponse, ApiError> {
    let mut body = json!({});
    if let Some(n) = name {
        body["name"] = Value::String(n.to_string());
    }
    if let Some(d) = description {
        body["description"] = Value::String(d.to_string());
    }
    let path = format!("/organization/teams/{}", urlencoding::encode(id));
    parse(api.put(&path, cookie, Some(body)).await?)
}

pub async fn delete_team(api: &Api, cookie: Option<&str>, id: &str) -> Result<(), ApiError> {
    let path = format!("/organization/teams/{}", urlencoding::encode(id));
    let r = api.delete(&path, cookie, None).await?;
    if !r.ok() {
        return Err(error_from(&r));
    }
    ok_data(&r)?;
    Ok(())
}

pub async fn list_team_members(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
) -> Result<Vec<TeamMemberResponse>, ApiError> {
    let path = format!("/organization/teams/{}/members", urlencoding::encode(id));
    parse(api.get(&path, cookie).await?)
}

pub async fn add_team_member(
    api: &Api,
    cookie: Option<&str>,
    team_id: &str,
    bunyip_user_id: &str,
    role: Option<&str>,
) -> Result<TeamMemberResponse, ApiError> {
    let mut body = json!({ "bunyip_user_id": bunyip_user_id });
    if let Some(r) = role {
        body["role"] = Value::String(r.to_string());
    }
    let path = format!(
        "/organization/teams/{}/members",
        urlencoding::encode(team_id)
    );
    parse(api.post(&path, cookie, Some(body)).await?)
}

pub async fn update_team_member_role(
    api: &Api,
    cookie: Option<&str>,
    team_id: &str,
    user_id: &str,
    role: &str,
) -> Result<TeamMemberResponse, ApiError> {
    let path = format!(
        "/organization/teams/{}/members/{}",
        urlencoding::encode(team_id),
        urlencoding::encode(user_id)
    );
    parse(
        api.put(&path, cookie, Some(json!({ "role": role })))
            .await?,
    )
}

pub async fn remove_team_member(
    api: &Api,
    cookie: Option<&str>,
    team_id: &str,
    user_id: &str,
) -> Result<(), ApiError> {
    let path = format!(
        "/organization/teams/{}/members/{}",
        urlencoding::encode(team_id),
        urlencoding::encode(user_id)
    );
    let r = api.delete(&path, cookie, None).await?;
    if !r.ok() {
        return Err(error_from(&r));
    }
    ok_data(&r)?;
    Ok(())
}

pub async fn list_my_memberships(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<MembershipResponse>, ApiError> {
    parse(api.get("/organizations/me/memberships", cookie).await?)
}

#[cfg(test)]
mod tests {
    /// Every handler bunyip-api mounts under `/organization`
    /// (`bunyip-api/src/routes/organization.rs`) must have a same-named caller
    /// in this file, so a producer endpoint can never again ship with no BFF
    /// client function reaching it (the `get_team` gap this test guards).
    ///
    /// `list_my_memberships` is exempt: it serves federated consumers over
    /// `/organizations/me/memberships`, and the BFF never calls it.
    #[test]
    fn every_mounted_organization_route_has_a_bff_caller() {
        const NOT_CALLED_BY_BFF: &[&str] = &["list_my_memberships"];
        let routes_src = include_str!("../../../bunyip-api/src/routes/organization.rs");
        let client_src = include_str!("organizations.rs");

        let handler_names: Vec<&str> = routes_src
            .split(".to(handlers::")
            .skip(1)
            .map(|chunk| {
                chunk
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .next()
                    .unwrap_or("")
            })
            .filter(|name| !name.is_empty() && !NOT_CALLED_BY_BFF.contains(name))
            .collect();

        assert!(
            !handler_names.is_empty(),
            "expected to find at least one handlers::* route mounted under /organization"
        );

        for name in handler_names {
            let needle = format!("pub async fn {name}(");
            assert!(
                client_src.contains(&needle),
                "bunyip-api mounts /organization route handlers::{name} but \
                 bunyip-web/src/api/organizations.rs has no `{needle}` caller for it"
            );
        }
    }
}
