//! Organization and team handlers.
//!
//! Every handler reads the live `orgs_enabled` flag through
//! [`live_orgs_enabled`] and passes it to the service layer, which returns
//! `AppError::not_found("Organizations feature is disabled")` when the flag
//! is off. Routes stay mounted regardless of the flag; the service's refusal
//! is what turns them into 404s, matching the orgs-gate pattern.

use std::sync::{Arc, RwLock};

use actix_web::{web, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::TierConfig;
use crate::errors::AppError;
use crate::middleware::AuthenticatedUser;
use crate::models::organization::{Organization, Team, TeamMember};
use crate::responses::{get_request_id, success, success_no_data};
use crate::services::{OrganizationService, TeamService};

/// Live read of `orgs_enabled` from the TierConfig lock. Mirrors
/// [`super::live_free_price_id`]: a poisoned lock recovers through
/// `PoisonError::into_inner` and logs, so one unrelated panic does not kill
/// the organization surface.
pub(crate) fn live_orgs_enabled(tier_config: &std::sync::RwLock<TierConfig>) -> bool {
    match tier_config.read() {
        Ok(guard) => guard.orgs_enabled,
        Err(poison) => {
            tracing::error!(
                "TierConfig read lock was poisoned by a previous panic; recovering through poison"
            );
            poison.into_inner().orgs_enabled
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateOrganizationBody {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateOrganizationBody {
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct OrganizationBody {
    pub id: Uuid,
    pub name: String,
    pub owner_bunyip_user_id: Uuid,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl From<Organization> for OrganizationBody {
    fn from(o: Organization) -> Self {
        Self {
            id: o.id,
            name: o.name,
            owner_bunyip_user_id: o.owner_bunyip_user_id,
            created_at: o.created_at,
            updated_at: o.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct TeamBody {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl From<Team> for TeamBody {
    fn from(t: Team) -> Self {
        Self {
            id: t.id,
            organization_id: t.organization_id,
            name: t.name,
            description: t.description,
            created_at: t.created_at,
            updated_at: t.updated_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateTeamBody {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateTeamBody {
    pub name: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TeamMemberBody {
    pub team_id: Uuid,
    pub bunyip_user_id: Uuid,
    pub role: String,
    pub joined_at: chrono::DateTime<chrono::Utc>,
}

impl From<TeamMember> for TeamMemberBody {
    fn from(m: TeamMember) -> Self {
        Self {
            team_id: m.team_id,
            bunyip_user_id: m.bunyip_user_id,
            role: m.role,
            joined_at: m.joined_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AddMemberBody {
    pub bunyip_user_id: Uuid,
    pub role: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateMemberRoleBody {
    pub role: String,
}

pub async fn get_my_organization(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    let org = OrganizationService::get_organization_by_owner(&pool, flag, user.0.sub)
        .await?
        .ok_or_else(|| AppError::not_found("Organization"))?;
    Ok(success(OrganizationBody::from(org), request_id))
}

/// One member of the caller's federated membership list. Mirrors the
/// shape every federated consumer deserializes today, with `id` as a
/// UUID string so a consumer that stores org ids as plain strings does
/// not have to carry a UUID crate.
#[derive(Debug, Serialize)]
pub struct OrgRefBody {
    pub id: String,
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct MembershipBody {
    pub organization: OrgRefBody,
    pub role: String,
}

/// Lowercase + non-alphanumeric to `-` + collapse runs + trim. Enough
/// for a consumer that uses the slug only as a stable display label;
/// uniqueness per org is guaranteed by `id`, not `slug`.
fn slugify(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = true;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.extend(c.to_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

pub async fn list_my_memberships(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    // Bunyip's data model is one org per user, so the membership list
    // has at most one entry: the org the caller owns. Returning a list
    // lets a federated consumer (e.g. drillmark) treat both zero- and
    // many-membership deployments through the same code path.
    let memberships =
        match OrganizationService::get_organization_by_owner(&pool, flag, user.0.sub).await? {
            Some(org) => vec![MembershipBody {
                organization: OrgRefBody {
                    id: org.id.to_string(),
                    slug: slugify(&org.name),
                    name: org.name,
                },
                role: "owner".to_string(),
            }],
            None => Vec::new(),
        };
    Ok(success(memberships, request_id))
}

#[cfg(test)]
mod memberships_tests {
    use super::*;

    #[test]
    fn slugify_lowercases_strips_and_collapses() {
        assert_eq!(slugify("Acme Corp"), "acme-corp");
        assert_eq!(slugify("  Acme   Corp!!!  "), "acme-corp");
        assert_eq!(slugify("Big _ Co."), "big-co");
        assert_eq!(slugify("hello"), "hello");
        assert_eq!(slugify(""), "");
        assert_eq!(slugify("ABC123"), "abc123");
    }

    /// The handler returns a list, not a 404, so a federated consumer
    /// sees `[]` on a caller with no org rather than conflating
    /// "endpoint missing" with "no membership". This is a plain shape
    /// check: build what the handler would serialize in the zero-org
    /// branch and confirm it is an empty list.
    #[test]
    fn zero_memberships_serialises_as_an_empty_list() {
        let memberships: Vec<MembershipBody> = Vec::new();
        let body = serde_json::to_value(&memberships).expect("serialise");
        assert_eq!(body, serde_json::json!([]));
    }

    /// Mirror the one-membership branch so a change to the field names
    /// drifts this test, not the federated consumer in production.
    #[test]
    fn one_membership_carries_id_slug_name_and_role() {
        let membership = MembershipBody {
            organization: OrgRefBody {
                id: "00000000-0000-0000-0000-000000000001".into(),
                slug: slugify("Acme Corp"),
                name: "Acme Corp".into(),
            },
            role: "owner".into(),
        };
        let body = serde_json::to_value(vec![membership]).expect("serialise");
        assert_eq!(
            body,
            serde_json::json!([
                {
                    "organization": {
                        "id": "00000000-0000-0000-0000-000000000001",
                        "slug": "acme-corp",
                        "name": "Acme Corp"
                    },
                    "role": "owner"
                }
            ])
        );
    }
}

pub async fn create_my_organization(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
    body: web::Json<CreateOrganizationBody>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    let org = OrganizationService::create_organization(&pool, flag, user.0.sub, body.name.clone())
        .await?;
    Ok(success(OrganizationBody::from(org), request_id))
}

pub async fn update_my_organization(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
    body: web::Json<UpdateOrganizationBody>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    let org = OrganizationService::update_organization(&pool, flag, user.0.sub, body.name.clone())
        .await?;
    Ok(success(OrganizationBody::from(org), request_id))
}

async fn caller_org_id(
    pool: &PgPool,
    flag: bool,
    owner_bunyip_user_id: Uuid,
) -> Result<Uuid, AppError> {
    OrganizationService::get_organization_by_owner(pool, flag, owner_bunyip_user_id)
        .await?
        .map(|o| o.id)
        .ok_or_else(|| AppError::not_found("Organization"))
}

pub async fn list_teams(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    let org_id = caller_org_id(&pool, flag, user.0.sub).await?;
    let teams = TeamService::list_teams(&pool, flag, org_id, user.0.sub).await?;
    let body: Vec<TeamBody> = teams.into_iter().map(TeamBody::from).collect();
    Ok(success(body, request_id))
}

pub async fn create_team(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
    body: web::Json<CreateTeamBody>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    let org_id = caller_org_id(&pool, flag, user.0.sub).await?;
    let team = TeamService::create_team(
        &pool,
        flag,
        org_id,
        user.0.sub,
        body.name.clone(),
        body.description.clone(),
    )
    .await?;
    Ok(success(TeamBody::from(team), request_id))
}

pub async fn update_team(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
    path: web::Path<Uuid>,
    body: web::Json<UpdateTeamBody>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    let team = TeamService::update_team(
        &pool,
        flag,
        path.into_inner(),
        user.0.sub,
        body.name.clone(),
        body.description.clone(),
    )
    .await?;
    Ok(success(TeamBody::from(team), request_id))
}

pub async fn delete_team(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    TeamService::delete_team(&pool, flag, path.into_inner(), user.0.sub).await?;
    Ok(success_no_data(request_id))
}

pub async fn list_team_members(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    let members = TeamService::list_members(&pool, flag, path.into_inner(), user.0.sub).await?;
    let body: Vec<TeamMemberBody> = members.into_iter().map(TeamMemberBody::from).collect();
    Ok(success(body, request_id))
}

pub async fn add_team_member(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
    path: web::Path<Uuid>,
    body: web::Json<AddMemberBody>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    let member = TeamService::add_member(
        &pool,
        flag,
        path.into_inner(),
        user.0.sub,
        body.bunyip_user_id,
        body.role.clone(),
    )
    .await?;
    Ok(success(TeamMemberBody::from(member), request_id))
}

pub async fn update_team_member_role(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
    path: web::Path<(Uuid, Uuid)>,
    body: web::Json<UpdateMemberRoleBody>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    let (team_id, user_id) = path.into_inner();
    let member = TeamService::update_member_role(
        &pool,
        flag,
        team_id,
        user.0.sub,
        user_id,
        body.role.clone(),
    )
    .await?;
    Ok(success(TeamMemberBody::from(member), request_id))
}

pub async fn remove_team_member(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
    path: web::Path<(Uuid, Uuid)>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let flag = live_orgs_enabled(&tier_config);
    let (team_id, user_id) = path.into_inner();
    TeamService::remove_member(&pool, flag, team_id, user.0.sub, user_id).await?;
    Ok(success_no_data(request_id))
}
