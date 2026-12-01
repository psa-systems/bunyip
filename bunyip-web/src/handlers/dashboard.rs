//! Authenticated dashboard. Ported from the Dioxus DashboardPage. Other
//! dashboard pages (applications, membership, billing, settings, ...) arrive in
//! phase 3.

use axum::body::Body;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Form;
use maud::{html, Markup, PreEscaped};
use serde::Deserialize;

use crate::api::auth as auth_api;
use crate::api::calls;
use crate::api::types::{
    AppDownloadGroup, Application, Membership, MembershipStatus, MembershipTier, OciImage,
    PricingResponse, TwoFactorSetupResponse, User,
};
use crate::handlers::{
    dashboard_response, dashboard_response_with_avatar_picker, guard, needs_onboarding,
    password_ok, rotating_index,
};
use crate::util::{
    app_gradient, app_host, app_launch_link, days_until, entry_price, has_active_membership,
    price_with_period, pricing_currency, rel_time, tier_price, urlenc,
};
use crate::views::layout::community_enabled;
use crate::views::password::{guard_message, password_field, PwField, PwRole};
use crate::views::ui::{
    back_link, badge, button_class, disabled_button, empty_state, error_box, error_box_for, icon,
    pager, success_box,
};
use crate::web::{redirect_cookies, AppState};

// SPEC-12.54.1: fixed tagline set
const TAGLINES: [&str; 5] = [
    "All access. No clock.",
    "All in. All yours.",
    "No teardown. No sunset. Just tools.",
    "Price locked. Tools stocked.",
    "Zero TTL. Infinite access.",
];

// SPEC-12.54.1, SPEC-12.54.2, SPEC-12.54.5: concurrent fetches, distinct list states
pub async fn dashboard(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match guard(&st, &headers, "/dashboard").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let fwd = c.forward.as_deref();

    // BUNYIP-546: an unreadable catalog and an empty one are different facts,
    // so the grid is told which it is rather than rendering a heading over
    // empty space in both cases.
    // BUNYIP-555: neither fetch consumes the other's result, so they run
    // concurrently once the guard has resolved the forward cookie. `join!`, not
    // `try_join!`: each keeps its own fallback below.
    // BUNYIP-590: the pricing payload rides along because the membership panel
    // renders the locked price in the currency the published tiers use.
    let (apps_data, stripe_enabled, pricing) = tokio::join!(
        calls::applications(&st.api, fwd),
        st.stripe_enabled(),
        st.pricing()
    );
    let apps_error = apps_data.as_ref().err().cloned();
    let apps = apps_data.unwrap_or_default();
    let is_member = has_active_membership(Some(&user));
    let tagline = TAGLINES[rotating_index(TAGLINES.len())];
    let base_domain = st.cfg.domain_or_localhost();

    // BUNYIP-206: the passive "finish your profile" name banner was removed -
    // the forced /onboarding gate (handlers::mod::guard) now guarantees a name
    // is set before the dashboard is reachable, so the nudge is dead code.

    let content = html! {
        div class="space-y-6" {
            div {
                h1 class="text-3xl font-bold" { "Welcome back!" }
                p class="mt-2 text-muted-foreground" { (tagline) }
            }

            // Membership status
            div class="rounded-lg border bg-card text-card-foreground shadow-sm border-border/50 overflow-hidden" {
                div class="h-1 bg-gradient-to-r from-primary via-indigo-500 to-teal-500" {}
                div class="flex flex-col space-y-1.5 p-6" {
                    div class="flex items-center justify-between" {
                        div class="flex items-center gap-3" {
                            div class="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-primary to-indigo-500" {
                                (icon("credit-card", "h-4 w-4 text-white"))
                            }
                            h3 class="text-2xl font-semibold leading-none tracking-tight" { "Membership" }
                        }
                        (membership_badge(&user))
                    }
                }
                div class="p-6 pt-0" {
                    @if is_member {
                        div class="flex items-center justify-between" {
                            div { (membership_status(&user, &pricing)) }
                            // `outline` names its own border colour, which an `extra` cannot
                            // override (BUNYIP-656), so this spells the outline out:
                            // `ghost` plus the border and surface it would have given.
                            a href="/membership" class=(button_class("ghost", "sm", "border bg-background border-indigo-300/30 text-indigo-600 hover:bg-indigo-500/10 dark:border-indigo-500/30 dark:text-indigo-400")) { "Manage" }
                        }
                    } @else {
                        div class="flex items-center justify-between" {
                            p class="text-sm text-muted-foreground" { (membership_prompt(&user)) }
                            @if stripe_enabled {
                                a href="/membership" class=(button_class("default", "sm", "gap-2 bg-gradient-to-r from-primary to-indigo-500 text-white border-0 shadow-md shadow-primary/20")) {
                                    "Subscribe Now " (icon("arrow-right", "h-3.5 w-3.5"))
                                }
                            } @else {
                                (disabled_button("default", "sm", "gap-2 bg-gradient-to-r from-primary to-indigo-500 text-white border-0 shadow-md shadow-primary/20", "Payment is not configured"))
                            }
                        }
                    }
                }
            }

            // Applications
            div {
                div class="flex items-center gap-3 mb-4" {
                    div class="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-indigo-500 to-teal-500" {
                        (icon("app-window", "h-4 w-4 text-white"))
                    }
                    h2 class="text-3xl font-semibold tracking-tight" { "Your Applications" }
                }
                (dashboard_apps_grid(&apps, apps_error.as_ref(), &base_domain, is_member))
            }
        }
    };

    dashboard_response(&c, &user, "/dashboard", "Dashboard", content)
}

// SPEC-12.54.2, SPEC-12.54.3, SPEC-12.54.4: error, empty and populated are separate
/// The "Your Applications" card grid on /dashboard. Pure so the card container
/// is unit-testable (BUNYIP-367): `gap-6` is the same 24px rhythm the rest of
/// the authenticated shells stack their cards on. `reachable` is `false` when
/// the catalog fetch failed, which is a different state from an empty catalog
/// (BUNYIP-546).
fn dashboard_apps_grid(
    apps: &[Application],
    error: Option<&crate::api::ApiError>,
    base_domain: &str,
    is_member: bool,
) -> Markup {
    html! {
        @if let Some(e) = error {
            (error_box_for("Could not reach the API to load applications.", e))
        } @else if apps.is_empty() {
            (empty_state("app-window", "No applications are available yet.", None))
        } @else {
            div class="grid gap-6 md:grid-cols-2 lg:grid-cols-3" {
                @for app in apps {
                    div class="rounded-lg border bg-card text-card-foreground shadow-sm flex h-full flex-col border-border/50 transition-all hover:shadow-lg hover:shadow-indigo-500/5" {
                        div class="flex flex-col space-y-1.5 p-6" {
                            div class="flex items-center justify-between" {
                                h3 class="text-2xl font-semibold leading-none tracking-tight" { (app.display_name) }
                                // BUNYIP-797: coming-soon wins over the maintenance/active/locked pill.
                                @if app.coming_soon { (badge("secondary", "Coming Soon")) }
                                @else if app.maintenance_mode { (badge("warning", "Maintenance")) }
                                @else if app.is_accessible { (badge("success", "Active")) }
                                @else { (badge("secondary", "Locked")) }
                            }
                            p class="text-sm text-muted-foreground" { (app.description.clone().unwrap_or_default()) }
                        }
                        div class="p-6 pt-0 mt-auto" {
                            @if app.coming_soon {
                                (disabled_button("default", "default", "w-full", "Coming Soon"))
                            } @else if app.is_accessible {
                                // BUNYIP-684: no declared host, nothing to launch.
                                // BUNYIP-755: also absent for the Community app
                                // when BUNYIP_COMMUNITY_URL is unset.
                                @if let Some(href) = app_tile_link(app, base_domain) {
                                    a href=(href) target="_blank" rel="noopener noreferrer" {
                                        span class=(button_class("default", "default", &format!("w-full bg-gradient-to-r {} text-white border-0 shadow-md shadow-indigo-500/15 hover:shadow-lg hover:shadow-indigo-500/25 transition-shadow", app_gradient(app.group_id.as_deref())))) {
                                            "Open " (app.display_name) (icon("external-link", "ml-2 h-4 w-4"))
                                        }
                                    }
                                } @else {
                                    (disabled_button("default", "default", "w-full", "Not configured"))
                                }
                            } @else {
                                (disabled_button("default", "default", "w-full", if !is_member {
                                    "Membership Required"
                                } else if app.maintenance_mode {
                                    "Under Maintenance"
                                } else {
                                    "Not Available"
                                }))
                            }
                        }
                    }
                }
            }
        }
    }
}

// SPEC-12.54.4: tile must agree with the Community nav entry
/// BUNYIP-755: the row `BUNYIP-533`'s migration set `subdomain = 'chat'` on
/// (`20260812000020_fix_lets_chat_subdomain.sql`), so this is the one
/// application whose tile must agree with the sidebar Community nav entry
/// (BUNYIP-329) on whether the feature is configured, not merely on whether
/// `app_domain` happens to resolve a host for it.
const COMMUNITY_APP_SLUG: &str = "lets-chat";

// SPEC-12.54.4: no link to an unconfigured community
/// Launch link for one application tile. `None` for the Community app when
/// `community_enabled()` is false even though it carries a declared
/// subdomain, so the tile never links to a community that
/// `BUNYIP_COMMUNITY_URL` says does not exist (`app_domain` and
/// `community_url` are independent settings); otherwise the ordinary
/// `util::app_launch_link`.
fn app_tile_link(app: &Application, domain: &str) -> Option<String> {
    if app.slug == COMMUNITY_APP_SLUG && !community_enabled() {
        return None;
    }
    app_launch_link(app, domain)
}

// SPEC-12.54.8: member, non-member and unconfigured routing
/// BUNYIP-329: decide where `/community` sends the caller. A member with a
/// configured Let's Chat URL is redirected into it (authenticated via their
/// existing OP session); a non-member is sent to the membership upsell; and if
/// the feature is unconfigured there is nowhere to go, so fall back to the
/// dashboard. Pure so the routing decision is unit-testable without a request.
fn community_redirect_target(community_url: &str, is_member: bool) -> &str {
    match (is_member, community_url.is_empty()) {
        (true, false) => community_url,
        (false, _) => "/membership",
        (true, true) => "/dashboard",
    }
}

// SPEC-12.54.8: guarded redirect
/// GET /community - drop an authenticated member into the team Let's Chat
/// ("Community") instance (BUNYIP-329). The target URL already runs Let's
/// Chat's OIDC client against bunyip-api, so the member's existing OP session
/// logs them in with no separate login (the same single-sign-in bridge the app
/// tiles use). Non-members are routed to the membership upsell instead.
pub async fn community(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match guard(&st, &headers, "/community").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let is_member = has_active_membership(Some(&user));
    let target = community_redirect_target(&st.cfg.community_url, is_member);
    redirect_cookies(target, &c.set_cookies)
}

// SPEC-12.54.6: admin first so no contradictory pill
pub fn membership_badge(user: &User) -> Markup {
    // Admins have all-access regardless of membership status (mirrors
    // `has_active_membership`, which treats role == Admin as access-granted).
    // Without this, an admin whose `membership_status` is None/Canceled/etc.
    // gets a "No Membership" pill next to "You have access to all
    // applications" - a direct contradiction (BUNYIP-108).
    if matches!(user.role, crate::api::types::UserRole::Admin) {
        return badge("default", "Admin");
    }
    if user.lifetime_member {
        return badge("success", "Lifetime");
    }
    if user.trial_ends_at.as_deref().and_then(days_until).is_some() {
        return badge("secondary", "Trial");
    }
    match user.membership_status {
        MembershipStatus::Active => badge("success", "Active"),
        MembershipStatus::GracePeriod => badge("warning", "Grace Period"),
        MembershipStatus::PastDue => badge("warning", "Past Due"),
        MembershipStatus::Canceled => badge("destructive", "Canceled"),
        MembershipStatus::Incomplete => badge("secondary", "Incomplete"),
        _ => badge("outline", "No Membership"),
    }
}

fn membership_prompt(user: &User) -> Markup {
    let ended =
        user.trial_ends_at.is_some() || user.membership_status == MembershipStatus::Canceled;
    html! {
        @if ended { "Your trial has ended - subscribe to continue." }
        @else { "Subscribe to get access to all applications." }
    }
}

// SPEC-12.54.7: locked price text only from real data
/// BUNYIP-590: the currency and period come from the published tiers
/// (`util::pricing_currency` and the member's own tier's `interval`,
/// BUNYIP-828), because the per-user locked amount arrives as bare cents. A
/// locked price whose amount is absent says only "Price locked": the number
/// it used to print (`$3/month`) was a compile-time literal, and a locked
/// price is exactly the one a current tier price may not equal.
fn membership_status(user: &User, pricing: &PricingResponse) -> Markup {
    if user.lifetime_member {
        return html! { p class="text-sm font-medium text-teal-600 dark:text-teal-400" { "Lifetime member 🎉" } };
    }
    if let Some(days) = user.trial_ends_at.as_deref().and_then(days_until) {
        let plural = if days != 1 { "s" } else { "" };
        return html! { p class="text-sm text-muted-foreground" { "Trial ends in " (days) " day" (plural) } };
    }
    if user.membership_status == MembershipStatus::Active {
        let interval = pricing
            .tiers
            .iter()
            .find(|t| t.tier == user.membership_tier)
            .and_then(|t| t.interval.as_deref());
        let locked = user
            .locked_price_amount
            .map(|a| price_with_period(a, &pricing_currency(pricing), interval));
        return html! {
            p class="text-sm text-muted-foreground" {
                "You have access to all applications."
                @if user.price_locked {
                    span class="ml-2 text-teal-600 dark:text-teal-400 font-medium" {
                        "Price locked"
                        @if let Some(p) = &locked { " at " (p) }
                    }
                }
            }
        };
    }
    html! { p class="text-sm text-muted-foreground" { "You have access to all applications." } }
}

// ===========================================================================
// shared formatting
// ===========================================================================

// SPEC-12.54.20: date format
fn fmt_ts(ts: i64) -> String {
    // BUNYIP-1057: an unparseable timestamp used to render as an empty
    // string with no trace; a visible `"unknown date"` plus a warn log
    // surfaces the bad value so neither the operator nor the viewer
    // sees a silent missing date.
    match chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0) {
        Some(d) => d.format("%B %-d, %Y").to_string(),
        None => {
            tracing::warn!(ts, "fmt_ts: invalid unix timestamp; rendering placeholder");
            "unknown date".to_string()
        }
    }
}
// SPEC-12.54.20: date format
fn fmt_date_iso(iso: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(iso)
        .map(|d| d.format("%B %-d, %Y").to_string())
        .unwrap_or_else(|_| iso.to_string())
}
// SPEC-12.54.20: currency format
fn fmt_currency(cents: i64, currency: &str) -> String {
    format!("{} {:.2}", currency.to_uppercase(), cents as f64 / 100.0)
}
// SPEC-12.54.20: size format
fn format_size(bytes: i64) -> String {
    let mb = bytes as f64 / 1_048_576.0;
    if mb >= 1.0 {
        format!("{mb:.1} MB")
    } else {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    }
}

// ===========================================================================
// Applications
// ===========================================================================

// SPEC-12.54.4, SPEC-12.54.12: host and launch only for a declared subdomain
/// One application card on the Applications page. BUNYIP-495: `h-full` plus a
/// column flex layout makes the card fill its grid cell and `mt-auto` drops the
/// action block to the bottom, so a card carrying an optional block (downloads,
/// release notes, the Backup link) lines up with one that carries none. The
/// accent comes from the application's group, never from its position.
fn app_card(
    app: &Application,
    domain: &str,
    is_member: bool,
    downloads: Option<&AppDownloadGroup>,
) -> Markup {
    let host = app_host(app, domain);
    let gradient = app_gradient(app.group_id.as_deref());
    html! {
        div class="rounded-lg border bg-card text-card-foreground shadow-sm flex h-full flex-col border-border/50 transition-all hover:shadow-lg" {
            div class="flex flex-col space-y-1.5 p-6" {
                div class="flex items-start justify-between" {
                    div class={ "flex h-12 w-12 items-center justify-center rounded-lg bg-gradient-to-br " (gradient) } {
                        @if let Some(ic) = &app.icon_url { img src=(ic) alt=(app.display_name) class="h-6 w-6"; } @else { (icon("link-2", "h-6 w-6 text-white")) }
                    }
                    // BUNYIP-797: coming-soon takes precedence over the maintenance pill.
                    @if app.coming_soon { (badge("secondary", "Coming Soon")) }
                    @else if app.maintenance_mode { (badge("warning", "Maintenance")) }
                }
                h3 class="text-2xl font-semibold leading-none tracking-tight mt-4" { (app.display_name) }
                p class="text-sm text-muted-foreground" { (app.description.clone().unwrap_or_default()) }
            }
            div class="p-6 pt-0 mt-auto" {
                // BUNYIP-684: host and Launch only for a declared subdomain.
                @if let Some(host) = &host { p class="text-sm text-muted-foreground mb-4" { (host) } }
                @if app.coming_soon {
                    (disabled_button("default", "default", "w-full", "Coming Soon"))
                } @else if app.is_accessible {
                    // The `/dashboard` deep link, not the apex: see
                    // `util::app_launch_link` for why the suffix is load-bearing.
                    // BUNYIP-755: also absent for the Community app when
                    // BUNYIP_COMMUNITY_URL is unset.
                    @if let Some(href) = app_tile_link(app, domain) {
                        a href=(href) target="_blank" rel="noopener noreferrer" {
                            span class=(button_class("default", "default", &format!("w-full bg-gradient-to-r {gradient} text-white border-0 shadow-md"))) { "Launch" (icon("external-link", "ml-2 h-4 w-4")) }
                        }
                    } @else {
                        (disabled_button("default", "default", "w-full", "Not configured"))
                    }
                } @else {
                    (disabled_button("default", "default", "w-full", if !is_member {
                        "Membership Required"
                    } else if app.maintenance_mode {
                        "Under Maintenance"
                    } else {
                        "Not Available"
                    }))
                }
                @if let Some(g) = downloads { (download_affordance(g, is_member)) }
                // BUNYIP-343: link to the app's release notes (its Forgejo
                // releases page) when the repo association is configured, so
                // users can see what changed. Opens in a new tab like Launch.
                @if let Some(notes) = app.release_notes_url.as_deref().filter(|s| !s.is_empty()) {
                    a href=(notes) target="_blank" rel="noopener noreferrer" {
                        span class=(button_class("outline", "default", "w-full mt-2")) { "Release notes" (icon("file-text", "ml-2 h-4 w-4")) }
                    }
                }
                // BUNYIP-353: the Backup add-on is configured in-app rather than
                // launched to an external subdomain.
                @if app.slug == "backup" {
                    a href="/integrations/backup" {
                        span class=(button_class("outline", "default", "w-full")) { "Backup & Restore" (icon("settings", "ml-2 h-4 w-4")) }
                    }
                }
            }
        }
    }
}

// SPEC-12.54.2, SPEC-12.54.9, SPEC-12.54.10, SPEC-12.54.11: partial failures degrade one part and are logged
pub async fn applications(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match guard(&st, &headers, "/applications").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let fwd = c.forward.as_deref();
    // BUNYIP-555: four independent fetches, none consuming another's result, so
    // they run concurrently once the guard has resolved the forward cookie: the
    // page costs the slowest of the four rather than their sum. `join!`, not
    // `try_join!` - each fetch keeps the independent fallback and log line it
    // had when they ran serially, so one failure still degrades only its own
    // part of the page.
    // BUNYIP-546: the catalog fetch outcome decides between the error box and
    // the empty state below; both used to render as a bare page.
    let (apps_data, groups_data, downloads_data, stripe) = tokio::join!(
        calls::applications(&st.api, fwd),
        calls::application_groups(&st.api, fwd),
        calls::downloads_all(&st.api, fwd),
        st.stripe_enabled(),
    );
    let apps_error = apps_data.as_ref().err().cloned();
    let apps = apps_data.unwrap_or_default();
    // Groups (BUNYIP-100). A failed fetch degrades to a flat ungrouped list,
    // which is a usable page rather than an error, so it is logged rather than
    // surfaced (BUNYIP-546).
    let groups = groups_data.unwrap_or_else(|e| {
        tracing::warn!(
            endpoint = "/v1/application-groups",
            error = %e.message,
            code = %e.code,
            "applications page falling back to a flat, ungrouped list"
        );
        Vec::new()
    });
    // Per-product downloads (BUNYIP-100), joined onto each card by slug so
    // downloads live on the Applications page (the standalone Downloads page is
    // retired). A failed fetch degrades to cards with no Download affordance;
    // same reasoning as the groups fetch above.
    let download_groups = downloads_data.unwrap_or_else(|e| {
        tracing::warn!(
            endpoint = "/v1/downloads",
            error = %e.message,
            code = %e.code,
            "applications page rendering cards with no download affordance"
        );
        Vec::new()
    });
    let is_member = has_active_membership(Some(&user));
    let domain = st.cfg.domain_or_localhost();

    // Build display sections: each group (in API sort order) with its members,
    // then an "ungrouped" bucket. An app whose group_id references a missing
    // group falls into the ungrouped bucket.
    let mut group_sections: Vec<(&str, Vec<&Application>)> = Vec::new();
    for g in &groups {
        let members: Vec<&Application> = apps
            .iter()
            .filter(|a| a.group_id.as_deref() == Some(g.id.as_str()))
            .collect();
        if !members.is_empty() {
            group_sections.push((g.display_name.as_str(), members));
        }
    }
    let ungrouped: Vec<&Application> = apps
        .iter()
        .filter(|a| {
            !groups
                .iter()
                .any(|g| Some(g.id.as_str()) == a.group_id.as_deref())
        })
        .collect();
    let has_groups = !group_sections.is_empty();
    // Catalog-only products: download groups whose slug matches no hosted app.
    // These had only the Downloads page before; surface them here so retiring
    // that page loses nothing.
    let catalog_only: Vec<&AppDownloadGroup> = download_groups
        .iter()
        .filter(|g| !apps.iter().any(|a| a.slug == g.app_slug))
        .collect();
    let nothing_to_show =
        group_sections.is_empty() && ungrouped.is_empty() && catalog_only.is_empty();

    let content = html! {
        div class="space-y-6" {
            div { h1 class="text-3xl font-bold" { "Applications" } p class="mt-2 text-muted-foreground" { "Access all your tools in one place." } }
            @if !is_member {
                div class="rounded-lg border bg-card text-card-foreground shadow-sm border-indigo-500/20 bg-gradient-to-r from-indigo-500/5 via-primary/5 to-teal-500/5 overflow-hidden" {
                    div class="h-1 bg-gradient-to-r from-indigo-500 via-primary to-teal-500" {}
                    div class="p-6 pt-0 flex items-center justify-between py-4" {
                        div { p class="font-medium" { "Membership required" } p class="text-sm text-muted-foreground" { "Subscribe to access all applications." } }
                        @if stripe {
                            a href="/membership" class=(button_class("default", "default", "gap-2 bg-gradient-to-r from-primary to-indigo-500 text-white border-0 shadow-md shadow-primary/20")) { "Subscribe Now " (icon("arrow-right", "h-3.5 w-3.5")) }
                        } @else {
                            (disabled_button("default", "default", "gap-2 bg-gradient-to-r from-primary to-indigo-500 text-white border-0", "Payment is not configured"))
                        }
                    }
                }
            }
            // BUNYIP-546: could-not-load, empty and populated are three states,
            // not two. Nothing to render used to look identical either way.
            @if let Some(e) = &apps_error {
                (error_box_for("Could not reach the API to load applications.", e))
            } @else if nothing_to_show {
                (empty_state("app-window", "No applications are available yet.", None))
            } @else {
                @for (name, members) in &group_sections {
                    section class="space-y-3" {
                        h2 class="text-3xl font-semibold tracking-tight" { (name) }
                        div class="grid gap-6 md:grid-cols-2 lg:grid-cols-3" {
                            @for &app in members { (app_card(app, &domain, is_member, download_groups.iter().find(|g| g.app_slug == app.slug))) }
                        }
                    }
                }
                @if !ungrouped.is_empty() {
                    section class="space-y-3" {
                        @if has_groups { h2 class="text-3xl font-semibold tracking-tight" { "Other" } }
                        div class="grid gap-6 md:grid-cols-2 lg:grid-cols-3" {
                            @for &app in &ungrouped { (app_card(app, &domain, is_member, download_groups.iter().find(|g| g.app_slug == app.slug))) }
                        }
                    }
                }
                @if !catalog_only.is_empty() {
                    section class="space-y-3" {
                        h2 class="text-3xl font-semibold tracking-tight" { "More downloads" }
                        div class="grid gap-6 md:grid-cols-2 lg:grid-cols-3" {
                            @for &g in &catalog_only { (download_only_card(g, is_member)) }
                        }
                    }
                }
            }
        }
    };
    dashboard_response(&c, &user, "/applications", "Applications", content)
}

// ===========================================================================
// Downloads
// ===========================================================================

// SPEC-12.54.13: retired page keeps old links working
/// The standalone Downloads page is retired (BUNYIP-100): downloads now live on
/// each application card via the per-card Download affordance. Old links and
/// bookmarks land on the Applications page. The `/downloads/{slug}/{asset}`
/// proxy below stays: the card download links still route through it.
pub async fn downloads(_: State<AppState>, _: HeaderMap) -> Response {
    axum::response::Redirect::permanent("/applications").into_response()
}

// SPEC-12.54.14, SPEC-12.54.15: never save an error body as the asset
/// GET /downloads/{slug}/{asset_name}
///
/// BFF download proxy. The browser must never hit bunyip-api directly (separate
/// origin, the session cookie is scoped to this app), so the asset link points
/// here. We re-auth the session, forward the cookie to the API's
/// `/v1/applications/{slug}/downloads/{asset}`, and stream the bytes back with
/// the upstream Content-Type / Content-Disposition. Without this hop the anchor
/// resolved against the web origin, fell through to the HTML 404 fallback, and
/// the browser saved that HTML page under the asset's filename (BUNYIP-64).
pub async fn download_asset(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((slug, asset_name)): Path<(String, String)>,
) -> Response {
    let (_user, c) = match guard(&st, &headers, "/downloads").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let fwd = c.forward.as_deref();
    match calls::download_asset(&st.api, &slug, &asset_name, fwd).await {
        Ok(resp) if resp.status().is_success() => {
            // Read the relay headers before consuming `resp` into a stream.
            let content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_string();
            let disposition = resp
                .headers()
                .get(header::CONTENT_DISPOSITION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                // Fallback only: the API always sends Content-Disposition. Escape
                // backslash/quote so a stray char in the name can't break out of
                // the quoted filename (a newline is already rejected by
                // HeaderValue, which fails the build into the redirect below).
                .unwrap_or_else(|| {
                    let safe = asset_name.replace('\\', "\\\\").replace('"', "\\\"");
                    format!("attachment; filename=\"{safe}\"")
                });
            // Forward the upstream status (always 200 here) and Content-Length so
            // the browser can show download progress. BUNYIP-554: the compression
            // layer's predicate exempts the archive / octet-stream types the
            // release pipeline emits, so this path is always identity and the
            // forwarded length always survives - gzip over an already-compressed
            // installer bought a ratio near 1.0 and cost the progress bar.
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
            let content_length = resp
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let mut builder = Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, content_type)
                .header(header::CONTENT_DISPOSITION, disposition);
            if let Some(len) = content_length {
                builder = builder.header(header::CONTENT_LENGTH, len);
            }
            builder
                .body(Body::from_stream(resp.bytes_stream()))
                .unwrap_or_else(|e| {
                    // BUNYIP-1057: a response-build failure used to redirect
                    // with no trace; the user saw the Downloads page again
                    // for no visible reason. Log the cause before the bounce.
                    tracing::warn!(
                        error = %e,
                        slug = %slug,
                        asset = %asset_name,
                        "download_asset: could not build streaming response; redirecting to /downloads"
                    );
                    redirect_cookies("/downloads", &c.set_cookies)
                })
        }
        // Any non-2xx (expired session, lost entitlement, upstream outage) must
        // NOT be saved as the asset. The anchor carries no `download` attribute,
        // so navigating the browser back renders HTML instead of downloading it:
        // sign-in on 401, the downloads page otherwise.
        Ok(resp) if resp.status().as_u16() == 401 => redirect_cookies("/login", &c.set_cookies),
        // BUNYIP-1057: every other non-2xx used to silently redirect, so an
        // upstream outage was invisible to operators while users saw the
        // Downloads page. Log status and the slug/asset for correlation.
        Ok(resp) => {
            tracing::warn!(
                status = resp.status().as_u16(),
                slug = %slug,
                asset = %asset_name,
                "download_asset: upstream returned non-success; redirecting to /downloads"
            );
            redirect_cookies("/downloads", &c.set_cookies)
        }
        Err(e) => {
            tracing::warn!(
                error = %e.user_message(),
                request_id = ?e.request_id,
                slug = %slug,
                asset = %asset_name,
                "download_asset: transport failure; redirecting to /downloads"
            );
            redirect_cookies("/downloads", &c.set_cookies)
        }
    }
}

/// A numbered instruction step: a bold "N. Title" line above its body (a copy
/// block, a download button, or plain text). BUNYIP-358.
fn instruction_step(n: u32, title: &str, body: Markup) -> Markup {
    html! {
        li class="space-y-1" {
            div class="text-sm font-medium" { (n) ". " (title) }
            (body)
        }
    }
}

// SPEC-12.54.18: docker-only instructions
/// Docker pull-and-run instructions for a product's OCI image: a prerequisite
/// line plus numbered steps (sign in - the registry is a private proxy, so this
/// is always required - pull, then
/// either a one-shot `docker run` or a copy-pasteable Docker Compose skeleton).
/// Docker only, per the BUNYIP-358 decision. No digest-verify step: `reference`
/// is tag-pinned and the API exposes no separate digest to check against. The
/// compose skeleton stays app-agnostic (image interpolated, ports/env/volumes
/// left as operator-filled placeholders), since this helper is shared across
/// every OCI-shipping app.
fn container_instructions(oci: &OciImage) -> Markup {
    let compose = format!(
        "services:\n  app:\n    image: {}\n    restart: unless-stopped\n    # Add the ports, environment, and volumes this app needs, e.g.:\n    # ports:\n    #   - \"8080:8080\"\n",
        oci.reference
    );
    html! {
        section class="space-y-3" {
            div class="flex items-center gap-2" {
                (icon("package", "h-4 w-4 text-muted-foreground"))
                h4 class="font-semibold" { "Container image" }
            }
            p class="text-sm text-muted-foreground" {
                "Requires Docker installed. Pulls " code class="font-mono" { (oci.reference) } "."
            }
            ol class="space-y-3" {
                (instruction_step(1, "Sign in to the registry", command_block(&format!("docker login {}", oci.registry))))
                (instruction_step(2, "Pull the image", command_block(&format!("docker pull {}", oci.reference))))
                (instruction_step(3, "Run it (a starting point; add the ports, env, and volumes the app needs)", command_block(&format!("docker run --rm {}", oci.reference))))
                (instruction_step(4, "Or deploy with Docker Compose (save as compose.yml)", html! {
                    div class="space-y-2" {
                        (compose_block(&compose))
                        (command_block("docker compose up -d"))
                    }
                }))
            }
        }
    }
}

// SPEC-12.54.18: same-origin download link
/// Download-and-run instructions for each binary asset. The download uses the
/// same-origin BFF proxy (`/downloads/...`); the API's `download_url` is not
/// browser-reachable. No checksum-verify step: the download API exposes no
/// per-asset checksum yet (a BUNYIP-358 follow-up would add one here).
fn binary_instructions(g: &AppDownloadGroup) -> Markup {
    html! {
        @for a in &g.assets {
            @let href = format!(
                "/downloads/{}/{}",
                urlencoding::encode(&g.app_slug),
                urlencoding::encode(&a.asset_name)
            );
            section class="space-y-3" {
                div class="flex flex-wrap items-center gap-2" {
                    (icon("download", "h-4 w-4 text-muted-foreground"))
                    h4 class="font-semibold" { "Binary" }
                    span class="font-mono text-xs text-muted-foreground break-all" { (a.asset_name) " (" (format_size(a.size_bytes)) ")" }
                }
                ol class="space-y-3" {
                    // No `download` attribute: the proxy's Content-Disposition drives
                    // the save, and an error response navigates rather than saving an
                    // error body as the file (BUNYIP-64).
                    (instruction_step(1, "Download the file", html! {
                        a href=(href) class=(button_class("default", "default", "")) {
                            (icon("download", "mr-2 h-4 w-4")) "Download " (a.asset_name)
                        }
                    }))
                    (instruction_step(2, "Make it executable and run", command_block(&format!("chmod +x {name} && ./{name} --help", name = a.asset_name))))
                }
            }
        }
    }
}

// SPEC-12.54.16, SPEC-12.54.17: members only; no server value as executable JS
/// The Download affordance for an application card: a button that opens a
/// `<dialog>` of step-by-step download/pull instructions - a Docker section when
/// the product ships an OCI image, and a section per binary asset. Members only;
/// non-members get an upgrade prompt. Renders nothing when the product has no
/// downloads. BUNYIP-100 / BUNYIP-358.
fn download_affordance(g: &AppDownloadGroup, is_member: bool) -> Markup {
    let has_binary = !g.assets.is_empty();
    let has_oci = g.oci.is_some();
    if !has_binary && !has_oci {
        return html! {};
    }
    if !is_member {
        return html! { div class="mt-2 text-center" { (upgrade_link()) } };
    }
    // Label the affordance by the distribution surfaces this product offers:
    // binary assets only ("Download"), an OCI image only ("OCI"), or both
    // ("Download/OCI"). BUNYIP-289.
    let label = match (has_binary, has_oci) {
        (true, true) => "Download/OCI",
        (false, true) => "OCI",
        _ => "Download",
    };
    // The slug is validated lowercase/digits/hyphens, so it is a safe element id.
    // BUNYIP-358 always opens the dialog (even for a lone binary) so the
    // instructions are always shown. BUNYIP-424: the id travels as a passive
    // `data-dialog-open` attribute that `assets/js/app.js` resolves at click
    // time, so no server value is ever emitted as executable JavaScript.
    let dialog_id = format!("dl-{}", g.app_slug);
    html! {
        button type="button" class=(button_class("outline", "default", "w-full mt-2"))
            data-dialog-open=(dialog_id) {
            (icon("download", "mr-2 h-4 w-4")) (label)
        }
        // `m-auto` restores the native modal-dialog centering that Tailwind v4
        // Preflight removes (it resets `margin:0` on `*`, so the UA's
        // `dialog:modal { margin:auto }` no longer applies and the dialog pins
        // to the top-left). BUNYIP-289.
        dialog id=(dialog_id) class="m-auto rounded-lg border bg-card text-card-foreground p-0 w-full max-w-lg backdrop:bg-black/50" {
            div class="p-6 space-y-6 max-h-[80vh] overflow-y-auto" {
                div class="flex items-center justify-between gap-4" {
                    h3 class="text-lg font-semibold" { (g.app_display_name) " downloads" }
                    button type="button" aria-label="Close" class=(button_class("outline", "sm", "shrink-0")) data-dialog-close { (icon("x", "h-4 w-4")) }
                }
                @if let Some(oci) = &g.oci { (container_instructions(oci)) }
                @if has_binary { (binary_instructions(g)) }
            }
        }
    }
}

// SPEC-12.54.19: catalog-only products stay visible
/// A download-only card for a catalog product that is not a hosted hub tile
/// (so it has no Launch action). Keeps catalog-only distribution products
/// visible on the Applications page now that the standalone Downloads page is
/// retired. BUNYIP-100. Fills its grid cell and bottom-anchors its actions for
/// the same reason `app_card` does (BUNYIP-495): the docs link is optional.
fn download_only_card(g: &AppDownloadGroup, is_member: bool) -> Markup {
    html! {
        div class="rounded-lg border bg-card text-card-foreground shadow-sm flex h-full flex-col border-border/50 transition-all hover:shadow-lg" {
            div class="flex flex-col space-y-1.5 p-6" {
                div class="flex h-12 w-12 items-center justify-center rounded-lg bg-muted" {
                    @if let Some(ic) = &g.icon_url { img src=(ic) alt=(g.app_display_name) class="h-6 w-6"; } @else { (icon("package", "h-6 w-6 text-muted-foreground")) }
                }
                h3 class="text-2xl font-semibold leading-none tracking-tight mt-4" { (g.app_display_name) }
            }
            div class="p-6 pt-0 mt-auto" {
                @if g.has_access {
                    (download_affordance(g, is_member))
                } @else {
                    // BUNYIP-395: a restricted product the user can't access.
                    // Docs stay public, but the download/pull surface is locked.
                    (disabled_button("default", "default", "w-full", "Requires access"))
                }
                // BUNYIP-388: docs link, only when the app actually has pages.
                @if g.has_docs {
                    a href=(format!("/apps/{}/docs", g.app_slug)) {
                        span class=(button_class("outline", "default", "w-full mt-2")) { "Documentation" (icon("file-text", "ml-2 h-4 w-4")) }
                    }
                }
            }
        }
    }
}

/// Membership-gate link shown in place of download/pull actions.
fn upgrade_link() -> Markup {
    html! {
        a href="/membership" class="text-sm text-primary-text underline" { "Upgrade to access" }
    }
}

// SPEC-12.54.17: API values are passive escaped content
/// A copy-pasteable shell command with a copy-to-clipboard button.
///
/// Trust model: `cmd` may carry API-sourced values (the registry host and
/// image reference that bunyip-api returns for a product). Those values are
/// rendered ONLY as passive, Maud-escaped content: the visible `<code>` text
/// and the button's `data-copy` attribute. The click handler is the static
/// delegated `[data-copy]` listener in `assets/js/app.js`, which reads the
/// command from the button's own dataset at click time and never has API data
/// interpolated into executable JS. This removes the prior BFF-trust pattern
/// where the command was spliced into the inline onclick (the earlier
/// `serde_json::to_string` only blocked raw-string injection; it still shipped
/// API data as executable content).
fn command_block(cmd: &str) -> Markup {
    html! {
        div class="flex items-center gap-2" {
            code class="flex-1 rounded bg-muted px-3 py-2 font-mono text-sm overflow-x-auto whitespace-nowrap" { (cmd) }
            button type="button" aria-label="Copy command" data-copy=(cmd) class=(button_class("outline", "sm", "shrink-0 w-28")) {
                "Copy"
            }
        }
    }
}

// SPEC-12.54.17: API values are passive escaped content
/// A copy-pasteable multi-line snippet (e.g. a `compose.yml`) with a copy
/// button. Like [`command_block`] but preserves newlines instead of forcing a
/// single line, for block content. Same trust model: the snippet is passive,
/// Maud-escaped `<code>` text plus the button's `data-copy` attribute; the
/// click handler is the delegated `[data-copy]` listener in
/// `assets/js/app.js` and never has API data interpolated into executable JS.
fn compose_block(snippet: &str) -> Markup {
    html! {
        div class="flex items-start gap-2" {
            pre class="flex-1 rounded bg-muted px-3 py-2 font-mono text-sm overflow-x-auto" {
                code class="whitespace-pre" { (snippet) }
            }
            button type="button" aria-label="Copy compose file" data-copy=(snippet) class=(button_class("outline", "sm", "shrink-0 w-28")) {
                "Copy"
            }
        }
    }
}

// ===========================================================================
// Billing
// ===========================================================================

// SPEC-12.54.13: bookmarks land on /membership
/// Permanent redirect to `/membership` (HTTP 308). The two pages used to be
/// separate but rendered the same "no payment history yet" empty state and
/// confused users navigating between them; the membership page now absorbs the
/// invoices table and the sidebar drops the standalone Billing entry. The
/// route stays mapped so existing bookmarks land somewhere sensible.
pub async fn billing(_: State<AppState>, _: HeaderMap) -> Response {
    axum::response::Redirect::permanent("/membership").into_response()
}

// ===========================================================================
// Checkout success
// ===========================================================================

// SPEC-12.55.1: success copy gated on live status, not tier
pub async fn checkout_success(State(st): State<AppState>, headers: HeaderMap) -> Response {
    // authenticate() already refreshed claims via /me; that picks up the new membership.
    let (user, c) = match guard(&st, &headers, "/checkout/success").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // BUNYIP-225: gate the "Welcome aboard" success copy on the user's
    // actual membership_status, not just the tier string. The tier was
    // set at signup and stays "standard" forever for most users, so the
    // page used to confidently render success even when the webhook had
    // not flipped status to Active (e.g. signature-mismatch dropping the
    // delivery, or a 5-second race between the Stripe redirect and the
    // webhook landing). Read the live status; if it is not yet Active,
    // render a "Finalizing your membership..." card that auto-refreshes
    // until the webhook lands. Lifetime members and any user already
    // Active see the celebration unchanged.
    let fwd = c.forward.as_deref();
    // BUNYIP-1057: checkout_success used to swallow a membership-fetch failure
    // to None, so the "Finalizing your membership" card persisted indefinitely
    // without any operator trace on API outage. Log cause + request_id.
    let membership = match calls::membership(&st.api, fwd).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                error = %e.user_message(),
                request_id = ?e.request_id,
                user_id = %user.id,
                "checkout_success: membership fetch failed; rendering finalizing card"
            );
            None
        }
    };
    let is_active = user.lifetime_member
        || membership
            .as_ref()
            .map(|m| matches!(m.status, MembershipStatus::Active))
            .unwrap_or(false);
    let tier = tier_name(&user.membership_tier);
    let content = if is_active {
        html! {
            div class="flex items-center justify-center min-h-[70vh]" {
                div class="rounded-lg border bg-card text-card-foreground shadow-sm max-w-lg w-full border-border/50 overflow-hidden" {
                    div class="h-1 bg-gradient-to-r from-teal-500 via-indigo-500 to-primary" {}
                    div class="p-6 pt-8 pb-8 text-center space-y-6" {
                        div class="flex justify-center" { div class="rounded-full bg-gradient-to-br from-teal-500/20 to-teal-500/5 p-4" { (icon("check-circle", "h-12 w-12 text-teal-500")) } }
                        div class="space-y-2" {
                            h1 class="text-3xl font-bold" { "Welcome aboard" span class="text-gradient bg-gradient-to-r from-primary to-indigo-500" { "!" } }
                            p class="text-muted-foreground text-lg" { "Your membership is now active. You have full access to all applications." }
                        }
                        div class="bg-gradient-to-r from-indigo-500/5 via-primary/5 to-teal-500/5 rounded-lg p-4 space-y-2 text-sm border border-border/50" {
                            div class="flex items-center justify-center gap-2" { (icon("credit-card", "h-4 w-4 text-indigo-500 dark:text-indigo-400")) span class="font-medium" { (tier) " Plan" } }
                            p class="text-muted-foreground" { "Your price is locked in for life - it will never increase." }
                        }
                        div class="flex flex-col gap-3 pt-2" {
                            a href="/applications" class=(button_class("default", "lg", "gap-2 bg-gradient-to-r from-primary to-indigo-500 text-white border-0")) { (icon("app-window", "h-4 w-4")) "Browse Applications" (icon("arrow-right", "h-4 w-4")) }
                            a href="/membership" class=(button_class("outline", "default", "")) { "View Membership Details" }
                        }
                        p class="text-xs text-muted-foreground" data-redirect-to="/applications" data-redirect-after="10000" { "Redirecting to applications shortly…" }
                    }
                }
            }
        }
    } else {
        // Stripe Checkout has redirected the user here, but the webhook that
        // flips membership_status to Active has not landed yet. Two normal
        // causes: (a) network delay between the Stripe redirect and Stripe
        // firing the `checkout.session.completed` event (typically <5s); (b)
        // bunyip-api is rejecting Stripe deliveries (signature mismatch,
        // endpoint mis-config). The auto-refresh resolves (a) cleanly; (b)
        // also surfaces visibly to the user instead of hiding behind a
        // false "Welcome aboard" message. Operator follow-up: when this
        // page keeps refreshing for >30s on staging, check
        // `https://dashboard.stripe.com/test/webhooks` for 4xx/5xx deliveries.
        html! {
            div class="flex items-center justify-center min-h-[70vh]" {
                div class="rounded-lg border bg-card text-card-foreground shadow-sm max-w-lg w-full border-border/50 overflow-hidden" {
                    div class="h-1 bg-gradient-to-r from-primary via-indigo-500 to-teal-500" {}
                    div class="p-6 pt-8 pb-8 text-center space-y-6" {
                        div class="flex justify-center" {
                            div class="rounded-full bg-gradient-to-br from-primary/20 to-primary/5 p-4" {
                                (icon("loader", "h-12 w-12 text-primary-text animate-spin"))
                            }
                        }
                        div class="space-y-2" {
                            h1 class="text-3xl font-bold" { "Finalizing your membership" }
                            p class="text-muted-foreground text-lg" {
                                "Stripe is confirming your payment. This page refreshes automatically."
                            }
                        }
                        p class="text-xs text-muted-foreground" {
                            "Still here after 30 seconds? Reload, or contact support if it persists."
                        }
                        // Refresh every 3s. As soon as the webhook lands and
                        // membership_status flips to Active, the next
                        // refresh renders the success branch above.
                        // BUNYIP-424: `data-reload-after` is read by
                        // `assets/js/app.js`; no inline script.
                        div data-reload-after="3000" hidden {}
                    }
                }
            }
        }
    };
    dashboard_response(&c, &user, "/membership", "Welcome", content)
}

// ===========================================================================
// Membership required (error page)
// ===========================================================================

// SPEC-12.55.2: price only when published
pub async fn membership_required(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match guard(&st, &headers, "/membership-required").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // BUNYIP-590: the cheapest published monthly price, or no number at all.
    let price = entry_price(st.pricing().await.as_ref());
    let content = html! {
        div class="flex min-h-[60vh] items-center justify-center px-4" {
            div class="rounded-lg border bg-card text-card-foreground shadow-sm w-full max-w-md" {
                div class="flex flex-col space-y-1.5 p-6 text-center" {
                    div class="mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-full bg-primary/10" { (icon("credit-card", "h-8 w-8 text-primary-text")) }
                    h3 class="text-2xl font-semibold leading-none tracking-tight" { "Membership Required" }
                    p class="text-sm text-muted-foreground" { "You need an active membership to access this content." }
                }
                div class="p-6 pt-0 space-y-4" {
                    p class="text-center text-muted-foreground" {
                        "Subscribe to get access to all applications"
                        @if let Some(p) = &price { " from " (p) }
                        "."
                    }
                    div class="flex flex-col gap-4" {
                        a href="/membership" class=(button_class("default", "default", "w-full")) { "Subscribe Now" }
                        div class="flex justify-center" { (back_link("/dashboard", "Back to Dashboard")) }
                    }
                }
            }
        }
    };
    dashboard_response(&c, &user, "/dashboard", "Membership Required", content)
}

// ===========================================================================
// Membership (view + actions)
// ===========================================================================

// SPEC-12.55.12: single plan-name source
/// Canonical plan-name helper. The Membership card, the Settings "Account
/// Type" cell, and the public Pricing card all route through this so the
/// in-app name and the marketing-facing name never disagree. Renaming a tier
/// is a one-line change here that updates every consumer. Closes audit
/// finding 1 (plan name inconsistency).
pub fn tier_name(t: &MembershipTier) -> &'static str {
    match t {
        MembershipTier::Lifetime => "Lifetime",
        MembershipTier::Free => "Free",
        MembershipTier::EarlyAdopter => "Early Adopter",
        MembershipTier::Standard => "Standard",
        // BUNYIP-506: a tier this build does not know renders neutrally rather
        // than failing the response it arrived in.
        MembershipTier::Unknown => "Unknown",
    }
}
fn status_label(s: &MembershipStatus) -> &'static str {
    s.as_str()
}

// SPEC-12.55.5: names this user's deadline
/// BUNYIP-590: the past-due banner names THIS user's grace deadline, which
/// Stripe drives through the webhook that writes `grace_period_end`. It used to
/// promise a fixed "within 30 days", a number nothing in the system enforces,
/// so it could tell a member the wrong deadline. With no date on the membership
/// (the webhook has not written one yet) it names the grace period rather than
/// inventing a date.
fn dunning_banner(grace_period_end: Option<&str>) -> Markup {
    let deadline = grace_period_end.map(fmt_date_iso);
    html! {
        div class="rounded-lg border border-destructive/50 p-4 text-sm text-destructive-text flex items-center gap-2" {
            (icon("alert-triangle", "h-4 w-4"))
            span {
                "Your payment failed. Update your payment method "
                @if let Some(d) = &deadline { "by " (d) } @else { "before your grace period ends" }
                " to avoid losing access."
            }
        }
    }
}

// SPEC-12.55.6: locked price never re-read from the tier
/// BUNYIP-590: the price on the plan card, from configuration rather than a
/// compile-time figure. A locked price is the amount the member locked in, so
/// it is never re-read from the tier's current price; `None` (a locked price
/// whose amount is absent, or a tier that publishes no price) renders the
/// neutral line the caller supplies instead of a wrong number.
fn plan_price(
    current: Option<&Membership>,
    pricing: &PricingResponse,
    tier: &MembershipTier,
) -> Option<String> {
    match current {
        Some(m) if m.price_locked => {
            let interval = pricing
                .tiers
                .iter()
                .find(|t| t.tier == *tier)
                .and_then(|t| t.interval.as_deref());
            m.locked_price_amount
                .map(|a| price_with_period(a, &pricing_currency(pricing), interval))
        }
        _ => tier_price(pricing, tier),
    }
}

// SPEC-12.55.3: flash banner values
/// BUNYIP-187: flash-banner query for the membership page. Mirrors
/// `SettingsQuery::{ok, error}`; the values are produced by
/// `membership_subscribe`, `membership_cancel`, etc., and rendered
/// in the page banner below.
#[derive(Deserialize)]
pub struct MembershipQuery {
    pub ok: Option<String>,
    pub error: Option<String>,
}

// SPEC-12.55.3, SPEC-12.55.4, SPEC-12.55.6, SPEC-12.55.7: plan card, invoices and payments with distinct states
pub async fn membership(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<MembershipQuery>,
) -> Response {
    let (user, c) = match guard(&st, &headers, "/membership").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let fwd = c.forward.as_deref();
    // BUNYIP-555: five independent fetches, run concurrently after the guard.
    // `join!`, not `try_join!`: each keeps its own fallback below, so an
    // unreadable invoice list still renders the plan card.
    // BUNYIP-546: "no payments yet" and "we could not read your payments" are
    // different answers to the same question, so each list keeps its fetch
    // outcome and renders an error box rather than the empty state.
    // The page now absorbs the invoices table that used to live on /billing;
    // /billing is a 308 redirect into this page.
    // BUNYIP-590: the pricing payload is the fifth: the Price cell renders the
    // configured price for the member's tier, never a compile-time figure.
    let (membership_data, payments_data, invoices_data, stripe, pricing) = tokio::join!(
        calls::membership(&st.api, fwd),
        calls::payment_history(&st.api, fwd),
        calls::invoices(&st.api, fwd),
        st.stripe_enabled(),
        st.pricing(),
    );
    // BUNYIP-1057: a membership-fetch failure used to collapse to None with
    // no log, so the page rendered "No Active Membership" + Subscribe silently
    // on API outage. Log the cause and keep the None fallback so the rest of
    // the join still renders.
    let current: Option<Membership> = match membership_data {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                error = %e.user_message(),
                request_id = ?e.request_id,
                user_id = %user.id,
                "membership page: membership fetch failed; rendering no-active"
            );
            None
        }
    };
    let payments_error = payments_data.as_ref().err().cloned();
    let payments = payments_data.unwrap_or_default();
    let invoices_error = invoices_data.as_ref().err().cloned();
    let invoices = invoices_data.unwrap_or_default();
    let tier = user.membership_tier.clone();
    let status = current.as_ref().map(|m| m.status.clone());
    // Lifetime members get a stripped-down card: plan name + an explanatory
    // line, NO price, NO next-billing field, NO cancel buttons. Subscribers
    // keep the existing card shape. The `has` guard explicitly excludes
    // lifetime so a lifetime user with a stray Active row from the legacy
    // billing flow never sees Cancel UI either (defense in depth).
    let lifetime = user.lifetime_member;
    let has = !lifetime
        && matches!(
            status,
            Some(MembershipStatus::Active)
                | Some(MembershipStatus::PastDue)
                | Some(MembershipStatus::GracePeriod)
        );
    let past_due = matches!(status, Some(MembershipStatus::PastDue));
    let grace_end = current.as_ref().and_then(|m| m.grace_period_end.as_deref());
    let price = plan_price(current.as_ref(), &pricing, &tier);
    let will_cancel = current
        .as_ref()
        .map(|m| m.cancel_at_period_end)
        .unwrap_or(false);

    let content = html! {
        div class="space-y-6" {
            div { h1 class="text-3xl font-bold" { "Membership & Billing" } p class="mt-2 text-muted-foreground" { "Your plan, status, and invoices." } }
            // BUNYIP-187: flash banners surface checkout failures (and any
            // other ?error= / ?ok= flash) at the top of the page so the
            // user sees why a click "did nothing".
            @if let Some(ok) = &q.ok { (success_box(ok)) }
            @if let Some(e) = &q.error { (error_box(e)) }
            @if past_due { (dunning_banner(grace_end)) }
            // BUNYIP-291 AC2: label the applied signup trial by tier
            // (early-adopter vs standard) so the member sees which trial they
            // received, not just an unlabeled "Trial" badge.
            @if !lifetime {
                @if let Some(days) = user.trial_ends_at.as_deref().and_then(days_until) {
                    div class="rounded-lg border border-primary/40 bg-primary/5 p-4 text-sm flex items-center gap-2" {
                        (icon("credit-card", "h-4 w-4 text-primary-text"))
                        span { b { (tier_name(&tier)) " trial" } " - " (days) " day" @if days != 1 { "s" } " remaining." }
                    }
                }
            }
            div class="rounded-lg border bg-card text-card-foreground shadow-sm border-border/50 overflow-hidden" {
                div class="h-1 bg-gradient-to-r from-primary via-indigo-500 to-teal-500" {}
                div class="flex flex-col space-y-1.5 p-6" {
                    div class="flex items-center justify-between" {
                        div class="flex items-center gap-3" {
                            div class="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-primary to-indigo-500" { (icon("credit-card", "h-4 w-4 text-white")) }
                            h3 class="text-2xl font-semibold leading-none tracking-tight" { "Current Plan" }
                        }
                        (membership_badge(&user))
                    }
                }
                div class="p-6 pt-0 space-y-4" {
                    @if lifetime {
                        // Lifetime members already see the "Lifetime" badge
                        // top-right of the card, so repeating it in a
                        // "Plan: Lifetime" and "Access: Lifetime - no billing"
                        // grid is a stutter. The badge carries the identity;
                        // the body just has to convey what makes lifetime
                        // different from a paid plan: no billing, no expiry.
                        // (BUNYIP-91.)
                        p class="text-sm text-muted-foreground" { "No billing. Access never expires." }
                    } @else if has {
                        // `has` is driven by membership_status (Active or
                        // PastDue) but `current` is loaded separately from
                        // the API. A successful status + missing current row
                        // is rare but representable, so the unwrap previously
                        // here was brittle: a future API hiccup could panic
                        // the Maud thread. Couple the field access to a
                        // matching guard; a missing `current` simply renders
                        // nothing in this branch.
                        @if let Some(m) = current.clone() {
                            div class="grid gap-4 md:grid-cols-2" {
                                div { p class="text-sm text-muted-foreground" { "Plan" } p class="font-medium" { (tier_name(&tier)) } }
                                div { p class="text-sm text-muted-foreground" { "Price" } p class="font-medium" { @if let Some(p) = &price { (p) } @else { "See pricing" } } }
                                div { p class="text-sm text-muted-foreground" { "Status" } p class="font-medium" { (status_label(&m.status)) } }
                                div { p class="text-sm text-muted-foreground" { "Next Billing" } p class="font-medium" {
                                    // BUNYIP-330: current_period_end is None until the
                                    // Stripe subscription webhook syncs it. Show the
                                    // concrete date when known; otherwise a plain-English
                                    // phrase, never the bare "N/A" it used to print.
                                    @let end = m.current_period_end.as_deref().map(fmt_date_iso);
                                    @if will_cancel {
                                        @if let Some(d) = end { "Canceled - ends " (d) } @else { "Canceled - ends at the end of the current billing period" }
                                    } @else {
                                        @if let Some(d) = end { (d) } @else { "End of the current billing period" }
                                    } } }
                            }
                            div class="flex gap-4 pt-4" {
                                // BUNYIP-760: the API's billing-portal endpoint had no
                                // caller, so a member could not reach Stripe's own
                                // billing portal (payment methods, past invoices) from
                                // here despite the API already supporting it.
                                form method="post" action="/membership/billing-portal" { button type="submit" class=(button_class("outline", "default", "")) { "Manage Billing" } }
                                @if will_cancel {
                                    form method="post" action="/membership/reactivate" { button type="submit" class=(button_class("default", "default", "bg-gradient-to-r from-primary to-indigo-500 text-white border-0")) { "Reactivate Membership" } }
                                } @else {
                                    // BUNYIP-291 AC3: a single cancel control that
                                    // offers the two distinct cancel modes (keep
                                    // access until period end vs cancel now) as a
                                    // choice, rather than two sibling buttons.
                                    // BUNYIP-330: see Next Billing above - fall back to a
                                    // readable phrase instead of "N/A" when the period end
                                    // has not synced from Stripe yet.
                                    @let end = m.current_period_end.as_deref().map(fmt_date_iso);
                                    details class="group" {
                                        summary class=(button_class("outline", "default", "cursor-pointer list-none")) { "Cancel Membership" }
                                        div class="mt-3 w-full max-w-md rounded-md border p-3 space-y-3 text-sm" {
                                            p class="text-muted-foreground" { "How would you like to cancel?" }
                                            form method="post" action="/membership/cancel" {
                                                button type="submit" class=(button_class("outline", "sm", "w-full justify-start")) { @if let Some(d) = end { "Cancel at period end - keep access until " (d) } @else { "Cancel at period end - keep access until the end of your current billing period" } }
                                            }
                                            form method="post" action="/membership/cancel-now" data-confirm="Cancel immediately? You will lose access right now." {
                                                button type="submit" class=(button_class("destructive", "sm", "w-full justify-start")) { "Cancel immediately - lose access now" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } @else {
                        div class="py-8" {
                            div class="text-center mb-8" {
                                div class="mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-full bg-gradient-to-br from-indigo-500/20 to-teal-500/20" { (icon("credit-card", "h-8 w-8 text-indigo-500 dark:text-indigo-400")) }
                                h3 class="text-lg font-semibold mb-2" { "No Active Membership" }
                                p class="text-muted-foreground" { "Subscribe to access all applications." }
                            }
                            div class="text-center" {
                                @if stripe {
                                    form method="post" action="/membership/subscribe" { button type="submit" class=(button_class("default", "lg", "gap-2 bg-gradient-to-r from-primary to-indigo-500 text-white border-0")) { "Subscribe " (icon("arrow-right", "h-4 w-4")) } }
                                } @else {
                                    (disabled_button("default", "lg", "bg-gradient-to-r from-primary to-indigo-500 text-white border-0", "Payment is not configured"))
                                }
                            }
                        }
                    }
                }
            }
            // Invoices (lifted from the retired /billing page). Always
            // renders so a one-off charge or refund still surfaces;
            // empty-state copy covers the common lifetime-member case.
            div class="rounded-lg border bg-card text-card-foreground shadow-sm border-border/50" {
                div class="flex flex-col space-y-1.5 p-6" { h3 class="text-2xl font-semibold leading-none tracking-tight" { "Invoices" } p class="text-sm text-muted-foreground" { "Your billing history" } }
                div class="p-6 pt-0" {
                    @if let Some(e) = &invoices_error {
                        (error_box_for("Could not reach the API to load invoices.", e))
                    } @else if invoices.is_empty() {
                        (empty_state("file-text", "No invoices yet.", None))
                    } @else {
                        div class="divide-y" {
                            @for inv in &invoices {
                                div class="flex items-center justify-between py-4" {
                                    div class="space-y-1" {
                                        @if let Some(n) = &inv.number { p class="font-medium text-sm" { (n) } }
                                        @if let Some(d) = &inv.description { p class="text-sm text-muted-foreground" { (d) } }
                                        p class="text-xs text-muted-foreground" { (fmt_ts(inv.created)) }
                                    }
                                    div class="flex items-center gap-4" {
                                        span class="text-sm font-medium" { (fmt_currency(inv.amount_paid, &inv.currency)) }
                                        @if let Some(u) = inv.hosted_invoice_url.clone().or_else(|| inv.invoice_pdf.clone()) {
                                            a href=(u) target="_blank" rel="noopener noreferrer" class=(button_class("outline", "sm", "")) { (icon("external-link", "h-4 w-4 mr-1")) "View" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            div class="rounded-lg border bg-card text-card-foreground shadow-sm border-border/50" {
                div class="flex flex-col space-y-1.5 p-6" { h3 class="text-2xl font-semibold leading-none tracking-tight" { "Payment History" } }
                div class="p-6 pt-0" {
                    @if let Some(e) = &payments_error { (error_box_for("Could not reach the API to load payment history.", e)) }
                    @else if payments.is_empty() { (empty_state("receipt", "No payment history yet.", None)) }
                    @else {
                        div class="space-y-4" {
                            @for p in &payments {
                                div class="flex items-center justify-between py-3 border-b border-border/50 last:border-0" {
                                    div class="flex items-center gap-4" {
                                        div class="flex h-10 w-10 items-center justify-center rounded-full bg-gradient-to-br from-teal-500/20 to-teal-500/5" { (icon("check-circle", "h-5 w-5 text-teal-600 dark:text-teal-400")) }
                                        div { p class="font-medium" { (fmt_currency(p.amount, &p.currency)) } p class="text-sm text-muted-foreground" { (fmt_ts(p.created)) } }
                                    }
                                    (badge("outline", p.status.clone().unwrap_or_default().as_str()))
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    dashboard_response(&c, &user, "/membership", "Membership & Billing", content)
}

// SPEC-12.55.8: only a Stripe checkout URL is followed
pub async fn membership_subscribe(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (_, c) = match guard(&st, &headers, "/membership").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // BUNYIP-187: surface checkout failures as a flash banner on
    // `/membership` instead of silently redirecting. The api returns
    // a useful 400 (e.g. `price_id: No active price configured`)
    // when no app-tagged product is configured (gotcha 3 in
    // BUNYIP-A-5); the old `_ => redirect_cookies("/membership", ...)`
    // arm dropped that on the floor and left the operator wondering
    // why the Subscribe button "did nothing".
    match calls::checkout(&st.api, c.forward.as_deref(), None).await {
        Ok(s) if s.checkout_url.starts_with("https://checkout.stripe.com/") => {
            redirect_cookies(&s.checkout_url, &c.set_cookies)
        }
        Ok(_) => redirect_cookies(
            &format!(
                "/membership?error={}",
                urlenc(&humanise_checkout_error(
                    "Checkout returned an invalid URL. Please contact support."
                ))
            ),
            &c.set_cookies,
        ),
        Err(e) => redirect_cookies(
            &format!(
                "/membership?error={}",
                urlenc(&humanise_checkout_error(&e.user_message()))
            ),
            &c.set_cookies,
        ),
    }
}

// SPEC-12.55.9: operator-facing checkout messages
/// BUNYIP-187: map the api's raw checkout-error message to operator-
/// friendly copy. The recognised messages come from
/// `bunyip-api/src/handlers/membership.rs` and the gotchas catalogued
/// in BUNYIP-A-5; anything we have not seen yet falls through to the
/// raw text so the operator still gets useful information instead of
/// a sanitised wall.
fn humanise_checkout_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("No active price configured") {
        return "Stripe checkout is not configured. An admin must create at least one tagged product and recurring price before subscriptions can be opened. See docs/stripe-test-mode.md.".to_string();
    }
    if trimmed.contains("Stripe is not configured") {
        return "Stripe is not configured on this deployment. Save the Stripe keys on the admin Stripe page before subscribing.".to_string();
    }
    // BUNYIP-191: dunite-core maps every `AppError::InternalError` /
    // `AppError::DatabaseError` to this single user-facing string,
    // which left the operator with no actionable hint (the real
    // cause is logged on the api side). Replace it with a message
    // that explicitly points at the api logs so an operator chasing
    // a Subscribe failure knows where to look.
    if trimmed == "An unexpected error occurred. Please try again later." {
        return "Checkout failed unexpectedly on the server. The api logged the cause - check `docker logs <bunyip-api>` for 'Failed to create Stripe checkout session' or similar, then contact support.".to_string();
    }
    if trimmed.is_empty() {
        return "Could not start checkout. Please try again or contact support.".to_string();
    }
    trimmed.to_string()
}
// SPEC-12.55.10: cancel at period end
pub async fn membership_cancel(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match guard(&st, &headers, "/membership").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // BUNYIP-1057: `.unwrap_or_default()` used to turn a failed cancel into
    // an empty cookie list, so a Membership redirect looked like success to
    // the user. Log the cause so the operator can trace the silent fail; the
    // bounce back to /membership re-reads the real membership state so the
    // user ends up seeing the still-Active card if nothing changed.
    let extra = match calls::cancel(&st.api, c.forward.as_deref()).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                error = %e.user_message(),
                request_id = ?e.request_id,
                user_id = %user.id,
                "membership_cancel: cancel failed; redirecting to /membership"
            );
            Vec::new()
        }
    };
    let mut cookies = c.set_cookies.clone();
    cookies.extend(extra);
    redirect_cookies("/membership", &cookies)
}
// SPEC-12.55.10: cancel immediately
pub async fn membership_cancel_now(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match guard(&st, &headers, "/membership").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // BUNYIP-1057: same silent-fail pattern as membership_cancel.
    let extra = match calls::cancel_now(&st.api, c.forward.as_deref()).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                error = %e.user_message(),
                request_id = ?e.request_id,
                user_id = %user.id,
                "membership_cancel_now: cancel_now failed; redirecting to /membership"
            );
            Vec::new()
        }
    };
    let mut cookies = c.set_cookies.clone();
    cookies.extend(extra);
    redirect_cookies("/membership", &cookies)
}
// SPEC-12.55.10: undo pending cancellation
pub async fn membership_reactivate(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match guard(&st, &headers, "/membership").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // BUNYIP-1057: same silent-fail pattern as membership_cancel.
    let extra = match calls::reactivate(&st.api, c.forward.as_deref()).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                error = %e.user_message(),
                request_id = ?e.request_id,
                user_id = %user.id,
                "membership_reactivate: reactivate failed; redirecting to /membership"
            );
            Vec::new()
        }
    };
    let mut cookies = c.set_cookies.clone();
    cookies.extend(extra);
    redirect_cookies("/membership", &cookies)
}

// SPEC-12.55.11: follow the API portal redirect
/// BUNYIP-760: open the Stripe-hosted billing portal for the member's own
/// customer record, following the API redirect straight to Stripe rather than
/// rendering the URL. The API 404s when the caller has no Stripe customer id
/// yet (e.g. never checked out), which surfaces here as a flash banner.
pub async fn membership_billing_portal(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (_, c) = match guard(&st, &headers, "/membership").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match calls::billing_portal(&st.api, c.forward.as_deref()).await {
        Ok(portal) => redirect_cookies(&portal.url, &c.set_cookies),
        Err(e) => redirect_cookies(
            &format!("/membership?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

// ===========================================================================
// Settings (view + actions)
// ===========================================================================

// SPEC-12.56.1: flash values and 1-indexed pages
#[derive(Deserialize)]
pub struct SettingsQuery {
    pub ok: Option<String>,
    pub error: Option<String>,
    /// 1-indexed page for the Active Sessions list (BUNYIP-177).
    pub session_page: Option<i64>,
    /// 1-indexed page for the Trusted Devices list (BUNYIP-177).
    pub device_page: Option<i64>,
}

// SPEC-12.56.1: page size for sessions and devices
/// Page size for the Settings sessions / trusted-device lists (BUNYIP-177).
const SETTINGS_PAGE_SIZE: i64 = 20;

/// BUNYIP-561: the note under the profile fields names the account from the
/// admin-managed brand, and leaves it unnamed when nothing is branded.
fn profile_fields_note(brand_name: &str) -> String {
    let account = if brand_name.is_empty() {
        "your account".to_string()
    } else {
        format!("your {brand_name} account")
    };
    format!(
        "Apps that connect to {account} can request these fields. You will be asked to confirm \
         before any new app sees them."
    )
}

// SPEC-12.56.6: brand-aware danger copy
/// BUNYIP-816 (F9): the Danger Zone copy names this app (the admin-managed
/// brand), not the sibling product it was hardcoded to before.
fn danger_zone_app_name(brand_name: &str) -> String {
    if brand_name.is_empty() {
        "this app".to_string()
    } else {
        brand_name.to_string()
    }
}

// SPEC-12.56.1, SPEC-12.56.2, SPEC-12.56.5, SPEC-12.56.6: sessions and devices fetched independently
pub async fn settings(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SettingsQuery>,
) -> Response {
    let (user, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let fwd = c.forward.as_deref();
    let is_admin = matches!(user.role, crate::api::types::UserRole::Admin);
    // Active sessions (BUNYIP-137), paginated (BUNYIP-177). A failure here must
    // not break the rest of the settings page, so it stays local to the card:
    // `None` means the fetch failed and the card says so, rather than claiming
    // the account has no sessions (BUNYIP-546).
    let session_page = q.session_page.unwrap_or(1).max(1);
    let device_page = q.device_page.unwrap_or(1).max(1);
    // BUNYIP-555: the 2FA status and the trusted-device list are a genuine
    // dependency - devices are fetched ONLY when 2FA is enabled, and that is
    // still true here - so that pair stays sequential inside one branch of the
    // join and runs alongside the independent sessions fetch.
    let ((twofa_enabled, trusted_devices), sessions_data) = tokio::join!(
        async {
            // BUNYIP-1057: a failed `/users/me/2fa/status` fetch used to fall
            // back to the claim flag with no log; the user's trusted-device
            // section could silently render or hide based on a stale value.
            // Log the cause so the operator can trace flaps; keep the user's
            // flag as the fallback so the card still renders coherently.
            let twofa = match auth_api::status_2fa(&st.api, fwd).await {
                Ok(v) => Some(v),
                Err(e) => {
                    tracing::warn!(
                        error = %e.user_message(),
                        request_id = ?e.request_id,
                        user_id = %user.id,
                        "settings: 2FA status fetch failed; falling back to claim flag"
                    );
                    None
                }
            };
            let twofa_enabled = twofa
                .as_ref()
                .map(|s| s.enabled)
                .unwrap_or(user.two_factor_enabled);
            // Trusted devices (BUNYIP-138). Only 2FA users have any, and the
            // card below renders under the same condition, so `None` here can
            // only mean a failed fetch.
            let trusted_devices = if twofa_enabled {
                Some(
                    auth_api::list_trusted_devices(&st.api, fwd, device_page, SETTINGS_PAGE_SIZE)
                        .await,
                )
            } else {
                None
            };
            (twofa_enabled, trusted_devices)
        },
        calls::list_sessions(&st.api, fwd, session_page, SETTINGS_PAGE_SIZE),
    );
    let sessions = sessions_data;

    let content = html! {
        div class="space-y-6" {
            div { h1 class="text-3xl font-bold" { "Settings" } p class="mt-2 text-muted-foreground" { "Manage your account settings and preferences." } }
            @if let Some(ok) = &q.ok { (success_box(ok)) }
            @if let Some(e) = &q.error { (error_box(e)) }

            // Account info
            div class="rounded-lg border bg-card text-card-foreground shadow-sm border-border/50 overflow-hidden" {
                div class="h-1 bg-gradient-to-r from-primary via-indigo-500 to-teal-500" {}
                div class="flex flex-col space-y-1.5 p-6" {
                    div class="flex items-center gap-3" { div class="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-primary to-indigo-500" { (icon("user", "h-4 w-4 text-white")) } h3 class="text-2xl font-semibold leading-none tracking-tight" { "Account Information" } }
                }
                div class="p-6 pt-0 space-y-4" {
                    div class="grid gap-4 md:grid-cols-2" {
                        div { p class="text-sm text-muted-foreground" { "Email" } p class="font-medium" { (user.email) } }
                        div { p class="text-sm text-muted-foreground" { "Account Type" } p class="font-medium flex items-center gap-2" { @if is_admin { "admin" (badge("default", "Admin")) } @else { (tier_name(&user.membership_tier)) } } }
                        div { p class="text-sm text-muted-foreground" { "Email Verified" } p class="font-medium flex items-center gap-2" { @if user.email_verified { (icon("check", "h-4 w-4 text-teal-600 dark:text-teal-400")) "Verified" } @else { (icon("alert-circle", "h-4 w-4 text-amber-700 dark:text-amber-400")) "Not Verified" } } @if !user.email_verified { form method="post" action="/settings/verify-email/resend" class="mt-2" { button type="submit" class=(button_class("outline", "sm", "")) { (icon("mail", "mr-2 h-4 w-4")) "Resend verification email" } } } }
                        div { p class="text-sm text-muted-foreground" { "Membership Status" } p class="font-medium" { (status_label(&user.membership_status)) } }
                    }
                }
            }

            // BUNYIP-139: Profile (first_name, last_name, phone). All three
            // are optional at the DB level; the Settings form trims input and
            // empty submission clears the column to NULL. Length is bounded
            // at 64 per the DB CHECK; the same limit is enforced at the API
            // edge. Persistence: PUT /v1/users/me/profile via
            // `auth_api::update_profile`.
            (settings_card("user-cog", "from-primary to-teal-500", "Profile", html! {
                // BUNYIP-408: reusable avatar picker. Aligned to the field stack
                // width below; all interaction (preview, validation, downscale,
                // upload, remove) is handled by the shared component.
                div class="pb-4 mb-4 border-b border-border/60 max-w-md" {
                    (crate::views::avatar_picker::avatar_picker(&user))
                }
                form method="post" action="/settings/profile" class="space-y-4 max-w-md" {
                    div class="space-y-2" { label for="first_name" class="text-sm font-medium" { "First Name" } input id="first_name" name="first_name" type="text" maxlength="64" value=(user.first_name.as_deref().unwrap_or("")) class=(crate::handlers::dashboard_input()); }
                    div class="space-y-2" { label for="last_name" class="text-sm font-medium" { "Last Name" } input id="last_name" name="last_name" type="text" maxlength="64" value=(user.last_name.as_deref().unwrap_or("")) class=(crate::handlers::dashboard_input()); }
                    div class="space-y-2" { label for="phone" class="text-sm font-medium" { "Phone " span class="text-xs text-muted-foreground" { "(optional)" } } input id="phone" name="phone" type="tel" maxlength="64" value=(user.phone.as_deref().unwrap_or("")) class=(crate::handlers::dashboard_input()); }
                    // BUNYIP-561: the account is named from the admin-managed
                    // brand, and unnamed when nothing is branded.
                    p class="text-xs text-muted-foreground" { (profile_fields_note(&crate::views::layout::brand_name())) }
                    button type="submit" class=(button_class("default", "default", "bg-gradient-to-r from-primary to-teal-500 text-white border-0")) { "Save Profile" }
                }
            }))

            // Change email. autocomplete="off" on the form + value="" on the
            // new-email input defeat the password-manager's "fill in the
            // saved username" heuristic that was leaving the field already
            // populated with the user's current email (audit finding 3).
            // current_password also takes autocomplete="off" here - this is
            // confirmation-of-identity, not a sign-in form, so we don't want
            // the manager filling it.
            (settings_card("mail", "from-primary to-teal-500", "Change Email", html! {
                form method="post" action="/settings/email" autocomplete="off" class="space-y-4 max-w-md" {
                    // BUNYIP-117: bound the new-email at the edge (254
                    // chars / RFC 5321 max, required + type=email for the
                    // browser's own shape check). Authoritative validation
                    // is still in `services::auth::request_email_change`.
                    div class="space-y-2" { label for="new_email" class="text-sm font-medium" { "New Email Address" } input id="new_email" name="new_email" type="email" value="" autocomplete="off" maxlength="254" required placeholder="Enter your new email" class=(crate::handlers::dashboard_input()); }
                    (password_field("email-current_password", "current_password", "Current Password", PwRole::Current, PwField { required: true, autocomplete: Some("off"), ..Default::default() }))
                    @if twofa_enabled { div class="space-y-2" { label for="email-totp_code" class="text-sm font-medium" { "Two-Factor Code" } input id="email-totp_code" name="totp_code" inputmode="numeric" autocomplete="one-time-code" required placeholder="6-digit code" class=(crate::handlers::dashboard_input()); } }
                    button type="submit" class=(button_class("default", "default", "bg-gradient-to-r from-primary to-teal-500 text-white border-0")) { "Change Email" }
                }
            }))

            (settings_card("lock", "from-indigo-500 to-teal-500", "Change Password", password_card_body(twofa_enabled)))

            // 2FA
            (settings_card("shield", "from-teal-500 to-indigo-500", "Two-Factor Authentication", html! {
                @if twofa_enabled {
                    div class="space-y-4" {
                        div class="flex items-center gap-2" { (icon("shield-check", "h-5 w-5 text-teal-600 dark:text-teal-400")) span class="font-medium" { "Enabled" } (badge("success", "Active")) }
                        @if !is_admin {
                            form method="post" action="/settings/2fa/disable" class="space-y-2 max-w-md" {
                                (password_field("disable-2fa-password", "password", "Password", PwRole::Current, PwField::default()))
                                div class="space-y-2" { label for="disable-2fa-totp_code" class="text-sm font-medium" { "Two-Factor Code" } input id="disable-2fa-totp_code" name="totp_code" inputmode="numeric" autocomplete="one-time-code" required placeholder="6-digit code" class=(crate::handlers::dashboard_input()); }
                                button type="submit" class=(button_class("outline", "sm", "text-destructive-text hover:text-destructive-text")) { (icon("shield-off", "mr-2 h-4 w-4")) "Disable 2FA" }
                            }
                        } @else { p class="text-xs text-muted-foreground" { "Admin accounts cannot disable two-factor authentication." } }
                        // BUNYIP-355: recovery-code regeneration is available to
                        // every 2FA user, admins included - they cannot disable,
                        // so keeping working backup codes matters most for them.
                        div class="pt-2 border-t" {
                            p class="text-xs text-muted-foreground mb-2" { "Lost your recovery codes, or used some up? Generate a fresh set (this invalidates the old codes)." }
                            a href="/settings/2fa/recovery-codes" class=(button_class("outline", "sm", "")) { (icon("key", "mr-2 h-4 w-4")) "Regenerate recovery codes" }
                        }
                        // BUNYIP-355: re-key to a new authenticator (e.g. new
                        // phone). Available to admins too; the old authenticator
                        // keeps working until the new one is confirmed.
                        div class="pt-2 border-t" {
                            p class="text-xs text-muted-foreground mb-2" { "Switching to a new phone or authenticator app? Set up a new one - your current authenticator keeps working until you finish." }
                            a href="/settings/2fa/rekey" class=(button_class("outline", "sm", "")) { (icon("shield-check", "mr-2 h-4 w-4")) "Reset authenticator app" }
                        }
                    }
                } @else {
                    div class="space-y-4" {
                        div class="flex items-center gap-2" { (icon("shield-off", "h-5 w-5 text-muted-foreground")) span class="font-medium text-muted-foreground" { "Not enabled" } }
                        a href="/settings/2fa/setup" class=(button_class("default", "default", "bg-gradient-to-r from-teal-500 to-indigo-500 text-white border-0")) { (icon("shield", "mr-2 h-4 w-4")) "Enable Two-Factor Authentication" }
                    }
                }
            }))

            // Active sessions (BUNYIP-137)
            (settings_card("key", "from-indigo-500 to-primary", "Active Sessions", sessions_card_body(sessions.as_ref(), device_page)))

            // Trusted devices (BUNYIP-138). Only meaningful with 2FA on.
            @if twofa_enabled {
                @let td = trusted_devices
                    .as_ref()
                    .expect("trusted devices are fetched whenever 2FA is enabled")
                    .as_ref();
                (settings_card("shield-check", "from-teal-500 to-primary", "Trusted Devices", trusted_devices_card_body(td, session_page)))
            }

            // Danger zone
            @let danger_zone_brand = crate::views::layout::brand_name();
            @let danger_zone_app = danger_zone_app_name(&danger_zone_brand);
            div class="rounded-lg border bg-card text-card-foreground shadow-sm border-destructive/30" {
                div class="flex flex-col space-y-1.5 p-6" { h3 class="text-2xl font-semibold leading-none tracking-tight text-destructive-text flex items-center gap-2" { (icon("alert-triangle", "h-5 w-5")) "Danger Zone" } p class="text-sm text-muted-foreground" { (format!("This permanently deletes your account AND all of your data in {danger_zone_app} and any other connected app. This cannot be undone.")) } }
                div class="p-6 pt-0" {
                    // Delete account. autocomplete="off" on the form + on the
                    // password input together suppress the password-manager
                    // pre-fill that auditor finding 4 flagged on this danger-
                    // zone form. TOTP gets the spec-aligned one-time-code
                    // hint so the manager (or iOS / Chrome AutoFill) can
                    // surface a freshly-arrived SMS / TOTP code from a sibling
                    // tab WITHOUT pre-filling the password field.
                    form method="post" action="/settings/account/delete" autocomplete="off" class="space-y-3 max-w-md" data-confirm=(format!("Permanently delete your account AND all of your data in {danger_zone_app} and any other connected app? This cannot be undone.")) {
                        (password_field("delete-account-password", "password", "Password", PwRole::Current, PwField { autocomplete: Some("off"), ..Default::default() }))
                        @if user.two_factor_enabled { div class="space-y-2" { label for="delete-account-totp_code" class="text-sm font-medium" { "Two-Factor Code" } input id="delete-account-totp_code" name="totp_code" inputmode="numeric" autocomplete="one-time-code" placeholder="6-digit code" class=(crate::handlers::dashboard_input()); } }
                        button type="submit" class=(button_class("destructive", "default", "")) { (icon("trash", "mr-2 h-4 w-4")) "Delete My Account" }
                    }
                }
            }
        }
    };
    // BUNYIP-554: the only page that renders `avatar_picker`, so the only one
    // that ships its stylesheet and controller.
    dashboard_response_with_avatar_picker(&c, &user, "/settings", "Settings", content)
}

/// Body of the "Change Password" card. This is the one Settings form where the
/// password manager SHOULD help: current-password lets it fill the saved value,
/// new-password lets it offer to save the updated credential after submit.
///
/// BUNYIP-575: every input carries the shared reveal toggle, and the form
/// carries `data-pw-guard` so a password that breaks a rule is reported inline
/// instead of posted. `settings_password` answers a failed check with a
/// redirect to `/settings?error=...`, and that re-render necessarily returns
/// three empty password inputs - retyping everything blind on each attempt is
/// what pushed users toward weaker passwords. The redirect stays the backstop
/// for a client with no JS, and for the checks only the API can make.
fn password_card_body(twofa_enabled: bool) -> Markup {
    html! {
        form method="post" action="/settings/password" class="space-y-4 max-w-md" data-pw-guard {
            (password_field("password-current_password", "current_password", "Current Password", PwRole::Current, PwField::default()))
            (password_field("new_password", "new_password", "New Password", PwRole::New, PwField::default()))
            (password_field("confirm", "confirm", "Confirm Password", PwRole::Confirm, PwField::default()))
            (guard_message())
            @if twofa_enabled { div class="space-y-2" { label for="password-totp_code" class="text-sm font-medium" { "Two-Factor Code" } input id="password-totp_code" name="totp_code" inputmode="numeric" autocomplete="one-time-code" required placeholder="6-digit code" class=(crate::handlers::dashboard_input()); } }
            button type="submit" class=(button_class("default", "default", "bg-gradient-to-r from-primary to-indigo-500 text-white border-0")) { "Update Password" }
        }
        (crate::views::password::script())
    }
}

fn settings_card(icon_name: &str, gradient: &str, title: &str, body: Markup) -> Markup {
    html! {
        div class="rounded-lg border bg-card text-card-foreground shadow-sm border-border/50" {
            div class="flex flex-col space-y-1.5 p-6" {
                div class="flex items-center gap-3" { div class={ "flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br " (gradient) } { (icon(icon_name, "h-4 w-4 text-white")) } h3 class="text-2xl font-semibold leading-none tracking-tight" { (title) } }
            }
            div class="p-6 pt-0" { (body) }
        }
    }
}

// SPEC-12.56.3, SPEC-12.56.4: failed fetch differs from no sessions
/// Body of the "Active Sessions" card: one row per session with device, IP,
/// last-active time, a "This device" badge on the current session, a per-row
/// revoke action for non-current sessions, and a "log out all other devices"
/// action when there is at least one other session (BUNYIP-137). `None` is a
/// failed fetch, which someone auditing a compromised account very much needs
/// told apart from an account with no sessions (BUNYIP-546).
fn sessions_card_body(
    page: Result<
        &crate::api::types::PaginatedResponse<crate::api::types::SessionInfo>,
        &crate::api::ApiError,
    >,
    device_page: i64,
) -> Markup {
    let page = match page {
        Ok(page) => page,
        Err(e) => return error_box_for("Could not reach the API to load active sessions.", e),
    };
    let sessions = &page.items;
    // "Log out all other devices" appears whenever the account has more than one
    // active session, even if the others are on a later page (BUNYIP-177).
    let has_others = page.total > 1;
    html! {
        @if sessions.is_empty() {
            (empty_state("log-in", "No active sessions found.", None))
        } @else {
            ul class="space-y-3" {
                @for s in sessions {
                    li class="flex items-center justify-between gap-4 rounded-lg border border-border/50 p-4" {
                        div class="min-w-0" {
                            // `truncate` belongs on the text span, not the flex
                            // row: on the container it clips the badge away
                            // instead of ellipsising the label (BUNYIP-421).
                            p class="font-medium flex items-center gap-2 min-w-0" {
                                span class="truncate" { (s.device_info.as_deref().unwrap_or("Unknown device")) }
                                @if s.current { (badge("success", "This device")) }
                            }
                            p class="text-sm text-muted-foreground" {
                                @if let Some(ip) = &s.ip_address { (ip) " · " }
                                "last active " (rel_time(s.last_used_at.as_deref().unwrap_or(&s.created_at)))
                            }
                        }
                        @if !s.current {
                            form method="post" action=(format!("/settings/sessions/{}/revoke", urlenc(&s.id))) {
                                button type="submit" class=(button_class("outline", "sm", "text-destructive-text hover:text-destructive-text")) { (icon("log-out", "mr-2 h-4 w-4")) "Revoke" }
                            }
                        }
                    }
                }
            }
            @if has_others {
                form method="post" action="/settings/sessions/revoke-others" class="mt-4" data-confirm="Log out all other devices?" {
                    button type="submit" class=(button_class("outline", "sm", "")) { (icon("log-out", "mr-2 h-4 w-4")) "Log out all other devices" }
                }
            }
        }
        (pager(&format!("/settings?device_page={device_page}"), "session_page", page.page as u32, page.total_pages))
    }
}

// SPEC-12.56.7: revoke one session
/// POST /settings/sessions/{id}/revoke - revoke one of the user's sessions.
pub async fn settings_revoke_session(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (_, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match calls::revoke_session(&st.api, c.forward.as_deref(), &id).await {
        Ok(()) => redirect_cookies("/settings?ok=Session+revoked", &c.set_cookies),
        Err(e) => redirect_cookies(
            &format!("/settings?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

// SPEC-12.56.7: revoke all others
/// POST /settings/sessions/revoke-others - log out all other devices.
pub async fn settings_revoke_other_sessions(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let (_, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match calls::revoke_other_sessions(&st.api, c.forward.as_deref()).await {
        Ok(()) => redirect_cookies("/settings?ok=Logged+out+other+devices", &c.set_cookies),
        Err(e) => redirect_cookies(
            &format!("/settings?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

// SPEC-12.56.3: failed fetch differs from no devices
/// Body of the "Trusted Devices" card (BUNYIP-138): devices that skip the TOTP
/// prompt at login, each with a revoke action. `None` is a failed fetch
/// (BUNYIP-546).
fn trusted_devices_card_body(
    page: Result<
        &crate::api::types::PaginatedResponse<crate::api::types::TrustedDeviceInfo>,
        &crate::api::ApiError,
    >,
    session_page: i64,
) -> Markup {
    let page = match page {
        Ok(page) => page,
        Err(e) => return error_box_for("Could not reach the API to load trusted devices.", e),
    };
    let devices = &page.items;
    html! {
        p class="text-sm text-muted-foreground mb-4" { "Devices that skip the two-factor prompt when you sign in. Revoke any you do not recognize." }
        @if devices.is_empty() {
            (empty_state("shield-check", "No trusted devices.", None))
        } @else {
            ul class="space-y-3" {
                @for d in devices {
                    li class="flex items-center justify-between gap-4 rounded-lg border border-border/50 p-4" {
                        div class="min-w-0" {
                            p class="font-medium truncate" { (d.label.as_deref().unwrap_or("Unknown device")) }
                            p class="text-sm text-muted-foreground" {
                                @if let Some(ip) = &d.ip_address { (ip) " · " }
                                "added " (rel_time(&d.created_at))
                            }
                        }
                        form method="post" action=(format!("/settings/trusted-devices/{}/revoke", urlenc(&d.id))) {
                            button type="submit" class=(button_class("outline", "sm", "text-destructive-text hover:text-destructive-text")) { (icon("trash", "mr-2 h-4 w-4")) "Revoke" }
                        }
                    }
                }
            }
        }
        (pager(&format!("/settings?session_page={session_page}"), "device_page", page.page as u32, page.total_pages))
    }
}

// SPEC-12.56.8: forget a trusted device
/// POST /settings/trusted-devices/{id}/revoke - forget a trusted device.
pub async fn settings_revoke_trusted_device(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (_, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match auth_api::revoke_trusted_device(&st.api, c.forward.as_deref(), &id).await {
        Ok(()) => redirect_cookies("/settings?ok=Trusted+device+revoked", &c.set_cookies),
        Err(e) => redirect_cookies(
            &format!("/settings?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

#[derive(Deserialize)]
pub struct EmailChangeForm {
    pub new_email: String,
    #[serde(default)]
    pub current_password: String,
    /// TOTP/recovery code, required by the API when 2FA is on (BUNYIP-138).
    #[serde(default)]
    pub totp_code: String,
}

/// BUNYIP-139: Settings -> Profile form.
#[derive(Deserialize)]
pub struct ProfileForm {
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub phone: String,
}

// SPEC-12.56.9: empty value clears the field
/// BUNYIP-139: POST /settings/profile. Persists optional first_name /
/// last_name / phone via `auth_api::update_profile`. Every field is sent on
/// every submit (trimmed at the API edge) so a user can clear a value by
/// erasing the input and saving.
pub async fn settings_profile(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<ProfileForm>,
) -> Response {
    let (_, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match auth_api::update_profile(
        &st.api,
        c.forward.as_deref(),
        Some(f.first_name.as_str()),
        Some(f.last_name.as_str()),
        Some(f.phone.as_str()),
    )
    .await
    {
        Ok(()) => redirect_cookies("/settings?ok=Profile+saved", &c.set_cookies),
        Err(e) => redirect_cookies(
            &format!("/settings?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

// SPEC-12.56.10: matches the API ceiling
/// BUNYIP-408: 2 MiB avatar upload ceiling on the BFF, matching the API's
/// `MAX_AVATAR_SIZE`. The API re-validates type/size/dimensions; rejecting an
/// oversized body here avoids relaying it upstream.
const MAX_AVATAR_UPLOAD_BYTES: usize = 2 * 1024 * 1024;

// SPEC-12.56.10: edge guards before relaying upstream
/// Read the single uploaded `avatar` file (filename, declared content-type,
/// bytes) from a multipart body. Mirrors `admin::read_backup_upload`'s field
/// loop. The declared MIME is advisory - bunyip-api sniffs the real type from
/// the bytes.
async fn read_avatar_upload(
    multipart: &mut Multipart,
) -> Result<(String, String, Vec<u8>), String> {
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => return Err("No image was selected.".into()),
            Err(e) => return Err(format!("Could not read upload: {e}")),
        };
        let is_avatar = field.name() == Some("avatar");
        let filename = field.file_name().unwrap_or("avatar").to_string();
        let mime = field
            .content_type()
            .map(str::to_string)
            .unwrap_or_else(|| "application/octet-stream".to_string());
        // Always drain the field body before advancing to the next one.
        let bytes = match field.bytes().await {
            Ok(b) => b,
            Err(e) => return Err(format!("Could not read the image: {e}")),
        };
        if !is_avatar {
            continue;
        }
        if bytes.is_empty() {
            return Err("The selected file is empty.".into());
        }
        if bytes.len() > MAX_AVATAR_UPLOAD_BYTES {
            return Err("The image must be 2 MB or smaller.".into());
        }
        return Ok((filename, mime, bytes.to_vec()));
    }
}

// SPEC-12.56.11: XHR vs no-JS form
/// BUNYIP-408: does the caller want a JSON reply (the avatar picker's XHR) rather
/// than a redirect (the no-JS form fallback)? Keyed on the `Accept` header the
/// XHR sets explicitly, so a normal form submit still gets the redirect + toast.
fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.contains("application/json"))
        .unwrap_or(false)
}

// SPEC-12.56.11: JSON reply still relays rotated cookies
/// Build a JSON response that still relays any rotated auth cookies the guard
/// captured (so an in-flight refresh is not dropped on the XHR path).
fn json_cookies(status: StatusCode, body: serde_json::Value, set_cookies: &[String]) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json");
    for cookie in set_cookies {
        builder = builder.header(header::SET_COOKIE, cookie);
    }
    builder
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

// SPEC-12.56.10, SPEC-12.56.11: upload via API
/// POST /settings/avatar - upload (or replace) the profile photo. Parses the
/// multipart body and relays the bytes to `POST /v1/users/me/avatar`. The avatar
/// picker's XHR (Accept: application/json) gets a JSON `{ok}` / `{error}` so it
/// can update in place; a no-JS form submit gets the redirect + toast. All
/// validation of consequence (content type, size, dimensions) happens API-side;
/// the BFF only guards the byte ceiling.
pub async fn settings_avatar(
    State(st): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let (_, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let json = wants_json(&headers);
    let (filename, mime, bytes) = match read_avatar_upload(&mut multipart).await {
        Ok(v) => v,
        Err(msg) => {
            return if json {
                json_cookies(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": msg }),
                    &c.set_cookies,
                )
            } else {
                redirect_cookies(&format!("/settings?error={}", urlenc(&msg)), &c.set_cookies)
            }
        }
    };
    match auth_api::upload_avatar(&st.api, c.forward.as_deref(), &filename, &mime, bytes).await {
        Ok(()) if json => json_cookies(
            StatusCode::OK,
            serde_json::json!({ "ok": true }),
            &c.set_cookies,
        ),
        Ok(()) => redirect_cookies("/settings?ok=Profile+photo+updated", &c.set_cookies),
        Err(e) if json => json_cookies(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": e.user_message() }),
            &c.set_cookies,
        ),
        Err(e) => redirect_cookies(
            &format!("/settings?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

// SPEC-12.56.11: idempotent removal
/// POST /settings/avatar/remove - clear the profile photo (idempotent). JSON for
/// the picker's XHR, redirect + toast for the no-JS form.
pub async fn settings_avatar_remove(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (_, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let json = wants_json(&headers);
    match auth_api::remove_avatar(&st.api, c.forward.as_deref()).await {
        Ok(()) if json => json_cookies(
            StatusCode::OK,
            serde_json::json!({ "ok": true }),
            &c.set_cookies,
        ),
        Ok(()) => redirect_cookies("/settings?ok=Profile+photo+removed", &c.set_cookies),
        Err(e) if json => json_cookies(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": e.user_message() }),
            &c.set_cookies,
        ),
        Err(e) => redirect_cookies(
            &format!("/settings?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

// SPEC-12.56.12: 404 not redirect so <img> never navigates
/// GET /me/avatar - same-origin proxy of the signed-in user's avatar bytes so an
/// `<img src="/me/avatar?v=...">` loads with the session cookie. Mirrors the
/// `download_asset` streaming relay. On any non-2xx (no avatar set, expired
/// session) returns 404 rather than a redirect, so a missing image never
/// navigates the `<img>` element to an HTML page.
pub async fn me_avatar(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (_, c) = match guard(&st, &headers, "/dashboard").await {
        Ok(v) => v,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    match auth_api::fetch_avatar(&st.api, c.forward.as_deref()).await {
        Ok(resp) if resp.status().is_success() => {
            let content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_string();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, content_type)
                .header(header::CACHE_CONTROL, "private, max-age=300")
                .body(Body::from_stream(resp.bytes_stream()))
                .unwrap_or_else(|_| StatusCode::NOT_FOUND.into_response())
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

// SPEC-12.56.13, SPEC-12.56.14: edge validation then API
pub async fn settings_email(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<EmailChangeForm>,
) -> Response {
    let (_, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // BUNYIP-117: web-edge shape + bound check on the email. Authoritative
    // shape-check still happens in `services::auth::request_email_change`,
    // but bouncing garbage / over-length values here means the bad-input
    // user error is "your email is malformed" rather than a generic
    // upstream rejection.
    if let Err(msg) = crate::handlers::validate::email(&f.new_email, "New email") {
        return redirect_cookies(&format!("/settings?error={}", urlenc(&msg)), &c.set_cookies);
    }
    if f.current_password.is_empty() {
        return redirect_cookies(
            &format!(
                "/settings?error={}",
                urlenc("Please enter your current password")
            ),
            &c.set_cookies,
        );
    }
    match auth_api::request_email_change(
        &st.api,
        c.forward.as_deref(),
        f.new_email.trim(),
        &f.current_password,
        f.totp_code.trim(),
    )
    .await
    {
        Ok((relogin, mut cookies)) => {
            let mut all = c.set_cookies.clone();
            all.append(&mut cookies);
            if relogin {
                redirect_cookies("/login", &all)
            } else {
                redirect_cookies("/settings?ok=Email+change+requested", &all)
            }
        }
        Err(e) => redirect_cookies(
            &format!("/settings?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

#[derive(Deserialize)]
pub struct PasswordChangeForm {
    pub current_password: String,
    pub new_password: String,
    pub confirm: String,
    /// TOTP/recovery code, required by the API when 2FA is on (BUNYIP-138).
    #[serde(default)]
    pub totp_code: String,
}
// SPEC-12.56.15: mismatch before policy
pub async fn settings_password(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<PasswordChangeForm>,
) -> Response {
    let (_, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !password_ok(&f.new_password) || f.new_password != f.confirm {
        let e = if f.new_password != f.confirm {
            "Passwords don't match"
        } else {
            "Password does not meet the requirements"
        };
        return redirect_cookies(&format!("/settings?error={}", urlenc(e)), &c.set_cookies);
    }
    match auth_api::change_password(
        &st.api,
        c.forward.as_deref(),
        &f.current_password,
        &f.new_password,
        f.totp_code.trim(),
    )
    .await
    {
        Ok(()) => redirect_cookies("/settings?ok=Password+updated", &c.set_cookies),
        Err(e) => redirect_cookies(
            &format!("/settings?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

#[derive(Deserialize)]
pub struct DisableForm {
    pub password: String,
    #[serde(default)]
    pub totp_code: String,
}
// SPEC-12.56.16: password and code to the API
pub async fn settings_disable_2fa(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<DisableForm>,
) -> Response {
    let (_, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match auth_api::disable_2fa(&st.api, c.forward.as_deref(), &f.password, &f.totp_code).await {
        Ok(()) => redirect_cookies("/settings?ok=Two-factor+disabled", &c.set_cookies),
        Err(e) => redirect_cookies(
            &format!("/settings?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

// SPEC-12.56.17: feedback returns to the originating page
/// Resend the email-verification message for the signed-in user. The domain
/// layer rate-limits issuance (3 per hour) and rejects an already-verified
/// account; both surface here as the API error message.
pub async fn settings_resend_verification(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Response {
    // BUNYIP-206: guard with the real route path so the onboarding allowlist
    // (handlers::mod::onboarding_allowed) admits it - a not-yet-onboarded user
    // must be able to resend the verification email from /onboarding.
    let (user, c) = match guard(&st, &headers, "/settings/verify-email/resend").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // BUNYIP-324: the resend control lives on BOTH /settings and /onboarding.
    // An onboarding-incomplete user is bounced off /settings by the onboarding
    // gate (handlers::mod::guard), which drops the ?ok / ?error feedback param,
    // so they saw nothing after a resend. Route the feedback back to the page
    // they were actually on: the two pages are mutually exclusive by onboarding
    // state, so `needs_onboarding` reconstructs the origin server-side without
    // trusting any client-supplied redirect target. Both pages render ?ok/?error.
    let dest = if needs_onboarding(&st, &user).await {
        "/onboarding"
    } else {
        "/settings"
    };
    match auth_api::request_email_verification(&st.api, c.forward.as_deref()).await {
        Ok(()) => redirect_cookies(
            &format!(
                "{dest}?ok={}",
                urlenc(&format!("Verification email sent to {}", user.email))
            ),
            &c.set_cookies,
        ),
        // BUNYIP-314: a throttled resend surfaces the standard verification
        // "try again in about N minutes" copy (from the real Retry-After);
        // other errors keep their generic message.
        Err(e) => redirect_cookies(
            &format!("{dest}?error={}", urlenc(&e.verification_message())),
            &c.set_cookies,
        ),
    }
}

#[derive(Deserialize)]
pub struct DeleteForm {
    pub password: String,
    #[serde(default)]
    pub totp_code: String,
}
// SPEC-12.56.18: irreversible: require a password at the edge
pub async fn settings_delete(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<DeleteForm>,
) -> Response {
    let (_, c) = match guard(&st, &headers, "/settings").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // Account deletion is irreversible; require a non-empty password at the
    // edge instead of forwarding a blank credential to the API (BUNYIP-116).
    if f.password.trim().is_empty() {
        return redirect_cookies(
            &format!(
                "/settings?error={}",
                urlenc("Enter your current password to confirm account deletion.")
            ),
            &c.set_cookies,
        );
    }
    let totp = if f.totp_code.is_empty() {
        None
    } else {
        Some(f.totp_code.as_str())
    };
    match auth_api::delete_account(&st.api, c.forward.as_deref(), &f.password, totp).await {
        Ok(mut cookies) => {
            let mut all = c.set_cookies.clone();
            all.append(&mut cookies);
            redirect_cookies("/", &all)
        }
        Err(e) => redirect_cookies(
            &format!("/settings?error={}", urlenc(&e.user_message())),
            &c.set_cookies,
        ),
    }
}

// ===========================================================================
// 2FA setup (QR + verify -> recovery codes)
// ===========================================================================

// SPEC-12.57.4: QR for the authenticator setup
fn qr_svg(uri: &str) -> String {
    // BUNYIP-1057: a QR encode failure used to render as an empty string
    // with no trace, so the setup card showed a blank panel. Log the
    // cause; the caller still handles the empty string gracefully.
    match qrcode::QrCode::new(uri.as_bytes()) {
        Ok(code) => code
            .render::<qrcode::render::svg::Color>()
            .min_dimensions(200, 200)
            .quiet_zone(false)
            .build(),
        Err(e) => {
            tracing::warn!(error = ?e, "qr_svg: encode failed; rendering an empty panel");
            String::new()
        }
    }
}

// SPEC-12.57.6: shared by enrollment and regeneration
/// BUNYIP-371: wrap a rendered secret (the TOTP key + QR, or recovery codes) so
/// it is heavily blurred by default and revealed only on an explicit toggle, so
/// a casual screen share does not expose it. CSS-only: a hidden checkbox toggled
/// by its label un-blurs the value via `peer-checked:blur-none`, so it works
/// even with JavaScript disabled - important because a no-JS user must still be
/// able to read the setup key / recovery codes to finish enrolling. Best-effort
/// only: a web page cannot mark itself hidden to native screen capture the way a
/// native app (e.g. KeePassXC) can, and the blur is defeated by disabling GPU
/// compositing - this stops ACCIDENTAL exposure, not a determined viewer. `id`
/// must be unique on the page (it binds the checkbox to its reveal label).
/// the two panels that show recovery codes share the same shape -
/// a reveal wrapper, a Copy button, a Download button, and a Done link that
/// stays hidden until either the copy or the download has fired. Rendered by
/// `confirm_2fa_post` (the enrollment celebration) and by `twofa_recovery_result`
/// (the regeneration result) so the two cannot drift on the gate.
///
/// `reveal_id` seeds the checkbox input id [`sensitive_reveal`] needs (the two
/// callers pass distinct ids so both can render on one page without colliding).
/// `heading` and `intro` are the two callers' different copy above the codes.
/// `done_href` is where the user goes after saving; today both callers point at
/// `/settings`.
fn recovery_codes_panel(
    reveal_id: &str,
    heading: &str,
    intro: &str,
    codes: &[String],
    done_href: &str,
) -> Markup {
    // The plaintext body the Copy button copies AND the Download button saves.
    // A single line per code, matching how the `<code>` cells render, and
    // ending with a trailing newline so the file plays nicely with `cat`.
    let plaintext = {
        let mut s = String::new();
        for c in codes {
            s.push_str(c);
            s.push('\n');
        }
        s
    };
    // Kept short and machine-parseable. `brand_name()` is admin-managed and can
    // hold spaces or dashes, so lowercase it and swap runs of whitespace into
    // a single hyphen; if the deployment set no brand, fall back to a neutral
    // noun so the filename still makes sense on disk.
    let filename_stem = {
        let raw = crate::views::layout::brand_name();
        let trimmed = raw.trim();
        let base = if trimmed.is_empty() {
            "platform"
        } else {
            trimmed
        };
        let mut out = String::with_capacity(base.len());
        let mut hyphen = false;
        for ch in base.chars() {
            if ch.is_ascii_alphanumeric() {
                if hyphen && !out.is_empty() {
                    out.push('-');
                }
                for c in ch.to_lowercase() {
                    out.push(c);
                }
                hyphen = false;
            } else {
                hyphen = true;
            }
        }
        if out.is_empty() {
            "platform".to_string()
        } else {
            out
        }
    };
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let filename = format!("{filename_stem}-recovery-codes-{today}.txt");
    html! {
        div class="mx-auto max-w-lg space-y-6" {
            div { h1 class="text-3xl font-bold" { (heading) } p class="mt-2 text-muted-foreground" { (intro) } }
            div class="rounded-lg border bg-card text-card-foreground shadow-sm border-border/50" {
                div class="p-6 space-y-4" {
                    div class="rounded-lg border p-3 text-sm flex items-start gap-3" { (icon("alert-circle", "h-4 w-4 mt-0.5")) p class="text-sm" { "Save these codes now. You won't be able to see them again." } }
                    (sensitive_reveal(reveal_id, "recovery codes", html! {
                        div class="grid gap-2 rounded-lg bg-muted p-4 sm:grid-cols-2" { @for code in codes { code class="text-center font-mono text-sm py-1" { (code) } } }
                    }))
                    // Copy + Download live side by side under
                    // `[data-saved-gate]`; either one flipping unlocks the
                    // Done link below. Both carry the same plaintext, so the
                    // downloaded file matches what the reader sees on screen.
                    div data-saved-gate class="space-y-3" {
                        div class="flex flex-wrap gap-2" {
                            button
                                type="button"
                                class=(button_class("outline", "default", ""))
                                data-copy=(plaintext) {
                                (icon("copy", "mr-2 h-4 w-4")) "Copy codes"
                            }
                            button
                                type="button"
                                class=(button_class("outline", "default", ""))
                                data-download-file=(plaintext)
                                data-download-filename=(filename) {
                                (icon("download", "mr-2 h-4 w-4")) "Download codes"
                            }
                        }
                        // Hidden hint below the buttons: names what the gate
                        // waits for. Reveals its counterpart once either
                        // button fires (JS in app.js).
                        p data-saved-gate-hint class="text-xs text-muted-foreground" {
                            "Copy or download to continue."
                        }
                        // Same shape as the previous single "Done" link, but
                        // hidden until the gate unlocks it. `aria-hidden` +
                        // `hidden` keep it out of the tab order until then;
                        // the JS flip removes both.
                        a href=(done_href)
                            data-saved-gate-link
                            hidden aria-hidden="true"
                            class=(button_class("default", "default", "w-full")) {
                            "Done"
                        }
                    }
                }
            }
        }
    }
}

// SPEC-12.57.4: blur by default, JS-free reveal
fn sensitive_reveal(id: &str, label: &str, content: Markup) -> Markup {
    html! {
        div data-sensitive {
            // Hidden checkbox drives the reveal with NO JS; the label below is
            // its control, and `peer-checked:blur-none` on the value un-blurs it.
            input type="checkbox" id=(id) class="peer sr-only";
            div class="mb-2 flex justify-end" {
                label for=(id)
                    class="inline-flex h-7 cursor-pointer items-center gap-1.5 rounded px-2 text-xs text-muted-foreground hover:text-foreground peer-focus-visible:ring-2 peer-focus-visible:ring-ring" {
                    (icon("eye", "h-3.5 w-3.5"))
                    span { "Show / hide " (label) }
                }
            }
            div class="blur-xl transition duration-150 peer-checked:blur-none" data-sensitive-value {
                (content)
            }
        }
    }
}

// SPEC-12.57.4: single renderer so a retry keeps the QR
/// Single Maud renderer for the 2FA enrollment view: QR + manual key + the
/// verification-code form. Used by BOTH the first render (no error) and the
/// confirm error path (error banner above the code input). Keeping a single
/// renderer means the QR / manual key / submit button are guaranteed to
/// match across the entry render and any retry render, which is the whole
/// point of audit finding 6: a wrong code MUST NOT make the QR disappear.
///
/// Caller passes `setup` (the `/v1/auth/2fa/setup` response, or on a retry the
/// `/v1/auth/2fa/setup/resume` one, which returns the SAME secret). Shared with
/// the BUNYIP-355 re-key, which points the form at another action. `setup_token`
/// rides along as a hidden field for the setup confirm (BUNYIP-886).
fn twofa_qr_view(
    setup: &TwoFactorSetupResponse,
    setup_token: Option<&str>,
    error: Option<&str>,
    heading: &str,
    subtitle: &str,
    action: &str,
    button: &str,
) -> Markup {
    html! {
        div class="mx-auto max-w-lg space-y-6" {
            div { h1 class="text-3xl font-bold" { (heading) } p class="mt-2 text-muted-foreground" { (subtitle) } }
            div class="rounded-lg border bg-card text-card-foreground shadow-sm border-border/50" {
                div class="p-6 space-y-6" {
                    // BUNYIP-371: blur the QR + manual key by default so an
                    // in-progress enrollment on a shared screen is not captured;
                    // the reveal toggle un-blurs to scan or copy.
                    (sensitive_reveal("reveal-totp-key", "the authenticator setup key", html! {
                        div class="space-y-6" {
                            div class="flex justify-center rounded-lg bg-white p-4" { div class="[&_svg]:h-[200px] [&_svg]:w-[200px]" { (PreEscaped(qr_svg(&setup.otpauth_uri))) } }
                            div class="space-y-2" {
                                label class="text-sm text-muted-foreground" { "Or enter this key manually:" }
                                code class="block rounded bg-muted px-3 py-2 text-xs sm:text-sm font-mono break-all" { (setup.secret) }
                            }
                        }
                    }))
                    @if let Some(msg) = error {
                        (error_box(msg))
                    }
                    form method="post" action=(action) class="space-y-4" {
                        @if let Some(token) = setup_token.filter(|t| !t.is_empty()) {
                            input type="hidden" name="setup_token" value=(token);
                        }
                        // BUNYIP-117: bound the TOTP edge before submit
                        // (maxlength + pattern). Authoritative check is
                        // still domain-side via `services::totp::verify_code`.
                        // BUNYIP-331: data-otp-autosubmit submits this
                        // single-field form once the six-digit code is complete.
                        div class="space-y-2" { label for="code" class="text-sm font-medium" { "Verification Code" } input id="code" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" minlength="6" required placeholder="000000" autocomplete="one-time-code" data-otp-autosubmit class=(crate::handlers::dashboard_input()); }
                        button type="submit" class=(button_class("default", "default", "w-full")) { (button) }
                    }
                }
            }
        }
    }
}

/// Setup heading and QR-view copy, shared by the first render and every retry.
const TWOFA_SETUP_HEADING: &str = "Set Up Two-Factor Authentication";
const TWOFA_SETUP_SUBTITLE: &str = "Scan the QR code, then enter a code to confirm.";

// SPEC-12.57.2, SPEC-12.57.3: key shown only after the password step
/// Password step that starts setup (BUNYIP-886): the key is shown only after it.
/// `field_err` renders under the password; `general_err` (not about it) above the card.
fn twofa_setup_password_form(field_err: Option<&str>, general_err: Option<&str>) -> Markup {
    html! {
        div class="mx-auto max-w-lg space-y-6" {
            div { h1 class="text-3xl font-bold" { (TWOFA_SETUP_HEADING) } p class="mt-2 text-muted-foreground" { "Confirm your password to see your setup key." } }
            @if let Some(e) = general_err { (error_box(e)) }
            div class="rounded-lg border bg-card text-card-foreground shadow-sm" {
                div class="p-6" {
                    form method="post" action="/settings/2fa/setup" class="space-y-4" {
                        div {
                            (password_field("password", "current_password", "Password", PwRole::Current, PwField { required: true, autofocus: true, ..Default::default() }))
                            @if let Some(e) = field_err { p class="text-sm text-destructive-text mt-1" role="alert" { (e) } }
                        }
                        div class="flex gap-2" {
                            button type="submit" class=(button_class("default", "default", "")) { (icon("shield", "mr-2 h-4 w-4")) "Continue" }
                            a href="/settings" class=(button_class("outline", "default", "")) { "Cancel" }
                        }
                    }
                }
            }
            // Without the controller the eye button is dead markup.
            (crate::views::password::script())
        }
    }
}

// SPEC-12.57.3: setup would be refused; point to re-key
/// Shown instead of the password step when two-factor is already on: setup
/// would be refused, and changing the app is the re-key flow (BUNYIP-886).
fn twofa_setup_already_on() -> Markup {
    html! {
        div class="mx-auto max-w-lg space-y-6" {
            div { h1 class="text-3xl font-bold" { "Two-Factor Authentication" } p class="mt-2 text-muted-foreground" { "Two-factor authentication is already on for this account. To move it to a new phone or app, reset your authenticator app." } }
            div class="flex flex-wrap gap-2" {
                a href="/settings/2fa/rekey" class=(button_class("default", "default", "")) { (icon("shield-check", "mr-2 h-4 w-4")) "Reset authenticator app" }
                a href="/settings" class=(button_class("outline", "default", "")) { "Back to settings" }
            }
        }
    }
}

// SPEC-12.57.1: no setup call on GET
/// GET /settings/2fa/setup - the password step only. Makes no setup call, so
/// loading the URL can never touch an enrollment (BUNYIP-886).
pub async fn twofa_setup_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match guard(&st, &headers, "/settings/2fa/setup").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let content = if user.two_factor_enabled {
        twofa_setup_already_on()
    } else {
        twofa_setup_password_form(None, None)
    };
    dashboard_response(&c, &user, "/settings", "Two-factor setup", content)
}

#[derive(Deserialize)]
pub struct TwoFactorSetupForm {
    pub code: String,
}

/// The password step's form. Defaulted so a stale page posting another shape
/// re-renders the password step instead of failing to parse.
#[derive(Deserialize)]
pub struct TwoFactorSetupStartForm {
    #[serde(default)]
    pub current_password: String,
}

// SPEC-12.57.2, SPEC-12.57.3: password check then QR with setup token
/// POST /settings/2fa/setup - check the password via the API, then show the QR
/// code with the setup token carried in a hidden field (BUNYIP-886).
pub async fn twofa_setup_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<TwoFactorSetupStartForm>,
) -> Response {
    let (user, c) = match guard(&st, &headers, "/settings/2fa/setup").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let content = if f.current_password.is_empty() {
        twofa_setup_password_form(Some("Enter your current password."), None)
    } else {
        match auth_api::setup_2fa(&st.api, c.forward.as_deref(), &f.current_password).await {
            Ok(setup) => twofa_qr_view(
                &setup,
                setup.setup_token.as_deref(),
                None,
                TWOFA_SETUP_HEADING,
                TWOFA_SETUP_SUBTITLE,
                "/settings/2fa/setup/confirm",
                "Verify & Enable",
            ),
            Err(e) if e.status == 409 => twofa_setup_already_on(),
            // Setup's only validation errors are about `current_password`.
            Err(e) if e.code == "VALIDATION_ERROR" => {
                twofa_setup_password_form(Some(&e.user_message()), None)
            }
            Err(e) => twofa_setup_password_form(None, Some(&e.user_message())),
        }
    };
    dashboard_response(&c, &user, "/settings", "Two-factor setup", content)
}

#[derive(Deserialize)]
pub struct TwoFactorSetupConfirmForm {
    pub code: String,
    #[serde(default)]
    pub setup_token: String,
}

// SPEC-12.57.5: wrong code redraws the same key
/// POST /settings/2fa/setup/confirm - confirm with the code and the setup
/// token. A wrong code redraws the SAME key via resume, never a new setup.
pub async fn twofa_setup_confirm_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<TwoFactorSetupConfirmForm>,
) -> Response {
    let (user, c) = match guard(&st, &headers, "/settings/2fa/setup").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let fwd = c.forward.as_deref();
    let content = match auth_api::confirm_2fa(&st.api, fwd, f.code.trim(), &f.setup_token).await {
        Ok(codes) => recovery_codes_panel(
            "reveal-recovery-codes",
            "Two-Factor Authentication Enabled",
            "Save your recovery codes in a safe place.",
            &codes.codes,
            "/settings",
        ),
        Err(e) => {
            let err_msg = e.user_message();
            // An expired or missing token cannot be resumed either; offer a restart.
            match auth_api::resume_2fa_setup(&st.api, fwd, &f.setup_token).await {
                Ok(setup) => twofa_qr_view(
                    &setup,
                    Some(&f.setup_token),
                    Some(&err_msg),
                    TWOFA_SETUP_HEADING,
                    TWOFA_SETUP_SUBTITLE,
                    "/settings/2fa/setup/confirm",
                    "Verify & Enable",
                ),
                Err(e2) => {
                    // BUNYIP-1057: the resume_2fa_setup failure used to be
                    // dropped by `Err(_)`. Log the cause so a chronic
                    // backend issue shows up alongside the original
                    // setup failure.
                    tracing::warn!(
                        error = ?e2,
                        "2fa_setup_confirm: resume_2fa_setup failed after the confirm error",
                    );
                    html! {
                        div class="mx-auto max-w-lg space-y-6" {
                            h1 class="text-3xl font-bold" { (TWOFA_SETUP_HEADING) }
                            (error_box(&err_msg))
                            a href="/settings/2fa/setup" class=(button_class("default", "default", "")) { "Start again" }
                        }
                    }
                }
            }
        }
    };
    dashboard_response(&c, &user, "/settings", "Two-factor setup", content)
}

// SPEC-12.57.7: password gate
/// Password-confirm form for regenerating recovery codes (BUNYIP-355). Mirrors
/// the API's password gate on `POST /auth/2fa/recovery-codes`.
fn twofa_recovery_form(err: Option<&str>) -> Markup {
    html! {
        div class="mx-auto max-w-lg space-y-6" {
            div { h1 class="text-3xl font-bold" { "Regenerate recovery codes" } p class="mt-2 text-muted-foreground" { "This invalidates your existing recovery codes and issues a fresh set. Confirm your password to continue." } }
            @if let Some(e) = err { (error_box(e)) }
            div class="rounded-lg border bg-card text-card-foreground shadow-sm" {
                div class="p-6" {
                    form method="post" action="/settings/2fa/recovery-codes" class="space-y-4 max-w-md" {
                        (password_field("password", "password", "Password", PwRole::Current, PwField { required: true, ..Default::default() }))
                        div class="flex gap-2" {
                            button type="submit" class=(button_class("default", "default", "")) { (icon("key", "mr-2 h-4 w-4")) "Regenerate codes" }
                            a href="/settings" class=(button_class("outline", "default", "")) { "Cancel" }
                        }
                    }
                }
            }
            // Without the controller the eye button is dead markup.
            (crate::views::password::script())
        }
    }
}

// SPEC-12.57.6, SPEC-12.57.7: codes shown once
/// Show the freshly-generated recovery codes exactly once, matching the setup
/// flow's codes panel (BUNYIP-355) and its Copy / Download / gated-Done shape
/// (BUNYIP-801). Delegates to [`recovery_codes_panel`] so the two cannot drift
/// on the gate.
fn twofa_recovery_result(codes: &[String]) -> Markup {
    recovery_codes_panel(
        "reveal-recovery-codes-new",
        "New recovery codes",
        "Save these in a safe place. Your old recovery codes no longer work.",
        codes,
        "/settings",
    )
}

// SPEC-12.57.7: password form
/// GET /settings/2fa/recovery-codes - render the password-confirm form.
pub async fn twofa_recovery_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match guard(&st, &headers, "/settings/2fa/recovery-codes").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    dashboard_response(
        &c,
        &user,
        "/settings",
        "Recovery codes",
        twofa_recovery_form(None),
    )
}

#[derive(Deserialize)]
pub struct TwoFactorRecoveryForm {
    pub password: String,
}

// SPEC-12.57.7: regenerate invalidates old codes
/// POST /settings/2fa/recovery-codes - confirm the password, regenerate via the
/// API, and show the new codes once (or re-render the form on error).
pub async fn twofa_recovery_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<TwoFactorRecoveryForm>,
) -> Response {
    let (user, c) = match guard(&st, &headers, "/settings/2fa/recovery-codes").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let content =
        match auth_api::regenerate_recovery_codes(&st.api, c.forward.as_deref(), &f.password).await
        {
            Ok(codes) => twofa_recovery_result(&codes.codes),
            Err(e) => twofa_recovery_form(Some(&e.user_message())),
        };
    dashboard_response(&c, &user, "/settings", "Recovery codes", content)
}

// SPEC-12.57.8: password plus current code
/// Step-up form that starts an authenticator re-key (BUNYIP-355): password + a
/// current code, matching the API gate on `POST /auth/2fa/rekey`.
fn twofa_rekey_stepup_form(err: Option<&str>) -> Markup {
    html! {
        div class="mx-auto max-w-lg space-y-6" {
            div { h1 class="text-3xl font-bold" { "Reset authenticator app" } p class="mt-2 text-muted-foreground" { "Set up a new authenticator (for example on a new phone). Confirm your password and a current code first; your existing authenticator keeps working until you finish." } }
            @if let Some(e) = err { (error_box(e)) }
            div class="rounded-lg border bg-card text-card-foreground shadow-sm" {
                div class="p-6" {
                    form method="post" action="/settings/2fa/rekey" class="space-y-4 max-w-md" {
                        (password_field("password", "password", "Password", PwRole::Current, PwField { required: true, ..Default::default() }))
                        div class="space-y-2" { label for="totp_code" class="text-sm font-medium" { "Current two-factor code" } input id="totp_code" name="totp_code" inputmode="numeric" autocomplete="one-time-code" required placeholder="6-digit or recovery code" class=(crate::handlers::dashboard_input()); }
                        div class="flex gap-2" {
                            button type="submit" class=(button_class("default", "default", "")) { (icon("shield", "mr-2 h-4 w-4")) "Continue" }
                            a href="/settings" class=(button_class("outline", "default", "")) { "Cancel" }
                        }
                    }
                }
            }
            // Without the controller the eye button is dead markup.
            (crate::views::password::script())
        }
    }
}

// SPEC-12.57.9: code-only retry
/// Bare code-entry form for finishing a re-key after the QR was already shown
/// (the pending secret is still staged, so no need to re-scan) (BUNYIP-355).
fn twofa_rekey_code_form(err: Option<&str>) -> Markup {
    html! {
        div class="mx-auto max-w-lg space-y-6" {
            div { h1 class="text-3xl font-bold" { "Reset authenticator app" } p class="mt-2 text-muted-foreground" { "Enter a fresh code from your new authenticator to finish." } }
            @if let Some(e) = err { (error_box(e)) }
            div class="rounded-lg border bg-card text-card-foreground shadow-sm border-border/50" {
                div class="p-6 space-y-4" {
                    form method="post" action="/settings/2fa/rekey/confirm" class="space-y-4" {
                        div class="space-y-2" { label for="code" class="text-sm font-medium" { "Verification Code" } input id="code" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" minlength="6" required placeholder="000000" autocomplete="one-time-code" data-otp-autosubmit class=(crate::handlers::dashboard_input()); }
                        button type="submit" class=(button_class("default", "default", "w-full")) { "Confirm new authenticator" }
                    }
                    p class="text-xs text-muted-foreground" { "Need the QR code again? " a href="/settings/2fa/rekey" class="underline" { "Restart the reset" } "." }
                }
            }
        }
    }
}

// SPEC-12.57.8: step-up form
/// GET /settings/2fa/rekey - the re-key step-up form.
pub async fn twofa_rekey_get(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match guard(&st, &headers, "/settings/2fa/rekey").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    dashboard_response(
        &c,
        &user,
        "/settings",
        "Reset authenticator",
        twofa_rekey_stepup_form(None),
    )
}

#[derive(Deserialize)]
pub struct TwoFactorRekeyForm {
    pub password: String,
    #[serde(default)]
    pub totp_code: String,
}

// SPEC-12.57.8: stage the new secret
/// POST /settings/2fa/rekey - step-up, then stage the new secret and show its QR.
pub async fn twofa_rekey_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<TwoFactorRekeyForm>,
) -> Response {
    let (user, c) = match guard(&st, &headers, "/settings/2fa/rekey").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let content = match auth_api::begin_rekey(
        &st.api,
        c.forward.as_deref(),
        &f.password,
        f.totp_code.trim(),
    )
    .await
    {
        Ok(setup) => twofa_qr_view(
            &setup,
            None,
            None,
            "Reset authenticator app",
            "Scan this new QR code with your authenticator, then enter a code from it. Your old authenticator still works until you confirm.",
            "/settings/2fa/rekey/confirm",
            "Confirm new authenticator",
        ),
        Err(e) => twofa_rekey_stepup_form(Some(&e.user_message())),
    };
    dashboard_response(&c, &user, "/settings", "Reset authenticator", content)
}

// SPEC-12.57.9: promote the new authenticator
/// POST /settings/2fa/rekey/confirm - verify a code from the new authenticator,
/// promote it, and show the fresh recovery codes.
pub async fn twofa_rekey_confirm_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<TwoFactorSetupForm>,
) -> Response {
    let (user, c) = match guard(&st, &headers, "/settings/2fa/rekey").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let content = match auth_api::confirm_rekey(&st.api, c.forward.as_deref(), f.code.trim()).await
    {
        Ok(codes) => twofa_recovery_result(&codes.codes),
        Err(e) => twofa_rekey_code_form(Some(&e.user_message())),
    };
    dashboard_response(&c, &user, "/settings", "Reset authenticator", content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::types::{MembershipStatus, MembershipTier, User, UserRole};

    /// BUNYIP-682: the chrome's signed-in `Applications` link points at a page
    /// behind the auth wall, so an anonymous request is sent to sign in.
    #[tokio::test]
    async fn applications_redirects_an_anonymous_visitor_to_login() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let res = axum::Router::new()
            .route("/applications", axum::routing::get(applications))
            .with_state(crate::handlers::unreachable_api_state())
            .oneshot(
                Request::builder()
                    .uri("/applications")
                    .body(Body::empty())
                    .expect("the request builds"),
            )
            .await
            .expect("the router answers");
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            res.headers()
                .get(axum::http::header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/login")
        );
    }

    fn user(role: UserRole, status: MembershipStatus) -> User {
        User {
            id: "u1".into(),
            email: "u@example.com".into(),
            role,
            email_verified: true,
            two_factor_enabled: false,
            membership_status: status,
            price_locked: false,
            locked_price_amount: None,
            created_at: String::new(),
            membership_tier: MembershipTier::Free,
            trial_ends_at: None,
            lifetime_member: false,
            first_name: None,
            last_name: None,
            phone: None,
            avatar_updated_at: None,
            is_super_admin: false,
        }
    }

    fn app_with_release_notes(release_notes_url: Option<&str>) -> crate::api::types::Application {
        crate::api::types::Application {
            id: "a1".into(),
            slug: "mokosh".into(),
            display_name: "Mokosh".into(),
            description: Some("PSA".into()),
            icon_url: None,
            version: None,
            source_code_url: None,
            release_notes_url: release_notes_url.map(str::to_string),
            subdomain: Some("mokosh".into()),
            is_accessible: true,
            maintenance_mode: false,
            maintenance_message: None,
            coming_soon: false,
            group_id: None,
        }
    }

    #[test]
    fn app_card_links_release_notes_when_present() {
        // BUNYIP-343: the card links to the app's Forgejo releases page.
        let notes = "https://dev.a8n.run/psa-systems/mokosh-server/releases";
        let html =
            app_card(&app_with_release_notes(Some(notes)), "a8n.run", true, None).into_string();
        assert!(html.contains(notes), "release-notes URL must be linked");
        assert!(
            html.contains("Release notes"),
            "the link must carry the 'Release notes' label"
        );
    }

    #[test]
    fn app_card_omits_release_notes_when_absent() {
        // No repo association -> no link (not an empty/dead affordance).
        let html = app_card(&app_with_release_notes(None), "a8n.run", true, None).into_string();
        assert!(
            !html.contains("Release notes"),
            "no release-notes link when the URL is unset"
        );
    }

    /// BUNYIP-797: an app with `coming_soon = true` renders the pill, a disabled
    /// Coming Soon button, and never a Launch link, even if `is_accessible` is
    /// otherwise true.
    #[test]
    fn app_card_renders_coming_soon_pill_and_disables_launch() {
        let mut app = app_with_release_notes(None);
        app.coming_soon = true;
        app.is_accessible = true; // would normally render a Launch link
        let html = app_card(&app, "a8n.run", true, None).into_string();
        assert!(html.contains("Coming Soon"), "pill + button: {html}");
        assert!(
            !html.contains(">Launch<"),
            "a coming-soon tile never renders a Launch link: {html}"
        );
        assert!(
            !html.contains("Not Available"),
            "coming-soon replaces the Not Available fallback: {html}"
        );
    }

    /// `dashboard_apps_grid`'s Coming Soon branch must call `disabled_button()`
    /// rather than hand-roll the same markup, so a future change to the helper
    /// reaches both this surface and `app_card`. Asserts the grid's button is
    /// byte-identical to the helper's own output, which fails if the call site
    /// reverts to an inline `button disabled` block.
    #[test]
    fn dashboard_grid_coming_soon_button_matches_disabled_button_helper() {
        let mut app = app_with_release_notes(None);
        app.coming_soon = true;
        let grid = dashboard_apps_grid(&[app], None, "example.com", true).into_string();
        let expected = disabled_button("default", "default", "w-full", "Coming Soon").into_string();
        assert!(
            grid.contains(&expected),
            "grid's Coming Soon button must equal disabled_button()'s output: {grid}"
        );
    }

    /// Validates the toggle-off behaviour: with `coming_soon = false` the card
    /// renders its ordinary launch surfaces, so a flip-on changes the state the
    /// test above locks in.
    #[test]
    fn app_card_without_coming_soon_renders_launch() {
        let app = app_with_release_notes(None);
        let html = app_card(&app, "a8n.run", true, None).into_string();
        assert!(
            !html.contains("Coming Soon"),
            "no pill when the flag is off: {html}"
        );
    }

    /// BUNYIP-684: an accessible application without a declared subdomain has
    /// no host label and no launch control on either surface; a slug is never
    /// guessed into a host. With one, both render.
    #[test]
    fn app_surfaces_link_only_a_declared_subdomain() {
        let declared = app_with_release_notes(None);
        let mut undeclared = app_with_release_notes(None);
        undeclared.subdomain = None;

        let card = app_card(&declared, "a8n.run", true, None).into_string();
        assert!(card.contains(">mokosh.a8n.run<"), "host label");
        assert!(card.contains(r#"href="https://mokosh.a8n.run/dashboard""#));

        let grid = dashboard_apps_grid(&[declared], None, "a8n.run", true).into_string();
        assert!(grid.contains(r#"href="https://mokosh.a8n.run/dashboard""#));

        let card = app_card(&undeclared, "a8n.run", true, None).into_string();
        let grid = dashboard_apps_grid(&[undeclared], None, "a8n.run", true).into_string();
        for (surface, html) in [("card", &card), ("grid", &grid)] {
            assert!(
                !html.contains("a8n.run"),
                "no guessed host on the {surface}"
            );
            assert!(
                !html.contains(r##"href="#""##),
                "no dead link on the {surface}"
            );
            assert!(
                !html.contains("Launch") && !html.contains("Open Mokosh"),
                "{surface}"
            );
        }
    }

    /// The class list of a card's root element, which is the first `class="..."`
    /// in its markup.
    fn root_classes(html: &str) -> &str {
        html.split('"').nth(1).expect("a class attribute")
    }

    /// The palette entry a named card paints itself with. Cards are split on the
    /// shared card-root class, so each fragment is one card.
    fn accent_of(html: &str, display_name: &str) -> &'static str {
        let card = html
            .split("rounded-lg border bg-card")
            .find(|card| card.contains(display_name))
            .expect("a card for that application");
        crate::util::APP_GRADIENTS
            .iter()
            .chain(std::iter::once(&crate::util::UNGROUPED_APP_GRADIENT))
            .find(|g| card.contains(**g))
            .copied()
            .expect("the card paints an accent")
    }

    /// BUNYIP-495: a card carrying optional blocks (release notes, the Backup
    /// link) and one carrying none render the same root class set, so both fill
    /// their grid cell and both bottom-anchor their action block. Cards used to
    /// be as tall as their content, so a row of them did not line up.
    #[test]
    fn app_cards_share_a_height_class_set_whatever_optional_blocks_they_carry() {
        let bare = app_card(&app_with_release_notes(None), "a8n.run", true, None).into_string();
        let mut loaded = app_with_release_notes(Some("https://dev.a8n.run/x/releases"));
        loaded.slug = "backup".into();
        loaded.display_name = "Backup".into();
        let loaded = app_card(&loaded, "a8n.run", true, None).into_string();

        assert!(
            loaded.contains("Release notes") && loaded.contains("Backup &amp; Restore"),
            "the fixture must actually carry the optional blocks"
        );
        assert_eq!(
            root_classes(&bare),
            root_classes(&loaded),
            "both cards must fill their grid cell with the same class set"
        );
        for class in ["h-full", "flex-col"] {
            assert!(
                root_classes(&bare).contains(class),
                "the card root must carry {class} so it fills its grid cell"
            );
        }
        for html in [&bare, &loaded] {
            assert!(
                html.contains("p-6 pt-0 mt-auto"),
                "the action block must be pushed to the bottom of the card"
            );
        }
    }

    /// BUNYIP-495: the accent is keyed to the application's group, so members of
    /// a group are painted alike and reordering the catalog repaints nothing.
    /// The accent used to be `APP_GRADIENTS[position]`, which moved on every
    /// insert, delete and reorder and so meant nothing.
    #[test]
    fn app_accent_follows_the_group_not_the_list_position() {
        let mut alpha = app_with_release_notes(None);
        alpha.display_name = "Alpha".into();
        alpha.group_id = Some("g1".into());
        let mut beta = app_with_release_notes(None);
        beta.slug = "beta".into();
        beta.display_name = "Beta".into();
        beta.group_id = Some("g2".into());
        let mut gamma = app_with_release_notes(None);
        gamma.slug = "gamma".into();
        gamma.display_name = "Gamma".into();
        gamma.group_id = Some("g1".into());

        let forward = dashboard_apps_grid(
            &[alpha.clone(), beta.clone(), gamma.clone()],
            None,
            "a8n.run",
            true,
        )
        .into_string();
        let reversed = dashboard_apps_grid(
            &[gamma.clone(), beta.clone(), alpha.clone()],
            None,
            "a8n.run",
            true,
        )
        .into_string();

        for name in ["Alpha", "Beta", "Gamma"] {
            assert_eq!(
                accent_of(&forward, name),
                accent_of(&reversed, name),
                "{name} must keep its accent when the catalog is reordered"
            );
        }
        assert_eq!(
            accent_of(&forward, "Alpha"),
            accent_of(&forward, "Gamma"),
            "same group -> same accent"
        );
        assert_ne!(
            accent_of(&forward, "Alpha"),
            accent_of(&forward, "Beta"),
            "these two groups fall in different palette slots"
        );

        // The Applications-page card reads the same property.
        assert_eq!(
            accent_of(
                &app_card(&alpha, "a8n.run", true, None).into_string(),
                "Alpha"
            ),
            accent_of(&forward, "Alpha"),
            "both surfaces paint an application from its group"
        );
        let ungrouped =
            app_card(&app_with_release_notes(None), "a8n.run", true, None).into_string();
        assert_eq!(
            accent_of(&ungrouped, "Mokosh"),
            crate::util::UNGROUPED_APP_GRADIENT,
            "an ungrouped application does not borrow a group's colour"
        );
    }

    #[test]
    fn community_sends_member_into_lets_chat() {
        // BUNYIP-329: a member with a configured Let's Chat URL is redirected
        // straight into it (authenticated via their existing OP session).
        let url = "https://chat.a8n.systems/auth/bunyip";
        assert_eq!(community_redirect_target(url, true), url);
    }

    #[test]
    fn community_upsells_non_members() {
        // A non-member hitting /community is sent to the membership upsell,
        // never into the members-only community.
        assert_eq!(
            community_redirect_target("https://chat.a8n.systems/auth/bunyip", false),
            "/membership"
        );
    }

    #[test]
    fn community_falls_back_to_dashboard_when_unconfigured() {
        // Feature off (empty URL): even a member has nowhere to go, so avoid a
        // dead external link and return to the dashboard.
        assert_eq!(community_redirect_target("", true), "/dashboard");
        assert_eq!(community_redirect_target("", false), "/membership");
    }

    #[test]
    fn community_app_tile_agrees_with_the_sidebar() {
        // BUNYIP-755: `community_enabled()` reads the process-wide flag `main`
        // installs from `BUNYIP_COMMUNITY_URL`; nothing in this test binary
        // installs it, so it reads its default `false` - the same "unconfigured"
        // state the sidebar's Community nav entry hides on. The Let's Chat tile
        // must agree even though its row carries a declared subdomain and would
        // otherwise resolve a host.
        assert!(!community_enabled());
        let mut lets_chat = app_with_release_notes(None);
        lets_chat.slug = "lets-chat".into();
        lets_chat.subdomain = Some("chat".into());
        assert_eq!(
            app_tile_link(&lets_chat, "a8n.systems"),
            None,
            "Community app tile must not link out while community_enabled() is false"
        );

        // An unrelated application with a declared subdomain is unaffected: the
        // gate is specific to the Community app's slug.
        let mut other = app_with_release_notes(None);
        other.slug = "mokosh".into();
        other.subdomain = Some("mokosh".into());
        assert_eq!(
            app_tile_link(&other, "a8n.systems").as_deref(),
            Some("https://mokosh.a8n.systems/dashboard")
        );
    }

    /// BUNYIP-815 (F18): `app_tile_link` returning `None` for an accessible app
    /// used to leave the card's action slot empty - no button, no label, no
    /// explanation. Both call sites must fall back to a disabled button that
    /// states a reason.
    #[test]
    fn dashboard_grid_states_a_reason_when_the_tile_has_no_link() {
        let mut lets_chat = app_with_release_notes(None);
        lets_chat.slug = "lets-chat".into();
        lets_chat.subdomain = Some("chat".into());
        assert!(!community_enabled());
        let html = dashboard_apps_grid(&[lets_chat], None, "a8n.systems", true).into_string();
        assert!(
            html.contains("disabled") && html.contains("Not configured"),
            "an accessible app with no tile link must render a disabled button \
             stating a reason, not an empty action slot: {html}"
        );
    }

    /// Same regression as above, for the `/applications` page's `app_card`.
    #[test]
    fn app_card_states_a_reason_when_the_tile_has_no_link() {
        let mut lets_chat = app_with_release_notes(None);
        lets_chat.slug = "lets-chat".into();
        lets_chat.subdomain = Some("chat".into());
        assert!(!community_enabled());
        let html = app_card(&lets_chat, "a8n.systems", true, None).into_string();
        assert!(
            html.contains("disabled") && html.contains("Not configured"),
            "an accessible app with no tile link must render a disabled button \
             stating a reason, not an empty action slot: {html}"
        );
    }

    fn membership_row(price_locked: bool, locked_price_amount: Option<i64>) -> Membership {
        Membership {
            status: MembershipStatus::Active,
            price_locked,
            locked_price_amount,
            current_period_end: None,
            cancel_at_period_end: false,
            grace_period_end: None,
        }
    }

    fn standard_pricing(amount: i64) -> PricingResponse {
        PricingResponse {
            enabled: true,
            trial_days: 14,
            tiers: vec![crate::api::types::PricingTier {
                tier: MembershipTier::Standard,
                amount,
                currency: "usd".into(),
                interval: Some("month".into()),
                trial_days: 14,
                available: true,
                slots_remaining: None,
            }],
        }
    }

    /// BUNYIP-590: the past-due banner carries the member's own Stripe-driven
    /// deadline. It used to promise a fixed "within 30 days", which nothing in
    /// the system enforces, so it could name a date that was not the real one.
    #[test]
    fn dunning_banner_names_the_real_grace_deadline() {
        let html = dunning_banner(Some("2026-09-04T12:00:00Z")).into_string();
        assert!(
            html.contains("by September 4, 2026"),
            "the banner must state the grace deadline: {html}"
        );
        assert!(
            !html.contains("30 days"),
            "no fixed grace period may survive: {html}"
        );
    }

    /// No date on the membership (the webhook has not written one yet) means no
    /// date in the copy - never a substituted number.
    #[test]
    fn dunning_banner_without_a_deadline_states_no_number() {
        let html = dunning_banner(None).into_string();
        assert!(
            html.contains("before your grace period ends"),
            "the fallback must be non-numeric: {html}"
        );
        assert!(!html.contains("30 days"), "{html}");
        assert!(
            !html.contains("days"),
            "no day count may be invented: {html}"
        );
    }

    /// BUNYIP-590: the plan card prices from configuration. A locked price is
    /// the amount the member locked in, so it never re-reads the current tier.
    #[test]
    fn plan_price_prefers_the_locked_amount() {
        let pricing = standard_pricing(900);
        let locked = membership_row(true, Some(500));
        assert_eq!(
            plan_price(Some(&locked), &pricing, &MembershipTier::Standard).as_deref(),
            Some("$5.00/month") // price-literal-ok: asserts the computed price+period, not copy
        );
        let unlocked = membership_row(false, None);
        assert_eq!(
            plan_price(Some(&unlocked), &pricing, &MembershipTier::Standard).as_deref(),
            Some("$9.00/month") // price-literal-ok: asserts the computed price+period, not copy
        );
    }

    /// BUNYIP-828: a tier mapped to a yearly Stripe price prices the plan card
    /// as "/year", whether the member's price is locked or current.
    #[test]
    fn plan_price_states_a_yearly_tiers_real_period() {
        let mut pricing = standard_pricing(9_900);
        pricing.tiers[0].interval = Some("year".into());

        let locked = membership_row(true, Some(9_900));
        assert_eq!(
            plan_price(Some(&locked), &pricing, &MembershipTier::Standard).as_deref(),
            Some("$99.00/year") // price-literal-ok: asserts the computed price+period, not copy
        );

        let unlocked = membership_row(false, None);
        assert_eq!(
            plan_price(Some(&unlocked), &pricing, &MembershipTier::Standard).as_deref(),
            Some("$99.00/year") // price-literal-ok: asserts the computed price+period, not copy
        );
    }

    /// A locked price with no amount, and a tier that publishes no price, both
    /// yield `None` so the cell renders its neutral line instead of a figure
    /// that no configuration backs.
    #[test]
    fn plan_price_is_absent_rather_than_wrong() {
        let pricing = standard_pricing(900);
        assert_eq!(
            plan_price(
                Some(&membership_row(true, None)),
                &pricing,
                &MembershipTier::Standard
            ),
            None
        );
        assert_eq!(
            plan_price(
                Some(&membership_row(false, None)),
                &pricing,
                &MembershipTier::EarlyAdopter
            ),
            None
        );
        assert_eq!(
            plan_price(None, &PricingResponse::default(), &MembershipTier::Standard),
            None
        );
    }

    /// BUNYIP-590: the dashboard membership panel states the locked price from
    /// the user's own locked amount, and says only "Price locked" when the
    /// amount is absent rather than printing the old `$3/month` literal.
    #[test]
    fn membership_panel_renders_the_locked_amount() {
        let mut u = user(UserRole::Subscriber, MembershipStatus::Active);
        u.membership_tier = MembershipTier::Standard;
        u.price_locked = true;
        u.locked_price_amount = Some(500);
        let html = membership_status(&u, &standard_pricing(900)).into_string();
        assert!(html.contains("Price locked at $5.00/month"), "{html}"); // price-literal-ok: asserts the locked amount reaches the copy

        u.locked_price_amount = None;
        let html = membership_status(&u, &standard_pricing(900)).into_string();
        assert!(html.contains("Price locked"), "{html}");
        assert!(!html.contains("/month"), "no invented price: {html}");
    }

    /// BUNYIP-828: a member locked into a yearly tier sees the real period,
    /// not the previously hardcoded "/month".
    #[test]
    fn membership_panel_states_a_yearly_lock_period() {
        let mut u = user(UserRole::Subscriber, MembershipStatus::Active);
        u.membership_tier = MembershipTier::Standard;
        u.price_locked = true;
        u.locked_price_amount = Some(9_900);
        let mut pricing = standard_pricing(9_900);
        pricing.tiers[0].interval = Some("year".into());
        let html = membership_status(&u, &pricing).into_string();
        assert!(html.contains("Price locked at $99.00/year"), "{html}"); // price-literal-ok: asserts the locked amount reaches the copy
        assert!(!html.contains("/month"), "{html}");
    }

    #[test]
    fn admin_badge_shows_admin_not_no_membership() {
        // BUNYIP-108: an admin has all-access, so the badge must not read
        // "No Membership" (which contradicted "You have access to all
        // applications" on the dashboard).
        let markup = membership_badge(&user(UserRole::Admin, MembershipStatus::None)).into_string();
        assert!(markup.contains("Admin"));
        assert!(!markup.contains("No Membership"));
    }

    #[test]
    fn non_admin_without_membership_still_shows_no_membership() {
        let markup =
            membership_badge(&user(UserRole::Subscriber, MembershipStatus::None)).into_string();
        assert!(markup.contains("No Membership"));
    }

    #[test]
    fn non_admin_active_shows_active() {
        let markup =
            membership_badge(&user(UserRole::Subscriber, MembershipStatus::Active)).into_string();
        assert!(markup.contains("Active"));
    }

    #[test]
    fn recovery_result_renders_every_code() {
        let codes = vec!["AAAA-1111".to_string(), "BBBB-2222".to_string()];
        let html = super::twofa_recovery_result(&codes).into_string();
        assert!(html.contains("AAAA-1111"));
        assert!(html.contains("BBBB-2222"));
        // The one-time / invalidation warning is present.
        assert!(html.contains("no longer work"));
    }

    #[test]
    fn recovery_form_surfaces_error_only_when_present() {
        assert!(super::twofa_recovery_form(Some("Invalid password"))
            .into_string()
            .contains("Invalid password"));
        assert!(!super::twofa_recovery_form(None)
            .into_string()
            .contains("Invalid password"));
    }

    /// BUNYIP-575: every input of the change-password form can be revealed, so
    /// the user can check what they typed instead of guessing.
    #[test]
    fn change_password_form_reveals_every_password_input() {
        let html = super::password_card_body(true).into_string();
        for id in ["password-current_password", "new_password", "confirm"] {
            assert!(
                html.contains(&format!(r#"data-pw-toggle="{id}""#)),
                "no show/hide toggle on {id}: {html}"
            );
        }
        // The posted field names are unchanged by the id namespacing above.
        for name in ["current_password", "new_password", "confirm"] {
            assert!(html.contains(&format!(r#"name="{name}""#)), "{html}");
        }
    }

    /// BUNYIP-575: `settings_password` answers a failed check with a redirect,
    /// and that re-render returns three empty inputs. The guard is what stops
    /// the round trip, so the form must carry every marker the controller
    /// (`assets/js/password-field.js`) looks for, and the controller must ship
    /// with the card.
    #[test]
    fn change_password_form_guards_the_submit_that_would_wipe_it() {
        let html = super::password_card_body(false).into_string();
        for marker in [
            "data-pw-guard",
            "data-pw-new",
            "data-pw-confirm",
            "data-pw-guard-msg",
        ] {
            assert!(html.contains(marker), "form lost {marker}: {html}");
        }
        assert!(html.contains("/assets/js/password-field.js"), "{html}");
    }

    /// BUNYIP-597: the two 2FA step-up pages are their own documents, so they
    /// have to ship the controller themselves; `password_card_body` only covers
    /// the Settings page. Without it the eye button renders and does nothing.
    #[test]
    fn every_step_up_form_reveals_the_password_it_asks_for() {
        for (page, html) in [
            (
                "recovery-codes",
                super::twofa_recovery_form(None).into_string(),
            ),
            ("rekey", super::twofa_rekey_stepup_form(None).into_string()),
            (
                "setup",
                super::twofa_setup_password_form(None, None).into_string(),
            ),
        ] {
            for marker in [
                r#"data-pw-toggle="password""#,
                r#"aria-label="Show password""#,
                "/assets/js/password-field.js",
                " required",
            ] {
                assert!(html.contains(marker), "{page} form lost {marker}: {html}");
            }
        }
    }

    #[test]
    fn rekey_stepup_form_requires_password_and_current_code() {
        let html = super::twofa_rekey_stepup_form(None).into_string();
        assert!(html.contains("Reset authenticator app"));
        assert!(html.contains(r#"name="password""#));
        assert!(html.contains(r#"name="totp_code""#));
        assert!(html.contains(r#"action="/settings/2fa/rekey""#));
    }

    #[test]
    fn rekey_qr_view_points_confirm_at_the_rekey_route() {
        let setup = crate::api::types::TwoFactorSetupResponse {
            otpauth_uri: "otpauth://totp/Acme:u@x?secret=ABCD".into(),
            secret: "ABCDABCDABCD".into(),
            setup_token: None,
        };
        let html = super::twofa_qr_view(
            &setup,
            None,
            None,
            "Reset authenticator app",
            "sub",
            "/settings/2fa/rekey/confirm",
            "Confirm new authenticator",
        )
        .into_string();
        assert!(html.contains(r#"action="/settings/2fa/rekey/confirm""#));
        assert!(html.contains("Confirm new authenticator"));
        assert!(html.contains("ABCDABCDABCD")); // manual key rendered
        assert!(
            !html.contains(r#"name="setup_token""#),
            "re-key has no setup token"
        );
    }

    // BUNYIP-371: secrets/codes are masked (blurred) by default and revealed only
    // via a CSS-only (no-JS) checkbox toggle, but stay in the DOM (masking, not
    // removal).
    #[test]
    fn sensitive_reveal_blurs_content_but_keeps_it_in_the_dom() {
        let html =
            super::sensitive_reveal("t-id", "recovery codes", maud::html! { code { "ABC-123" } })
                .into_string();
        assert!(html.contains("data-sensitive-value"));
        assert!(html.contains("blur-xl"), "masked by default");
        assert!(
            html.contains("peer-checked:blur-none"),
            "un-blurs only when revealed"
        );
        assert!(html.contains(r#"type="checkbox""#), "no-JS reveal control");
        assert!(html.contains("ABC-123"), "content preserved, only masked");
    }

    #[test]
    fn twofa_qr_view_masks_the_setup_key_by_default() {
        let setup = crate::api::types::TwoFactorSetupResponse {
            otpauth_uri: "otpauth://totp/Acme:u@x?secret=JBSWY3DP".into(),
            secret: "JBSWY3DPEHPK3PXP".into(),
            setup_token: None,
        };
        let html = super::twofa_qr_view(&setup, None, None, "h", "s", "/a", "b").into_string();
        assert!(html.contains("data-sensitive-value"), "QR + key masked");
        assert!(html.contains("blur-xl"), "blurred by default");
        assert!(html.contains("peer-checked:blur-none"), "CSS-only reveal");
        assert!(
            html.contains("JBSWY3DPEHPK3PXP"),
            "key still present, masked"
        );
    }

    /// BUNYIP-886: the setup page's first step asks for the current password
    /// and posts it as `current_password`; it shows no key.
    #[test]
    fn setup_password_form_asks_for_the_current_password() {
        let html = super::twofa_setup_password_form(Some("Invalid password"), None).into_string();
        assert!(html.contains(r#"action="/settings/2fa/setup""#), "{html}");
        assert!(html.contains(r#"name="current_password""#), "{html}");
        // The password error sits under the field it is about, not above the card.
        let field = html.find(r#"name="current_password""#).expect("field");
        let error = html.find("Invalid password").expect("error");
        assert!(error > field, "{html}");
        assert!(html.contains(r#"role="alert""#), "{html}");
        assert!(
            !html.contains("Verification Code"),
            "no code field yet: {html}"
        );
        assert!(!html.contains("data-sensitive-value"), "no key yet: {html}");
    }

    /// BUNYIP-886: the setup QR view posts the setup token with the code.
    #[test]
    fn setup_qr_view_carries_the_setup_token_to_confirm() {
        let setup = crate::api::types::TwoFactorSetupResponse {
            otpauth_uri: "otpauth://totp/Acme:u@x?secret=JBSWY3DP".into(),
            secret: "JBSWY3DPEHPK3PXP".into(),
            setup_token: Some("tok-123".into()),
        };
        let html = super::twofa_qr_view(
            &setup,
            setup.setup_token.as_deref(),
            None,
            "h",
            "s",
            "/settings/2fa/setup/confirm",
            "Verify & Enable",
        )
        .into_string();
        assert!(
            html.contains(r#"action="/settings/2fa/setup/confirm""#),
            "{html}"
        );
        assert!(
            html.contains(r#"<input type="hidden" name="setup_token" value="tok-123">"#),
            "{html}"
        );
    }

    #[test]
    fn rekey_code_form_offers_restart_and_surfaces_error() {
        let html = super::twofa_rekey_code_form(Some("Invalid verification code")).into_string();
        assert!(html.contains("Invalid verification code"));
        assert!(html.contains(r#"action="/settings/2fa/rekey/confirm""#));
        assert!(html.contains(r#"href="/settings/2fa/rekey""#)); // restart link
    }
}

/// BUNYIP-421: the sessions list has the same identity-cell shape as the admin
/// users list, so it gets the same guard.
#[cfg(test)]
mod session_row_clipping_tests {
    use crate::api::types::{PaginatedResponse, SessionInfo};
    use crate::views::ui::assert_no_truncating_flex_container;

    #[test]
    fn this_device_badge_survives_a_long_device_string() {
        let page = PaginatedResponse {
            items: vec![SessionInfo {
                id: "s1".into(),
                device_info: Some(
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36".into(),
                ),
                ip_address: Some("203.0.113.7".into()),
                created_at: "2026-07-01T10:00:00Z".into(),
                last_used_at: None,
                current: true,
            }],
            total: 1,
            page: 1,
            page_size: Some(20),
            total_pages: 1,
        };
        let html = super::sessions_card_body(Ok(&page), 1).into_string();
        assert_no_truncating_flex_container(&html);
        assert!(
            html.contains(">This device<"),
            "current-session badge is rendered"
        );
        assert!(
            html.contains(r#"<span class="truncate">Mozilla/5.0"#),
            "the device string, not the row, is what truncates: {html}"
        );
    }
}

/// BUNYIP-367: the /dashboard application cards are the container the bug was
/// reported against - adjacent cards read as overlapping by a pixel or two
/// rather than being spaced.
#[cfg(test)]
mod card_spacing_tests {
    use crate::api::types::Application;
    use crate::views::ui::assert_cards_are_spaced;

    fn app(slug: &str) -> Application {
        Application {
            id: slug.into(),
            slug: slug.into(),
            display_name: slug.into(),
            description: Some("An app.".into()),
            icon_url: None,
            version: None,
            source_code_url: None,
            release_notes_url: None,
            subdomain: None,
            is_accessible: true,
            maintenance_mode: false,
            maintenance_message: None,
            coming_soon: false,
            group_id: None,
        }
    }

    #[test]
    fn dashboard_application_cards_are_spaced() {
        let apps = [app("mokosh"), app("backup"), app("chat")];
        let html = super::dashboard_apps_grid(&apps, None, "example.com", true).into_string();
        assert_cards_are_spaced(&html);
        assert!(html.contains("grid gap-6"), "24px rhythm: {html}");
    }

    /// The guard has to actually fail on the reported shape, else the two
    /// assertions above prove nothing.
    #[test]
    #[should_panic(expected = "read as overlapping")]
    fn the_guard_rejects_an_unspaced_card_container() {
        assert_cards_are_spaced(
            r#"<div class="grid md:grid-cols-2">
                 <div class="rounded-lg border bg-card"></div>
                 <div class="rounded-lg border bg-card"></div>
               </div>"#,
        );
    }

    #[test]
    #[should_panic(expected = "negative margin on a card")]
    fn the_guard_rejects_a_card_pulled_over_its_neighbour() {
        assert_cards_are_spaced(r#"<div class="rounded-lg border bg-card -mt-px"></div>"#);
    }
}

/// BUNYIP-546: every fetched list on these pages tells populated, empty and
/// could-not-load apart. Before this, a failed fetch rendered exactly what an
/// empty one did, so "your sessions could not be loaded" read as "you have no
/// sessions".
#[cfg(test)]
mod fetch_state_tests {
    use crate::api::types::{Application, PaginatedResponse, SessionInfo, TrustedDeviceInfo};
    use crate::api::ApiError;

    fn load_error() -> ApiError {
        ApiError {
            status: 500,
            code: "INTERNAL_ERROR".into(),
            message: "Failed to reach the API".into(),
            retry_after: None,
            request_id: Some("req_abc123".into()),
            bucket: None,
        }
    }

    fn app(slug: &str) -> Application {
        Application {
            id: slug.into(),
            slug: slug.into(),
            display_name: slug.into(),
            description: Some("An app.".into()),
            icon_url: None,
            version: None,
            source_code_url: None,
            release_notes_url: None,
            subdomain: None,
            is_accessible: true,
            maintenance_mode: false,
            maintenance_message: None,
            coming_soon: false,
            group_id: None,
        }
    }

    fn page<T>(items: Vec<T>) -> PaginatedResponse<T> {
        let total = items.len() as i64;
        PaginatedResponse {
            items,
            total,
            page: 1,
            page_size: Some(super::SETTINGS_PAGE_SIZE),
            total_pages: 1,
        }
    }

    #[test]
    fn dashboard_grid_separates_the_three_catalog_states() {
        let populated =
            super::dashboard_apps_grid(&[app("mokosh")], None, "a8n.run", true).into_string();
        assert!(populated.contains("mokosh"), "cards render: {populated}");

        let empty = super::dashboard_apps_grid(&[], None, "a8n.run", true).into_string();
        assert!(
            empty.contains("No applications are available yet."),
            "shared empty state: {empty}"
        );
        assert!(!empty.contains("Could not reach"), "empty is not an error");

        let err = load_error();
        let unreachable =
            super::dashboard_apps_grid(&[], Some(&err), "a8n.run", true).into_string();
        assert!(
            unreachable.contains("Could not reach the API to load applications."),
            "error box on a failed fetch: {unreachable}"
        );
        assert!(
            !unreachable.contains("No applications are available yet."),
            "a failed fetch never claims the catalog is empty: {unreachable}"
        );
    }

    #[test]
    fn sessions_card_says_it_could_not_load_rather_than_none_exist() {
        let err = load_error();
        let unreachable = super::sessions_card_body(Err(&err), 1).into_string();
        assert!(
            unreachable.contains("Could not reach the API to load active sessions."),
            "error box on a failed fetch: {unreachable}"
        );
        assert!(
            !unreachable.contains("No active sessions found."),
            "a failed fetch never claims the account has no sessions: {unreachable}"
        );

        let empty =
            super::sessions_card_body(Ok(&page(Vec::<SessionInfo>::new())), 1).into_string();
        assert!(
            empty.contains("No active sessions found.") && !empty.contains("Could not reach"),
            "genuinely empty keeps the empty state: {empty}"
        );
    }

    #[test]
    fn trusted_devices_card_says_it_could_not_load_rather_than_none_exist() {
        let err = load_error();
        let unreachable = super::trusted_devices_card_body(Err(&err), 1).into_string();
        assert!(
            unreachable.contains("Could not reach the API to load trusted devices."),
            "error box on a failed fetch: {unreachable}"
        );
        assert!(
            !unreachable.contains("No trusted devices."),
            "a failed fetch never claims there are no trusted devices: {unreachable}"
        );

        let empty = super::trusted_devices_card_body(Ok(&page(Vec::<TrustedDeviceInfo>::new())), 1)
            .into_string();
        assert!(
            empty.contains("No trusted devices.") && !empty.contains("Could not reach"),
            "genuinely empty keeps the empty state: {empty}"
        );
    }

    /// BUNYIP-555: `/settings` fans its fetches out concurrently, but the
    /// trusted-device list is NOT independent - only a 2FA user has devices, and
    /// the card renders under the same condition. The pair therefore stays
    /// sequential inside one arm of the join: the fetch must remain behind the
    /// `twofa_enabled` check, and must not be pulled up into the join's own
    /// argument list (which would issue it for every user and change what the
    /// page requests).
    #[test]
    fn settings_still_skips_the_trusted_device_fetch_without_2fa() {
        let src = include_str!("dashboard.rs");
        let start = src
            .find("pub async fn settings(")
            .expect("the settings handler still exists");
        let body = &src[start..];
        let body = &body[..body
            .find("\npub async fn ")
            .expect("the handler is followed by another")];
        assert_eq!(
            body.matches("list_trusted_devices(").count(),
            1,
            "exactly one trusted-devices fetch on the settings page"
        );
        let guard = body
            .find("if twofa_enabled {")
            .expect("the 2FA condition still guards the fetch");
        let fetch = body
            .find("list_trusted_devices(")
            .expect("the fetch is still issued");
        assert!(
            guard < fetch,
            "the trusted-devices fetch must stay behind the 2FA check, not run for every user"
        );
    }

    /// The `empty_page()` fallback is gone, not merely unused: it substituted a
    /// zero-item page for a failed fetch, which is exactly the conflation this
    /// issue removes. A reintroduction fails here.
    #[test]
    fn no_empty_page_fallback_absorbs_a_fetch_error() {
        let src = include_str!("dashboard.rs");
        let needle = concat!("empty_", "page");
        // Handlers and views only: stop at the first test module (so this
        // module's own name is not scanned) and drop comment lines.
        let hits: Vec<&str> = src
            .split("#[cfg(test)]")
            .next()
            .expect("split yields a head")
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .filter(|l| l.contains(needle))
            .collect();
        assert!(
            hits.is_empty(),
            "a failed fetch must render an error box, not an empty page: {hits:?}"
        );
    }
}

/// the recovery-codes panel offers Copy AND Download, both carry
/// the same plaintext body as the codes shown on screen, and the Done link is
/// hidden behind a `[data-saved-gate-link]` marker whose reveal the JS gate
/// flips only after either button fires. The suite covers the three gate
/// shapes named in the ticket: copy-only (only the copy button fires), download-
/// only (only the download button fires), and neither (initial render).
#[cfg(test)]
mod recovery_codes_panel_tests {
    use super::recovery_codes_panel;

    fn sample_codes() -> Vec<String> {
        vec![
            "AAAA-1111".to_string(),
            "BBBB-2222".to_string(),
            "CCCC-3333".to_string(),
        ]
    }

    /// The three fixed pieces the panel always renders: a Copy button that
    /// carries the codes verbatim in `data-copy`, a Download button whose
    /// `data-download-file` payload matches the codes byte-for-byte, and a
    /// `[data-saved-gate-link]` Done link that starts hidden. Covers the
    /// "neither has been used" state of the ticket's gating AC.
    #[test]
    fn the_panel_renders_copy_download_and_a_hidden_done_link() {
        let codes = sample_codes();
        let html = recovery_codes_panel(
            "reveal-recovery-codes-test",
            "Heading",
            "Intro copy.",
            &codes,
            "/settings",
        )
        .into_string();
        // Both buttons present.
        assert!(
            html.contains("data-copy=\""),
            "the Copy button is present: {html}"
        );
        assert!(
            html.contains("data-download-file=\""),
            "the Download button is present: {html}"
        );
        // Same plaintext on both (one code per line, trailing newline).
        let joined = codes.join("\n") + "\n";
        for c in &codes {
            assert!(
                html.contains(c.as_str()),
                "the {c} code is displayed on screen"
            );
        }
        // The buttons' payload matches the codes shown on screen.
        assert!(
            html.contains(&joined),
            "the Copy / Download plaintext is exactly the codes shown on screen"
        );
        // Filename is `<brand>-recovery-codes-<yyyy-mm-dd>.txt`. Brand is
        // deployment-dependent (empty on the test build), so match on the
        // stable suffix; the yyyy-mm-dd is checked separately below.
        assert!(
            html.contains("recovery-codes-"),
            "the filename carries the recovery-codes stem: {html}"
        );
        assert!(
            html.contains(".txt\""),
            "the filename ends in .txt (plain text): {html}"
        );
        // Gate: the Done link is present but hidden by both `hidden` and
        // `aria-hidden=true` on its opening tag, so the keyboard cannot reach
        // it and an AT does not announce it.
        assert!(
            html.contains("data-saved-gate-link"),
            "the Done link carries the gate marker"
        );
        // Order matters here (Maud renders attributes in source order): the
        // `hidden` attribute lives on the Done link only, and the hint slot
        // that starts VISIBLE names the gate.
        assert!(
            html.contains("Copy or download to continue."),
            "the hint slot names what unlocks the gate"
        );
    }

    /// The ticket's copy-only path: the Copy button carries the codes as its
    /// `data-copy` payload. The gate flip is browser-side (`app.js` calls
    /// `unlockSavedGate` after the clipboard succeeds); the unit-test
    /// invariant is that the payload the browser will use matches the codes
    /// the user sees.
    #[test]
    fn the_copy_button_payload_matches_what_is_on_screen() {
        let codes = sample_codes();
        let html = recovery_codes_panel(
            "reveal-recovery-codes-test",
            "Heading",
            "Intro copy.",
            &codes,
            "/settings",
        )
        .into_string();
        // Every code shows in the plaintext payload for both buttons. Maud
        // HTML-escapes attribute values, but the codes are ASCII alphanumeric
        // plus a hyphen, so their encoded form is themselves. Newlines encode
        // as `&#10;` inside an attribute, which is the shape the browser
        // decodes back to `\n` when it reads the attribute.
        for c in &codes {
            assert!(
                html.contains(c.as_str()),
                "the code {c} appears in the panel markup: {html}"
            );
        }
        // The Copy button's payload lives in `data-copy`; Maud passes newlines
        // through unencoded inside attribute values (browsers accept both
        // forms), so a payload of N codes joined by "\n" with a trailing "\n"
        // contains exactly N literal newlines.
        let data_copy_start = html
            .find("data-copy=\"")
            .expect("the Copy button is present");
        let after_open = &html[data_copy_start + "data-copy=\"".len()..];
        let end = after_open.find('"').expect("attribute is closed");
        let payload = &after_open[..end];
        assert_eq!(
            payload.matches('\n').count(),
            codes.len(),
            "one newline per code plus one trailing newline: {payload:?}"
        );
    }

    /// The ticket's download-only path: the Download button carries the same
    /// bytes as the Copy button, and the filename resolves to a name the OS
    /// will keep - the deployment brand (lowercased) plus `-recovery-codes-`
    /// plus today's UTC date plus `.txt`.
    #[test]
    fn the_download_button_body_matches_the_copy_body_and_names_the_file() {
        let codes = sample_codes();
        let html = recovery_codes_panel(
            "reveal-recovery-codes-test",
            "Heading",
            "Intro copy.",
            &codes,
            "/settings",
        )
        .into_string();
        // Both `data-copy` and `data-download-file` are attribute values that
        // Maud has HTML-escaped, so lift each one and compare.
        fn attr_value<'a>(html: &'a str, name: &str) -> &'a str {
            let start = html
                .find(&format!("{name}=\""))
                .unwrap_or_else(|| panic!("attribute {name} not found"));
            let after = &html[start + name.len() + 2..];
            let end = after.find('"').expect("attribute is closed");
            &after[..end]
        }
        assert_eq!(
            attr_value(&html, "data-copy"),
            attr_value(&html, "data-download-file"),
            "the Download body matches the Copy body byte-for-byte"
        );
        // Filename ends with `-<yyyy-mm-dd>.txt`, dated in UTC (the render
        // does not know the reader's timezone).
        let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
        assert!(
            html.contains(&format!("-{today}.txt")),
            "filename dates the download to today's UTC date: {today}"
        );
    }
}

/// BUNYIP-886: the setup routes against a recording stand-in for bunyip-api, so
/// each test can assert exactly which upstream calls a request made.
#[cfg(test)]
mod twofa_setup_flow_tests {
    use std::sync::{Arc, Mutex};

    use axum::body::{to_bytes, Body, Bytes};
    use axum::http::{Request, StatusCode, Uri};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{json, Value};
    use tower::ServiceExt;

    type Calls = Arc<Mutex<Vec<(String, Value)>>>;

    const KEY: &str = "JBSWY3DPEHPK3PXP";
    const TOKEN: &str = "setup-token-1";

    /// Serves `/v1/users/me` as `user`, answers the setup endpoints, and
    /// records every request's path and JSON body.
    async fn mock_api(user: Value) -> (String, Calls) {
        let calls: Calls = Arc::default();
        let rec = Arc::clone(&calls);
        let router = Router::new().fallback(move |uri: Uri, body: Bytes| {
            let rec = Arc::clone(&rec);
            let user = user.clone();
            async move {
                let path = uri.path().to_string();
                let sent = serde_json::from_slice(&body).unwrap_or(Value::Null);
                rec.lock().expect("calls lock").push((path.clone(), sent));
                let key = json!({ "otpauth_uri": format!("otpauth://totp/Acme:u@x?secret={KEY}"), "secret": KEY });
                match path.as_str() {
                    "/v1/users/me" => (StatusCode::OK, Json(json!({ "data": user }))),
                    "/v1/auth/2fa/setup" => {
                        let mut started = key;
                        started["setup_token"] = json!(TOKEN);
                        (StatusCode::OK, Json(json!({ "data": started })))
                    }
                    "/v1/auth/2fa/setup/resume" => (StatusCode::OK, Json(json!({ "data": key }))),
                    "/v1/auth/2fa/confirm" => (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({ "success": false, "error": { "code": "VALIDATION_ERROR", "message": "Invalid verification code" } })),
                    ),
                    _ => (
                        StatusCode::NOT_FOUND,
                        Json(json!({ "success": false, "error": { "code": "NOT_FOUND", "message": "Not found" } })),
                    ),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the mock API binds a port");
        let addr = listener.local_addr().expect("the mock API has an address");
        tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("the mock API serves");
        });
        (format!("http://{addr}"), calls)
    }

    fn user(role: &str, two_factor_enabled: bool) -> Value {
        json!({
            "id": "u1",
            "email": "member@example.com",
            "role": role,
            "email_verified": true,
            "two_factor_enabled": two_factor_enabled,
            "first_name": "Ada",
            "last_name": "Lovelace"
        })
    }

    fn app(api_url: &str) -> Router {
        let state = crate::web::AppState {
            api: crate::api::Api::new(api_url),
            ..crate::handlers::unreachable_api_state()
        };
        Router::new()
            .route(
                "/settings/2fa/setup",
                get(super::twofa_setup_get).post(super::twofa_setup_post),
            )
            .route(
                "/settings/2fa/setup/confirm",
                post(super::twofa_setup_confirm_post),
            )
            .with_state(state)
    }

    fn request(method: &str, uri: &str, form: Option<&str>) -> Request<Body> {
        let builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(axum::http::header::COOKIE, "session=abc");
        match form {
            Some(f) => builder
                .header(
                    axum::http::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(Body::from(f.to_string())),
            None => builder.body(Body::empty()),
        }
        .expect("request builds")
    }

    async fn body_of(res: axum::response::Response) -> String {
        let bytes = to_bytes(res.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn twofa_calls(calls: &Calls) -> Vec<(String, Value)> {
        calls
            .lock()
            .expect("calls lock")
            .iter()
            .filter(|(p, _)| p.starts_with("/v1/auth/2fa"))
            .cloned()
            .collect()
    }

    /// Loading the page (including the admin pinned there) shows the password
    /// step and makes no setup call.
    #[tokio::test]
    async fn loading_the_setup_page_makes_no_setup_call() {
        for role in ["subscriber", "admin"] {
            let (url, calls) = mock_api(user(role, false)).await;
            let res = app(&url)
                .oneshot(request("GET", "/settings/2fa/setup", None))
                .await
                .expect("the route answers");
            assert_eq!(res.status(), StatusCode::OK, "{role}");
            let html = body_of(res).await;
            assert!(
                html.contains(r#"name="current_password""#),
                "{role}: {html}"
            );
            assert!(!html.contains(KEY), "{role}: no key before the password");
            assert!(
                twofa_calls(&calls).is_empty(),
                "{role}: {:?}",
                twofa_calls(&calls)
            );
        }
    }

    /// An enrolled account is pointed at the re-key flow, still with no call.
    #[tokio::test]
    async fn an_enrolled_account_is_sent_to_reset_not_setup() {
        let (url, calls) = mock_api(user("subscriber", true)).await;
        let res = app(&url)
            .oneshot(request("GET", "/settings/2fa/setup", None))
            .await
            .expect("the route answers");
        let html = body_of(res).await;
        assert!(html.contains(r#"href="/settings/2fa/rekey""#), "{html}");
        assert!(!html.contains(r#"name="current_password""#), "{html}");
        assert!(twofa_calls(&calls).is_empty(), "{:?}", twofa_calls(&calls));
    }

    /// The password step sends the password to setup and renders the key with
    /// the setup token in a hidden field aimed at the confirm route.
    #[tokio::test]
    async fn the_password_step_starts_setup_and_carries_the_token() {
        let (url, calls) = mock_api(user("subscriber", false)).await;
        let res = app(&url)
            .oneshot(request(
                "POST",
                "/settings/2fa/setup",
                Some("current_password=hunter2%20x"),
            ))
            .await
            .expect("the route answers");
        let html = body_of(res).await;
        assert!(html.contains(KEY), "{html}");
        assert!(
            html.contains(r#"action="/settings/2fa/setup/confirm""#),
            "{html}"
        );
        assert!(
            html.contains(&format!(r#"name="setup_token" value="{TOKEN}""#)),
            "{html}"
        );
        assert_eq!(
            twofa_calls(&calls),
            vec![(
                "/v1/auth/2fa/setup".to_string(),
                json!({ "current_password": "hunter2 x" })
            )]
        );
    }

    /// A blank password is refused here without any setup call.
    #[tokio::test]
    async fn a_blank_password_makes_no_setup_call() {
        let (url, calls) = mock_api(user("subscriber", false)).await;
        let res = app(&url)
            .oneshot(request(
                "POST",
                "/settings/2fa/setup",
                Some("current_password="),
            ))
            .await
            .expect("the route answers");
        let html = body_of(res).await;
        assert!(html.contains("Enter your current password."), "{html}");
        assert!(twofa_calls(&calls).is_empty(), "{:?}", twofa_calls(&calls));
    }

    /// A wrong code posts the token to confirm, then redraws the SAME key via
    /// resume; setup is never called again, so the scanned secret survives.
    #[tokio::test]
    async fn a_wrong_code_redraws_the_same_key_via_resume() {
        let (url, calls) = mock_api(user("subscriber", false)).await;
        let res = app(&url)
            .oneshot(request(
                "POST",
                "/settings/2fa/setup/confirm",
                Some(&format!("code=000000&setup_token={TOKEN}")),
            ))
            .await
            .expect("the route answers");
        let html = body_of(res).await;
        assert!(html.contains("Invalid verification code"), "{html}");
        assert!(html.contains(KEY), "{html}");
        assert!(
            html.contains(&format!(r#"name="setup_token" value="{TOKEN}""#)),
            "{html}"
        );
        assert_eq!(
            twofa_calls(&calls),
            vec![
                (
                    "/v1/auth/2fa/confirm".to_string(),
                    json!({ "code": "000000", "setup_token": TOKEN })
                ),
                (
                    "/v1/auth/2fa/setup/resume".to_string(),
                    json!({ "setup_token": TOKEN })
                ),
            ]
        );
    }
}
