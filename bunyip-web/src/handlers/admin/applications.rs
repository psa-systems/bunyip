//! Admin panel: Applications.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use maud::{html, Markup};
use serde::Deserialize;
use serde_json::json;

use crate::api::admin as admin_api;
use crate::api::types::{AdminApplication, AppDoc};
use crate::handlers::{admin_guard, admin_response, dashboard_input};
use crate::util::urlenc;
use crate::views::layout::{admin_block, admin_block_grid};
use crate::views::password::{password_field, PwField, PwRole};
use crate::views::ui::{
    back_link, badge, button_class, empty_state, error_box, error_box_for, icon, toggle_switch,
    toggle_switch_field,
};
use crate::web::{redirect_cookies, status_cookies, AppState};

use super::application_groups::group_assignment_form;

// SPEC-12.3.1, SPEC-12.3.2, SPEC-12.3.6
/// One row of the admin Applications list.
///
/// `data-reorder-item` + `data-app-id` mark the row for the reorder script, and
/// `draggable` makes it a native drag source; the script only starts a drag from
/// the `data-reorder-handle` button, so the toggles and Edit link stay clickable.
/// The single grip handle replaces the old stacked up/down chevrons: it is a real
/// `<button>`, so it is keyboard-focusable and the script moves the row on
/// ArrowUp/ArrowDown. `cursor-grab` + the grip icon are the drag affordance.
pub(super) fn app_admin_row(app: &AdminApplication) -> Markup {
    html! {
        div class="py-3 flex items-center justify-between gap-4" data-reorder-item data-app-id=(app.id) draggable="true" {
            div class="flex items-center gap-3 min-w-0" {
                button type="button" data-reorder-handle
                    class="cursor-grab touch-none rounded p-1 text-muted-foreground hover:text-foreground focus:outline-none focus:ring-2 focus:ring-ring"
                    aria-label=(format!("Reorder {}. Drag, or focus this handle and use the up and down arrow keys.", app.display_name)) {
                    (icon("grip-vertical", "h-5 w-5"))
                }
                div class="space-y-1 min-w-0" {
                    // `truncate` sits on the text spans, not the `space-y-1` div:
                    // ellipsis/nowrap do not apply to a block container, so a long
                    // display_name or slug stretched the row and pushed the
                    // Active/Maintenance toggles and Edit button off-row, the same
                    // failure `user_grid_row` was hardened against.
                    p class="font-medium truncate" { (app.display_name) }
                    p class="text-xs text-muted-foreground truncate" { (app.slug) }
                    (surface_tags(&SurfaceVisibility::of(app)))
                }
            }
            div class="flex items-center gap-6" {
                // Toggle switches (color + knob position convey state,
                // single click applies). Each switch is its form's submit control,
                // posting the flipped value through the /field path.
                form method="post" action=(format!("/admin/applications/{}/field", app.id)) class="flex items-center gap-2" {
                    input type="hidden" name="field" value="is_active";
                    input type="hidden" name="value" value=(if app.is_active { "false" } else { "true" });
                    // The switch is a button carrying its own aria-label,
                    // so this visible text is a span, not an unassociated label.
                    span class="text-sm text-muted-foreground" { "Active" }
                    (toggle_switch(app.is_active, "Toggle active"))
                }
                form method="post" action=(format!("/admin/applications/{}/field", app.id)) class="flex items-center gap-2" {
                    input type="hidden" name="field" value="maintenance_mode";
                    input type="hidden" name="value" value=(if app.maintenance_mode { "false" } else { "true" });
                    span class="text-sm text-muted-foreground" { "Maintenance" }
                    (toggle_switch(app.maintenance_mode, "Toggle maintenance mode"))
                }
                form method="post" action=(format!("/admin/applications/{}/field", app.id)) class="flex items-center gap-2" {
                    input type="hidden" name="field" value="coming_soon";
                    input type="hidden" name="value" value=(if app.coming_soon { "false" } else { "true" });
                    span class="text-sm text-muted-foreground" { "Coming soon" }
                    (toggle_switch(app.coming_soon, "Toggle coming soon"))
                }
                // Last URL health check result. Empty when the
                // worker has not written a row yet (flag off, or nothing has
                // ticked since bootstrap).
                (last_check_pill(app))
                a href=(format!("/admin/applications/{}/edit", app.id)) class=(button_class("outline", "sm", "")) { "Edit" }
            }
        }
    }
}

/// One admin-row pill summarising the most recent URL probe.
/// Empty when the worker has not run yet.
fn last_check_pill(app: &AdminApplication) -> Markup {
    let Some(status) = app.last_check_status.as_deref() else {
        return html! {};
    };
    let (variant, label) = match status {
        "ok" => ("success", "Reachable"),
        "http_error" => ("warning", "HTTP error"),
        "screen_refused" => ("secondary", "Refused"),
        "timeout" => ("warning", "Timeout"),
        "network_error" => ("destructive", "Unreachable"),
        _ => ("secondary", "Unknown"),
    };
    let title = app
        .last_check_error_detail
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| format!("Last check: {status}"));
    html! {
        span
            class=(format!("inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs {}", pill_class(variant)))
            title=(title)
            aria-label=(format!("Last check: {label}"))
        {
            (label)
        }
    }
}

fn pill_class(variant: &str) -> &'static str {
    match variant {
        "success" => "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
        // Amber-text AA floor: amber-700 under the 10% wash is
        // 4.34:1 on `--background`, below 4.5:1 AA; amber-800 clears every
        // surface (prior CI failure).
        "warning" => "bg-amber-500/10 text-amber-800 dark:text-amber-300",
        "destructive" => "bg-rose-500/10 text-rose-700 dark:text-rose-300",
        _ => "bg-muted text-muted-foreground",
    }
}

// SPEC-12.3.6
/// app-reorder.js's only consumer is this page's
/// `[data-reorder-list]`, so it ships here instead of the shared head.
fn reorder_script() -> Markup {
    html! { script src=(crate::views::layout::asset("/assets/js/app-reorder.js")) defer {} }
}

// SPEC-12.3.8: failures use the server-rendered error channel so they show without JavaScript
/// Query params on the applications list. `error` is set when a field toggle
/// (archive/unarchive, maintenance mode) bounces back (matches the
/// server-rendered `?error=` shape used everywhere else in this file, so a
/// failure reports the same way with or without JavaScript).
#[derive(Deserialize)]
pub struct ApplicationsQuery {
    pub error: Option<String>,
}

// SPEC-12.3.1, SPEC-12.1.8
pub async fn applications(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ApplicationsQuery>,
) -> Response {
    let (user, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let data = admin_api::applications(&st.api, c.forward.as_deref()).await;
    let fetch_error = data.as_ref().err().cloned();
    let apps = data.unwrap_or_default();

    let content = html! {
        div class="space-y-6" {
            @if let Some(e) = &q.error { (error_box(e)) }
            div class="flex items-center justify-between gap-4" {
                div { h1 class="text-3xl font-bold" { "Applications" } p class="mt-2 text-muted-foreground" { "Configure available applications." } }
                a href="/admin/applications/new" class=(button_class("default", "default", "")) { "New application" }
            }
            div class="rounded-lg border bg-card text-card-foreground shadow-sm" {
                div class="flex flex-col space-y-1.5 p-6" { h3 class="text-2xl font-semibold leading-none tracking-tight" { "All Applications" } }
                div class="p-6 pt-0" {
                    @if let Some(e) = &fetch_error {
                        (error_box_for("Could not reach the API to load applications.", e))
                    } @else if apps.is_empty() {
                        (empty_state("app-window", "No applications.", None))
                    } @else {
                        // Drag-and-drop reorder. `data-reorder-list`
                        // + `data-reorder-action` are read by assets/js/app-reorder.js,
                        // which moves rows on drag (or ArrowUp/ArrowDown on a focused
                        // handle) and POSTs the new id order to the action.
                        div class="divide-y" data-reorder-list data-reorder-action="/admin/applications/reorder" {
                            @for app in apps.iter() { (app_admin_row(app)) }
                        }
                    }
                }
            }
        }
        (reorder_script())
    };
    admin_response(&c, &user, "/admin/applications", "Applications", content)
}

#[derive(Deserialize)]
pub struct AppFieldForm {
    pub field: String,
    pub value: String,
}
// SPEC-12.3.4
pub async fn application_field(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<AppFieldForm>,
) -> Response {
    let (_, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let val = f.value == "true";
    let mut map = serde_json::Map::new();
    map.insert(f.field.clone(), json!(val));
    let body = serde_json::Value::Object(map);
    let target = match admin_api::update_application(&st.api, c.forward.as_deref(), &id, body).await
    {
        Ok(_) => "/admin/applications".to_string(),
        Err(e) => {
            tracing::warn!(app_id = %id, field = %f.field, error = ?e, "admin update application failed");
            format!(
                "/admin/applications?error={}",
                urlenc("Could not update application")
            )
        }
    };
    redirect_cookies(&target, &c.set_cookies)
}

// --- application distribution edit / create --------------------------------

/// Current values of the distribution form, borrowed for rendering. Shared by
/// the create and edit forms so the field layout cannot drift between them.
pub(super) struct DistView<'a> {
    pub(super) artifact_source: &'a str,
    pub(super) forgejo_owner: &'a str,
    pub(super) forgejo_repo: &'a str,
    pub(super) forgejo_package: &'a str,
    pub(super) pinned_release_tag: &'a str,
    pub(super) oci_image_owner: &'a str,
    pub(super) oci_image_name: &'a str,
    pub(super) pinned_image_tag: &'a str,
}

/// Identity fields shown only on the create form (the backend requires them;
/// they are immutable afterwards, so the edit form omits them).
pub(super) struct IdentityView<'a> {
    pub(super) name: &'a str,
    pub(super) slug: &'a str,
    pub(super) display_name: &'a str,
    pub(super) container_name: &'a str,
}

/// The descriptive / metadata fields the API accepts on both create and update
/// (`UpdateApplication` / `CreateApplication`): everything other than identity
/// and the distribution coordinates. Shared by the create and edit forms so the
/// field layout cannot drift between them. Borrowed for rendering.
pub(super) struct DetailsView<'a> {
    pub(super) description: &'a str,
    pub(super) icon_url: &'a str,
    pub(super) subdomain: &'a str,
    pub(super) version: &'a str,
    pub(super) source_code_url: &'a str,
    pub(super) release_notes_url: &'a str,
    pub(super) maintenance_message: &'a str,
}

// SPEC-12.4.9: an unchecked box is absent from the form body
/// An HTML checkbox submits its value only when checked, so an unchecked box is
/// absent from the form body (serde default `""`). Treat the standard checked
/// markers as true.
fn checkbox_on(s: &str) -> bool {
    s == "true" || s == "on"
}

fn details_fields(v: &DetailsView) -> Markup {
    html! {
        div class="space-y-2" { label for="description" class="text-sm font-medium" { "Description" } input id="description" name="description" value=(v.description) class=(dashboard_input()); }
        div class="space-y-2" { label for="icon_url" class="text-sm font-medium" { "Icon URL" } input id="icon_url" name="icon_url" value=(v.icon_url) class=(dashboard_input()); }
        div class="space-y-2" { label for="subdomain" class="text-sm font-medium" { "Subdomain" } input id="subdomain" name="subdomain" value=(v.subdomain) class=(dashboard_input()); }
        div class="space-y-2" { label for="version" class="text-sm font-medium" { "Version" } input id="version" name="version" value=(v.version) class=(dashboard_input()); }
        div class="space-y-2" { label for="source_code_url" class="text-sm font-medium" { "Source code URL" } input id="source_code_url" name="source_code_url" value=(v.source_code_url) class=(dashboard_input()); }
        div class="space-y-2" { label for="release_notes_url" class="text-sm font-medium" { "Release notes URL" } p class="text-xs text-muted-foreground" { "Linked from the applications view so users can see what changed (e.g. the Forgejo releases page)." } input id="release_notes_url" name="release_notes_url" value=(v.release_notes_url) class=(dashboard_input()); }
        div class="space-y-2" { label for="maintenance_message" class="text-sm font-medium" { "Maintenance message" } p class="text-xs text-muted-foreground" { "Shown to users while maintenance mode is on." } input id="maintenance_message" name="maintenance_message" value=(v.maintenance_message) class=(dashboard_input()); }
    }
}

fn distribution_fields(v: &DistView) -> Markup {
    html! {
        // Subsection subheads (smaller, muted, uppercase) so
        // "Binary (Forgejo)" / "Container (OCI)" read as nested groups under the
        // "Distribution" card title instead of competing with it.
        h4 class="text-xs font-semibold uppercase tracking-wide text-muted-foreground" { "Binary (Forgejo)" }
        div class="space-y-2" {
            label for="artifact_source" class="text-sm font-medium" { "Artifact source" }
            select id="artifact_source" name="artifact_source" class=(dashboard_input()) {
                option value="release" selected[v.artifact_source != "generic_package"] { "release" }
                option value="generic_package" selected[v.artifact_source == "generic_package"] { "generic_package" }
            }
        }
        div class="space-y-2" { label for="forgejo_owner" class="text-sm font-medium" { "Forgejo owner" } input id="forgejo_owner" name="forgejo_owner" value=(v.forgejo_owner) class=(dashboard_input()); }
        div class="space-y-2" { label for="forgejo_repo" class="text-sm font-medium" { "Forgejo repo" } input id="forgejo_repo" name="forgejo_repo" value=(v.forgejo_repo) class=(dashboard_input()); }
        div class="space-y-2" { label for="forgejo_package" class="text-sm font-medium" { "Forgejo package" } p class="text-xs text-muted-foreground" { "generic_package sources only; leave blank to clear back to the repo name." } input id="forgejo_package" name="forgejo_package" value=(v.forgejo_package) class=(dashboard_input()); }
        div class="space-y-2" { label for="pinned_release_tag" class="text-sm font-medium" { "Pinned release tag" } input id="pinned_release_tag" name="pinned_release_tag" value=(v.pinned_release_tag) class=(dashboard_input()); }
        h4 class="text-xs font-semibold uppercase tracking-wide text-muted-foreground border-t pt-4 mt-2" { "Container (OCI)" }
        div class="space-y-2" { label for="oci_image_owner" class="text-sm font-medium" { "OCI image owner" } input id="oci_image_owner" name="oci_image_owner" value=(v.oci_image_owner) class=(dashboard_input()); }
        div class="space-y-2" { label for="oci_image_name" class="text-sm font-medium" { "OCI image name" } input id="oci_image_name" name="oci_image_name" value=(v.oci_image_name) class=(dashboard_input()); }
        div class="space-y-2" { label for="pinned_image_tag" class="text-sm font-medium" { "Pinned image tag" } input id="pinned_image_tag" name="pinned_image_tag" value=(v.pinned_image_tag) class=(dashboard_input()); }
    }
}

// SPEC-12.3.3: mirrors the domain predicates so badges match what users see
/// At-a-glance visibility of an application across the three distribution
/// surfaces shown in the admin UI. Each field MIRRORS the canonical predicate
/// in `bunyip-domain` (`crates/bunyip-domain/src/models/application.rs`) so the
/// badges cannot silently disagree with what users actually see; if a domain
/// rule changes, update it here too:
/// - `hub`: the user Applications section / hub launch tile, listed by
///   `ApplicationRepository::list_active_hosted` (`is_active && is_hosted`).
/// - `binary`: `Application::is_downloadable` / `download_source` (forgejo_owner
///   + pinned_release_tag + repo-or-package depending on `artifact_source`).
/// - `oci`: `Application::is_pullable` (is_active + all three OCI fields set).
///
/// `None` and empty/whitespace string fields are both treated as absent.
pub(super) struct SurfaceVisibility {
    hub: bool,
    binary: bool,
    oci: bool,
}

impl SurfaceVisibility {
    fn of(app: &AdminApplication) -> Self {
        fn present(field: &Option<String>) -> bool {
            field.as_deref().is_some_and(|s| !s.trim().is_empty())
        }
        // Mirrors `Application::download_source`: the `generic_package` source
        // accepts a package name or falls back to the repo; every other source
        // (including the `release` default) requires the repo.
        let binary = present(&app.forgejo_owner)
            && present(&app.pinned_release_tag)
            && if app.artifact_source.as_deref() == Some("generic_package") {
                present(&app.forgejo_package) || present(&app.forgejo_repo)
            } else {
                present(&app.forgejo_repo)
            };
        let oci = app.is_active
            && present(&app.oci_image_owner)
            && present(&app.oci_image_name)
            && present(&app.pinned_image_tag);
        Self {
            hub: app.is_active && app.is_hosted,
            binary,
            oci,
        }
    }
}

/// One surface badge: a colored `on_variant` when the app reaches the surface,
/// a muted outline `off_label` ("No X") when it does not.
fn surface_badge(on: bool, on_variant: &str, on_label: &str, off_label: &str) -> Markup {
    if on {
        badge(on_variant, on_label)
    } else {
        badge("outline", off_label)
    }
}

// SPEC-12.3.3
/// The Hub / Binary / OCI surface badges for one application. Rendered on the
/// admin Applications list and the edit page so an admin can see at a glance
/// which surfaces an app is (and is not) served in.
fn surface_tags(s: &SurfaceVisibility) -> Markup {
    html! {
        div class="flex flex-wrap items-center gap-1.5" {
            (surface_badge(s.hub, "success", "Hub", "No Hub"))
            (surface_badge(s.binary, "secondary", "Binary", "No Binary"))
            (surface_badge(s.oci, "secondary", "OCI", "No OCI"))
        }
    }
}

// SPEC-12.4.1
/// Render the application create/edit form. `identity` is `Some` only for
/// create (the edit form posts distribution fields only). `surfaces` is `Some`
/// only on the edit page of a persisted app, where the Hub/Binary/OCI badges
/// can be derived; create and error re-renders pass `None`. `error` renders a
/// banner and the form keeps the submitted values for correction.
pub(super) fn application_form(
    action: &str,
    heading: &str,
    blurb: &str,
    identity: Option<&IdentityView>,
    is_hosted: bool,
    coming_soon: bool,
    details: &DetailsView,
    v: &DistView,
    surfaces: Option<&SurfaceVisibility>,
    error: Option<&str>,
) -> Markup {
    html! {
        div class="space-y-6" {
            div {
                h1 class="text-3xl font-bold" { (heading) }
                p class="mt-2 text-muted-foreground" { (blurb) }
                @if let Some(s) = surfaces { div class="mt-3" { (surface_tags(s)) } }
            }
            // The same two-column block layout as Email/Tier
            // Settings. Details and Distribution sit side by side (one column
            // below lg) inside one form, so a single Save persists everything.
            // On create the Identity fields lead as a full-width block (they
            // are absent when editing).
            form method="post" action=(action) class="space-y-6" {
                @if let Some(err) = error { (error_box(err)) }
                @if let Some(id) = identity {
                    (admin_block("Identity", None, html! {
                        div class="space-y-4" {
                            div class="space-y-2" { label for="name" class="text-sm font-medium" { "Name" } input id="name" name="name" value=(id.name) required class=(dashboard_input()); }
                            div class="space-y-2" { label for="slug" class="text-sm font-medium" { "Slug" } input id="slug" name="slug" value=(id.slug) required class=(dashboard_input()); }
                            div class="space-y-2" { label for="display_name" class="text-sm font-medium" { "Display name" } input id="display_name" name="display_name" value=(id.display_name) required class=(dashboard_input()); }
                            div class="space-y-2" { label for="container_name" class="text-sm font-medium" { "Container name" } input id="container_name" name="container_name" value=(id.container_name) required class=(dashboard_input()); }
                        }
                    }))
                }
                (admin_block_grid(vec![
                    admin_block("Details", None, html! {
                        div class="space-y-4" {
                            div class="flex items-start gap-3" {
                                (toggle_switch_field("is_hosted", "is_hosted", is_hosted, "Hosted app"))
                                div { label for="is_hosted" class="text-sm font-medium" { "Hosted app" } p class="text-xs font-normal text-muted-foreground" { "On: shows as a launchable hub tile. Off: catalog-only distribution product (downloads / OCI pulls only)." } }
                            }
                            // Coming-soon toggle; keeps the tile visible with a pill and a disabled launch button.
                            div class="flex items-start gap-3" {
                                (toggle_switch_field("coming_soon", "coming_soon", coming_soon, "Coming soon"))
                                div { label for="coming_soon" class="text-sm font-medium" { "Coming soon" } p class="text-xs font-normal text-muted-foreground" { "On: the tile shows a Coming Soon pill and the launch button is disabled, regardless of reachability." } }
                            }
                            (details_fields(details))
                        }
                    }),
                    admin_block("Distribution", None, html! {
                        div class="space-y-4" { (distribution_fields(v)) }
                    }),
                ]))
                // Full-width bordered footer under the grid so the
                // primary actions clearly terminate (and belong to) the whole
                // Details + Distribution form, not the separate Group card below.
                div class="flex items-center gap-2 border-t pt-6" {
                    button type="submit" class=(button_class("default", "default", "")) { (icon("save", "mr-2 h-4 w-4")) "Save application" }
                    a href="/admin/applications" class=(button_class("outline", "default", "")) { "Cancel" }
                }
            }
        }
    }
}

fn dist_view_from_form(f: &DistributionForm) -> DistView<'_> {
    DistView {
        artifact_source: &f.artifact_source,
        forgejo_owner: &f.forgejo_owner,
        forgejo_repo: &f.forgejo_repo,
        forgejo_package: &f.forgejo_package,
        pinned_release_tag: &f.pinned_release_tag,
        oci_image_owner: &f.oci_image_owner,
        oci_image_name: &f.oci_image_name,
        pinned_image_tag: &f.pinned_image_tag,
    }
}

fn details_view_from_dist_form(f: &DistributionForm) -> DetailsView<'_> {
    DetailsView {
        description: &f.description,
        icon_url: &f.icon_url,
        subdomain: &f.subdomain,
        version: &f.version,
        source_code_url: &f.source_code_url,
        release_notes_url: &f.release_notes_url,
        maintenance_message: &f.maintenance_message,
    }
}

// SPEC-12.4.3, SPEC-12.4.7: blank detail fields are omitted so the API keeps the stored value
/// Add every non-empty descriptive field (`DetailsView` columns) to an update /
/// create body, trimmed. Empty inputs are omitted so the backend keeps the
/// existing column (its UPDATE COALESCEs a NULL to the old value), matching the
/// "blank fields keep their current value" contract of the distribution fields.
fn insert_detail_fields(
    m: &mut serde_json::Map<String, serde_json::Value>,
    description: &str,
    icon_url: &str,
    subdomain: &str,
    version: &str,
    source_code_url: &str,
    release_notes_url: &str,
    maintenance_message: &str,
) {
    for (k, val) in [
        ("description", description),
        ("icon_url", icon_url),
        ("subdomain", subdomain),
        ("version", version),
        ("source_code_url", source_code_url),
        ("release_notes_url", release_notes_url),
        ("maintenance_message", maintenance_message),
    ] {
        if !val.trim().is_empty() {
            m.insert(k.into(), json!(val.trim()));
        }
    }
}

// SPEC-12.4.7: forgejo_package is always sent so an empty value clears it
/// Body for PUT /admin/applications/{id}: set every non-empty distribution
/// field. Empty inputs are omitted so the backend keeps the existing column
/// (its UPDATE COALESCEs a NULL to the old value), EXCEPT `forgejo_package`,
/// which is always sent so an empty value clears it to NULL (the documented
/// backend sentinel). `forgejo_package` is also forced empty on non-generic
/// sources: it is meaningless there, and re-sending a prefilled package while
/// the admin flips the source to `release` would fail backend validation.
/// `is_hosted` is always sent so the checkbox can toggle it in both directions.
pub(super) fn distribution_update_body(f: &DistributionForm) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    if !f.artifact_source.trim().is_empty() {
        m.insert("artifact_source".into(), json!(f.artifact_source.trim()));
    }
    for (k, val) in [
        ("forgejo_owner", &f.forgejo_owner),
        ("forgejo_repo", &f.forgejo_repo),
        ("pinned_release_tag", &f.pinned_release_tag),
        ("oci_image_owner", &f.oci_image_owner),
        ("oci_image_name", &f.oci_image_name),
        ("pinned_image_tag", &f.pinned_image_tag),
    ] {
        if !val.trim().is_empty() {
            m.insert(k.into(), json!(val.trim()));
        }
    }
    let package = if f.artifact_source.trim() == "generic_package" {
        f.forgejo_package.trim()
    } else {
        ""
    };
    m.insert("forgejo_package".into(), json!(package));
    m.insert("is_hosted".into(), json!(checkbox_on(&f.is_hosted)));
    // Coming-soon toggle. Always included so unchecking it clears
    // the flag (the unchecked checkbox value is "", which `checkbox_on` reads
    // as false).
    m.insert("coming_soon".into(), json!(checkbox_on(&f.coming_soon)));
    insert_detail_fields(
        &mut m,
        &f.description,
        &f.icon_url,
        &f.subdomain,
        &f.version,
        &f.source_code_url,
        &f.release_notes_url,
        &f.maintenance_message,
    );
    serde_json::Value::Object(m)
}

#[derive(Deserialize, Default)]
pub struct DistributionForm {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub icon_url: String,
    #[serde(default)]
    pub subdomain: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub source_code_url: String,
    #[serde(default)]
    pub release_notes_url: String,
    #[serde(default)]
    pub maintenance_message: String,
    #[serde(default)]
    pub artifact_source: String,
    #[serde(default)]
    pub forgejo_owner: String,
    #[serde(default)]
    pub forgejo_repo: String,
    #[serde(default)]
    pub forgejo_package: String,
    #[serde(default)]
    pub pinned_release_tag: String,
    #[serde(default)]
    pub oci_image_owner: String,
    #[serde(default)]
    pub oci_image_name: String,
    #[serde(default)]
    pub pinned_image_tag: String,
    #[serde(default)]
    pub is_hosted: String,
    /// Coming-soon toggle. An unchecked checkbox serialises as "",
    /// which `checkbox_on` reads as false.
    #[serde(default)]
    pub coming_soon: String,
}

/// GET /admin/applications/{id}/edit
/// Query params on the edit page. `error` is set when a delete attempt bounces
/// back (bad password / 2FA code) so the danger zone can show why.
#[derive(Deserialize)]
pub struct AppEditQuery {
    pub error: Option<String>,
}

// SPEC-12.4.5: a failed list fetch is told apart from a missing application
pub async fn application_edit(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<AppEditQuery>,
) -> Response {
    let (user, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // Distinguish a failed list fetch (network / auth / 5xx) from a genuinely
    // missing application; collapsing both to "not found" would mislead.
    let apps = match admin_api::applications(&st.api, c.forward.as_deref()).await {
        Ok(apps) => apps,
        Err(e) => {
            let content = html! {
                div class="space-y-6" {
                    h1 class="text-3xl font-bold" { "Edit application" }
                    (error_box(&e.user_message()))
                }
            };
            return admin_response(
                &c,
                &user,
                "/admin/applications",
                "Edit application",
                content,
            );
        }
    };
    // Groups for the assignment selector. A failed fetch degrades to no groups
    // and a disabled selector (a degraded fetch must never let a
    // "Save group" submission silently clear a real group assignment) rather
    // than blocking the edit.
    let groups_result = admin_api::application_groups(&st.api, c.forward.as_deref()).await;
    let groups_fetch_failed = groups_result.is_err();
    let groups = groups_result.unwrap_or_default();
    let content = match apps.iter().find(|a| a.id == id) {
        None => {
            html! { div class="space-y-6" { h1 class="text-3xl font-bold" { "Edit application" } p class="text-muted-foreground" { "Application not found." } } }
        }
        Some(app) => {
            let v = DistView {
                artifact_source: app.artifact_source.as_deref().unwrap_or("release"),
                forgejo_owner: app.forgejo_owner.as_deref().unwrap_or_default(),
                forgejo_repo: app.forgejo_repo.as_deref().unwrap_or_default(),
                forgejo_package: app.forgejo_package.as_deref().unwrap_or_default(),
                pinned_release_tag: app.pinned_release_tag.as_deref().unwrap_or_default(),
                oci_image_owner: app.oci_image_owner.as_deref().unwrap_or_default(),
                oci_image_name: app.oci_image_name.as_deref().unwrap_or_default(),
                pinned_image_tag: app.pinned_image_tag.as_deref().unwrap_or_default(),
            };
            let details = DetailsView {
                description: app.description.as_deref().unwrap_or_default(),
                icon_url: app.icon_url.as_deref().unwrap_or_default(),
                subdomain: app.subdomain.as_deref().unwrap_or_default(),
                version: app.version.as_deref().unwrap_or_default(),
                source_code_url: app.source_code_url.as_deref().unwrap_or_default(),
                release_notes_url: app.release_notes_url.as_deref().unwrap_or_default(),
                maintenance_message: app.maintenance_message.as_deref().unwrap_or_default(),
            };
            let surfaces = SurfaceVisibility::of(app);
            html! {
                div class="mb-4" {
                    a class=(button_class("outline", "sm", "")) href=(format!("/admin/applications/{id}/docs")) { "Manage documentation" }
                }
                (application_form(
                    &format!("/admin/applications/{id}/distribution"),
                    &format!("Edit {}", app.display_name),
                    "Edit the application details, Forgejo binary, and OCI container coordinates. Blank fields keep their current value.",
                    None,
                    app.is_hosted,
                    app.coming_soon,
                    &details,
                    &v,
                    Some(&surfaces),
                    None,
                ))
                // Match the Danger Zone's `mt-8` so the trailing
                // full-width sections keep one consistent vertical rhythm below
                // the form.
                div class="mt-8" { (group_assignment_form(&id, app.group_id.as_deref(), &groups, groups_fetch_failed)) }
                (app_danger_zone(&id, q.error.as_deref()))
            }
        }
    };
    admin_response(
        &c,
        &user,
        "/admin/applications",
        "Edit application",
        content,
    )
}

// SPEC-12.4.6
/// Danger zone on the edit page: hard-delete the application. Mirrors the
/// account self-delete UI; the API requires the admin's password + 2FA code, so
/// both fields are collected and posted to the delete handler.
fn app_danger_zone(id: &str, error: Option<&str>) -> Markup {
    html! {
        div class="rounded-lg border bg-card text-card-foreground shadow-sm border-destructive/30 mt-8" {
            div class="flex flex-col space-y-1.5 p-6" {
                h3 class="text-2xl font-semibold leading-none tracking-tight text-destructive-text flex items-center gap-2" { (icon("alert-triangle", "h-5 w-5")) "Danger Zone" }
                p class="text-sm text-muted-foreground" { "Permanently delete this application. Its entitlements, price links, and download caches are removed with it. This cannot be undone." }
            }
            div class="p-6 pt-0" {
                @if let Some(e) = error { (error_box(e)) }
                form method="post" action=(format!("/admin/applications/{id}/delete")) class="space-y-3 max-w-md mt-2" data-confirm="Permanently delete this application? This cannot be undone." {
                    (password_field("password", "password", "Password", PwRole::Current, PwField::default()))
                    div class="space-y-2" { label for="totp_code" class="text-sm font-medium" { "Two-Factor Code" } input id="totp_code" name="totp_code" placeholder="6-digit code" class=(dashboard_input()); }
                    button type="submit" class=(button_class("destructive", "default", "")) { (icon("trash", "mr-2 h-4 w-4")) "Delete application" }
                }
            }
            // Without the controller the eye button is dead markup.
            (crate::views::password::script())
        }
    }
}

// SPEC-12.4.8
/// POST /admin/applications/{id}/distribution
pub async fn application_distribution_save(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<DistributionForm>,
) -> Response {
    let (user, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let body = distribution_update_body(&f);
    match admin_api::update_application(&st.api, c.forward.as_deref(), &id, body).await {
        Ok(()) => redirect_cookies("/admin/applications", &c.set_cookies),
        Err(e) => {
            let v = dist_view_from_form(&f);
            let details = details_view_from_dist_form(&f);
            let content = application_form(
                &format!("/admin/applications/{id}/distribution"),
                "Edit application",
                "Edit the application details, Forgejo binary, and OCI container coordinates. Blank fields keep their current value.",
                None,
                checkbox_on(&f.is_hosted),
                checkbox_on(&f.coming_soon),
                &details,
                &v,
                None,
                Some(&e.user_message()),
            );
            admin_response(
                &c,
                &user,
                "/admin/applications",
                "Edit application",
                content,
            )
        }
    }
}

#[derive(Deserialize)]
pub struct ReorderForm {
    #[serde(default)]
    pub ordered_ids: Vec<String>,
}

// SPEC-12.3.5: bare status because the client script calls it with fetch
/// POST /admin/applications/reorder
/// Persist a new application display order from the drag-and-drop / keyboard
/// reorder control. Called by `fetch`, so it returns a bare status
/// rather than a redirect: the page has already moved the rows, and a redirect
/// would reload the list at the top - the "jump" this ticket removes. A failed
/// upstream call surfaces as a 502 the client turns into a toast + reload.
///
/// `admin_guard`'s signed-out and non-admin branches answer with a 302
/// redirect; `fetch` would silently follow it, the client would see `200 OK`
/// for the login page, and flash "Order saved" while nothing was saved. For
/// this endpoint auth failure is a plain 502 so the client's "treat only 204
/// as success" check in `app-reorder.js` behaves as the spec demands.
pub async fn application_reorder(
    State(st): State<AppState>,
    headers: HeaderMap,
    axum::Json(f): axum::Json<ReorderForm>,
) -> Response {
    let (_, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(_) => {
            tracing::warn!(
                "admin/applications: reorder refused for a signed-out or non-admin principal; answering 502"
            );
            return crate::web::status_cookies(StatusCode::BAD_GATEWAY, &[]);
        }
    };
    match admin_api::reorder_applications(&st.api, c.forward.as_deref(), &f.ordered_ids).await {
        Ok(()) => status_cookies(StatusCode::NO_CONTENT, &c.set_cookies),
        Err(e) => {
            // Previously `Err(_)` returned 502 with no trace.
            // Log the status, cause and request_id so a failed reorder is
            // attributable in the operator log.
            tracing::warn!(
                status = e.status,
                request_id = ?e.request_id,
                code = %e.code,
                message = %e.message,
                "admin/applications: reorder_applications failed; answering 502"
            );
            status_cookies(StatusCode::BAD_GATEWAY, &c.set_cookies)
        }
    }
}

#[derive(Deserialize)]
pub struct DeleteAppForm {
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub totp_code: String,
}

// SPEC-12.3.7
/// POST /admin/applications/{id}/delete
pub async fn application_delete(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<DeleteAppForm>,
) -> Response {
    let (_, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match admin_api::delete_application(
        &st.api,
        c.forward.as_deref(),
        &id,
        &f.password,
        &f.totp_code,
    )
    .await
    {
        // Relay any cookie the guard rotated on both paths (mirrors user_delete);
        // a plain redirect would drop a refreshed session.
        Ok(()) => redirect_cookies("/admin/applications", &c.set_cookies),
        // Bad password / 2FA code (or any failure): bounce back to this app's
        // danger zone with the API's message rather than dropping the admin on a
        // blank page.
        Err(e) => redirect_cookies(
            &format!(
                "/admin/applications/{id}/edit?error={}",
                urlenc(&e.user_message())
            ),
            &c.set_cookies,
        ),
    }
}

#[derive(Deserialize, Default)]
pub struct CreateAppForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub container_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub icon_url: String,
    #[serde(default)]
    pub subdomain: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub source_code_url: String,
    #[serde(default)]
    pub release_notes_url: String,
    #[serde(default)]
    pub maintenance_message: String,
    #[serde(default)]
    pub artifact_source: String,
    #[serde(default)]
    pub forgejo_owner: String,
    #[serde(default)]
    pub forgejo_repo: String,
    #[serde(default)]
    pub forgejo_package: String,
    #[serde(default)]
    pub pinned_release_tag: String,
    #[serde(default)]
    pub oci_image_owner: String,
    #[serde(default)]
    pub oci_image_name: String,
    #[serde(default)]
    pub pinned_image_tag: String,
    #[serde(default)]
    pub is_hosted: String,
    /// Coming-soon toggle on new entries. An unchecked checkbox
    /// serialises as "", read as false.
    #[serde(default)]
    pub coming_soon: String,
}

// SPEC-12.4.2, SPEC-12.4.3: slug ends up in OCI pull paths, so it is checked at the edge
/// Body for POST /admin/applications: required identity fields plus every
/// non-empty distribution field. Empty distribution inputs are omitted (a new
/// row has nothing to clear, and an empty string would fail backend
/// validation). `forgejo_package` is only sent on a `generic_package` source
/// (it is invalid on `release`). `is_hosted` reflects the checkbox so a
/// catalog-only product (unchecked) is not forced to the DB default of hosted.
pub(super) fn create_app_body(f: &CreateAppForm) -> Result<serde_json::Value, String> {
    use crate::handlers::validate;
    // Identity fields are bounded + slug-checked at the edge.
    // `slug` is load-bearing for OCI repo paths in
    // `Application::oci_pull_image`, so an unconstrained value would
    // silently end up in pull URLs.
    let name = validate::trim_bounded(&f.name, "Name", 200)?;
    let slug = validate::slug(&f.slug, "Slug")?;
    let display_name = validate::trim_bounded(&f.display_name, "Display name", 200)?;
    let container_name = validate::trim_bounded(&f.container_name, "Container name", 200)?;
    let mut m = serde_json::Map::new();
    m.insert("name".into(), json!(name));
    m.insert("slug".into(), json!(slug));
    m.insert("display_name".into(), json!(display_name));
    m.insert("container_name".into(), json!(container_name));
    m.insert("is_hosted".into(), json!(checkbox_on(&f.is_hosted)));
    // Coming-soon on create. Empty = false (the DB default anyway);
    // sending it explicitly lets a brand-new entry be queued as coming-soon.
    m.insert("coming_soon".into(), json!(checkbox_on(&f.coming_soon)));
    insert_detail_fields(
        &mut m,
        &f.description,
        &f.icon_url,
        &f.subdomain,
        &f.version,
        &f.source_code_url,
        &f.release_notes_url,
        &f.maintenance_message,
    );
    if !f.artifact_source.trim().is_empty() {
        m.insert("artifact_source".into(), json!(f.artifact_source.trim()));
    }
    for (k, val) in [
        ("forgejo_owner", &f.forgejo_owner),
        ("forgejo_repo", &f.forgejo_repo),
        ("pinned_release_tag", &f.pinned_release_tag),
        ("oci_image_owner", &f.oci_image_owner),
        ("oci_image_name", &f.oci_image_name),
        ("pinned_image_tag", &f.pinned_image_tag),
    ] {
        if let Some(v) = validate::trim_bounded_opt(val, k, 200)? {
            m.insert(k.into(), json!(v));
        }
    }
    if f.artifact_source.trim() == "generic_package" && !f.forgejo_package.trim().is_empty() {
        let pkg = validate::trim_bounded(&f.forgejo_package, "forgejo_package", 200)?;
        m.insert("forgejo_package".into(), json!(pkg));
    }
    Ok(serde_json::Value::Object(m))
}

// SPEC-12.4.1
/// GET /admin/applications/new
pub async fn application_new(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (user, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let id = IdentityView {
        name: "",
        slug: "",
        display_name: "",
        container_name: "",
    };
    let details = DetailsView {
        description: "",
        icon_url: "",
        subdomain: "",
        version: "",
        source_code_url: "",
        release_notes_url: "",
        maintenance_message: "",
    };
    let v = DistView {
        artifact_source: "release",
        forgejo_owner: "",
        forgejo_repo: "",
        forgejo_package: "",
        pinned_release_tag: "",
        oci_image_owner: "",
        oci_image_name: "",
        pinned_image_tag: "",
    };
    let content = application_form(
        "/admin/applications",
        "New application",
        "Create a catalog application and (optionally) its Forgejo binary and OCI container coordinates.",
        Some(&id),
        true,
        false,
        &details,
        &v,
        None,
        None,
    );
    admin_response(&c, &user, "/admin/applications", "New application", content)
}

// SPEC-12.4.4
/// POST /admin/applications
pub async fn application_create(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<CreateAppForm>,
) -> Response {
    let (user, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // Render helper so the validation-error and API-error paths share the
    // identical reconstruction of the form view.
    let render_form_error = |err: &str| -> Response {
        let id = IdentityView {
            name: &f.name,
            slug: &f.slug,
            display_name: &f.display_name,
            container_name: &f.container_name,
        };
        let v = DistView {
            artifact_source: &f.artifact_source,
            forgejo_owner: &f.forgejo_owner,
            forgejo_repo: &f.forgejo_repo,
            forgejo_package: &f.forgejo_package,
            pinned_release_tag: &f.pinned_release_tag,
            oci_image_owner: &f.oci_image_owner,
            oci_image_name: &f.oci_image_name,
            pinned_image_tag: &f.pinned_image_tag,
        };
        let details = DetailsView {
            description: &f.description,
            icon_url: &f.icon_url,
            subdomain: &f.subdomain,
            version: &f.version,
            source_code_url: &f.source_code_url,
            release_notes_url: &f.release_notes_url,
            maintenance_message: &f.maintenance_message,
        };
        let content = application_form(
            "/admin/applications",
            "New application",
            "Create a catalog application and (optionally) its Forgejo binary and OCI container coordinates.",
            Some(&id),
            checkbox_on(&f.is_hosted),
            checkbox_on(&f.coming_soon),
            &details,
            &v,
            None,
            Some(err),
        );
        admin_response(&c, &user, "/admin/applications", "New application", content)
    };
    let body = match create_app_body(&f) {
        Ok(b) => b,
        Err(msg) => return render_form_error(&msg),
    };
    match admin_api::create_application(&st.api, c.forward.as_deref(), body).await {
        Ok(()) => redirect_cookies("/admin/applications", &c.set_cookies),
        Err(e) => render_form_error(&e.user_message()),
    }
}

// --- application documentation ---------------------------------------------

/// Add/edit form fields for one documentation page.
#[derive(Debug, Deserialize)]
pub struct DocForm {
    pub slug: String,
    pub title: String,
    pub body: String,
    // Parsed with `validate::parse_i32` (empty -> 0, non-numeric -> handled),
    // not deserialized as i32, so a cleared number input does not 400 the form.
    #[serde(default)]
    pub sort_order: String,
}

// SPEC-12.5.2
/// The four docs-editor fields, shared by the per-page edit form and the add
/// form (`None` renders the empty add form).
///
/// The app-wide field shape, `div class="space-y-2"` wrapping a
/// `label for` + `input id`, instead of the implicit label these eight fields
/// used to wrap their input in. `prefix` keeps the ids unique, since every
/// page's edit form and the add form render together.
fn doc_fields(prefix: &str, d: Option<&AppDoc>) -> Markup {
    let title_id = format!("{prefix}-title");
    let slug_id = format!("{prefix}-slug");
    let sort_id = format!("{prefix}-sort_order");
    let body_id = format!("{prefix}-body");
    html! {
        div class="grid gap-3 md:grid-cols-3" {
            div class="space-y-2" {
                label for=(title_id) class="text-sm font-medium" { "Title" }
                input id=(title_id) name="title" value=(d.map(|d| d.title.as_str()).unwrap_or_default()) required class=(dashboard_input());
            }
            div class="space-y-2" {
                label for=(slug_id) class="text-sm font-medium" { "Slug" }
                input id=(slug_id) name="slug" value=(d.map(|d| d.slug.as_str()).unwrap_or_default()) placeholder="getting-started" required class=(dashboard_input());
            }
            div class="space-y-2" {
                label for=(sort_id) class="text-sm font-medium" { "Sort order" }
                input id=(sort_id) name="sort_order" type="number" value=(d.map_or(0, |d| d.sort_order)) class=(dashboard_input());
            }
        }
        div class="space-y-2" {
            label for=(body_id) class="text-sm font-medium" { "Body (markdown)" }
            textarea id=(body_id) name="body" rows="10" class={ (dashboard_input()) " min-h-[200px] font-mono text-sm" } { (d.map(|d| d.body.as_str()).unwrap_or_default()) }
        }
    }
}

/// Query params on the docs manager. `error` is set when a page create /
/// update / delete bounces back (the server-rendered `?error=`
/// shape used everywhere else in this file, so a failure reports the same way
/// with or without JavaScript).
#[derive(Deserialize)]
pub struct AppDocsQuery {
    pub error: Option<String>,
}

// SPEC-12.5.1
/// GET /admin/applications/{id}/docs - manage an app's documentation pages.
pub async fn application_docs(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<AppDocsQuery>,
) -> Response {
    let (user, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let app_name = match admin_api::applications(&st.api, c.forward.as_deref()).await {
        Ok(apps) => apps
            .iter()
            .find(|a| a.id == id)
            .map(|a| a.display_name.clone())
            .unwrap_or_else(|| id.clone()),
        Err(e) => {
            let content = html! {
                div class="space-y-6" {
                    h1 class="text-3xl font-bold" { "Manage documentation" }
                    (error_box(&e.user_message()))
                }
            };
            return admin_response(
                &c,
                &user,
                "/admin/applications",
                "Manage documentation",
                content,
            );
        }
    };
    // An unreadable page list is not an app with no pages. Saying
    // "No pages yet" over a failed fetch invites the admin to re-add pages that
    // already exist.
    let docs_data = admin_api::app_docs(&st.api, c.forward.as_deref(), &id).await;
    let docs_fetch_error = docs_data.as_ref().err().cloned();
    let docs = docs_data.unwrap_or_default();
    let content = html! {
        div class="space-y-6" {
            div {
                (back_link("/admin/applications", "Applications"))
                h1 class="text-3xl font-bold" { "Documentation: " (app_name) }
                p class="mt-2 text-muted-foreground" { "Public pages, rendered as markdown (raw HTML is stripped). Lower sort order shows first." }
            }
            @if let Some(e) = &q.error { (error_box(e)) }
            div class="space-y-6" {
                @if let Some(e) = &docs_fetch_error {
                    (error_box_for("Could not reach the API to load documentation pages.", e))
                } @else if docs.is_empty() {
                    (empty_state("file-text", "No pages yet. Add one below.", None))
                }
                @for d in &docs {
                    div class="rounded-lg border p-6 space-y-3" {
                        form method="post" action=(format!("/admin/applications/{id}/docs/{}", d.id)) class="space-y-3" {
                            (doc_fields(&format!("doc-{}", d.id), Some(d)))
                            button type="submit" class=(button_class("default", "sm", "")) { "Save" }
                        }
                        form method="post" action=(format!("/admin/applications/{id}/docs/{}/delete", d.id)) data-confirm="Delete this documentation entry? This cannot be undone." {
                            button type="submit" class=(button_class("destructive", "sm", "")) { "Delete" }
                        }
                    }
                }
            }
            div class="rounded-lg border p-6 space-y-3" {
                h2 class="text-xl font-semibold" { "Add a page" }
                form method="post" action=(format!("/admin/applications/{id}/docs")) class="space-y-3" {
                    (doc_fields("doc-new", None))
                    button type="submit" class=(button_class("default", "sm", "")) { "Add page" }
                }
            }
        }
    };
    admin_response(
        &c,
        &user,
        "/admin/applications",
        "Manage documentation",
        content,
    )
}

// SPEC-12.5.3, SPEC-12.5.4
/// POST /admin/applications/{id}/docs - create a page, then back to the manager.
pub async fn application_doc_create(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<DocForm>,
) -> Response {
    let (_, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let sort_order = match crate::handlers::validate::parse_i32(&f.sort_order, "Sort order") {
        Ok(v) => v,
        Err(msg) => {
            return redirect_cookies(
                &format!("/admin/applications/{id}/docs?error={}", urlenc(&msg)),
                &c.set_cookies,
            );
        }
    };
    let target = match admin_api::create_app_doc(
        &st.api,
        c.forward.as_deref(),
        &id,
        &f.slug,
        &f.title,
        &f.body,
        sort_order,
    )
    .await
    {
        Ok(_) => format!("/admin/applications/{id}/docs"),
        Err(e) => {
            tracing::warn!(app_id = %id, slug = %f.slug, error = ?e, "admin create app doc failed");
            format!(
                "/admin/applications/{id}/docs?error={}",
                urlenc("Could not create documentation page")
            )
        }
    };
    redirect_cookies(&target, &c.set_cookies)
}

// SPEC-12.5.3, SPEC-12.5.4
/// POST /admin/applications/{id}/docs/{doc_id} - update a page.
pub async fn application_doc_update(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, doc_id)): Path<(String, String)>,
    Form(f): Form<DocForm>,
) -> Response {
    let (_, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let sort_order = match crate::handlers::validate::parse_i32(&f.sort_order, "Sort order") {
        Ok(v) => v,
        Err(msg) => {
            return redirect_cookies(
                &format!("/admin/applications/{id}/docs?error={}", urlenc(&msg)),
                &c.set_cookies,
            );
        }
    };
    let target = match admin_api::update_app_doc(
        &st.api,
        c.forward.as_deref(),
        &doc_id,
        &f.slug,
        &f.title,
        &f.body,
        sort_order,
    )
    .await
    {
        Ok(_) => format!("/admin/applications/{id}/docs"),
        Err(e) => {
            tracing::warn!(app_id = %id, doc_id = %doc_id, error = ?e, "admin update app doc failed");
            format!(
                "/admin/applications/{id}/docs?error={}",
                urlenc("Could not update documentation page")
            )
        }
    };
    redirect_cookies(&target, &c.set_cookies)
}

// SPEC-12.5.5
/// POST /admin/applications/{id}/docs/{doc_id}/delete - delete a page.
pub async fn application_doc_delete(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, doc_id)): Path<(String, String)>,
) -> Response {
    let (_, c) = match admin_guard(&st, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let target = match admin_api::delete_app_doc(&st.api, c.forward.as_deref(), &doc_id).await {
        Ok(_) => format!("/admin/applications/{id}/docs"),
        Err(e) => {
            tracing::warn!(app_id = %id, doc_id = %doc_id, error = ?e, "admin delete app doc failed");
            format!(
                "/admin/applications/{id}/docs?error={}",
                urlenc("Could not delete documentation page")
            )
        }
    };
    redirect_cookies(&target, &c.set_cookies)
}

#[cfg(test)]
mod tests {
    use super::{
        app_admin_row, app_danger_zone, doc_fields, reorder_script, AdminApplication, AppDoc,
    };

    /// The list row grows a `coming_soon` toggle alongside
    /// `is_active`/`maintenance_mode`, posting to the same `/field` endpoint,
    /// so an admin can see and flip it without opening the Edit page.
    #[test]
    fn app_admin_row_renders_a_coming_soon_toggle_posting_to_the_field_endpoint() {
        let app: AdminApplication =
            serde_json::from_value(serde_json::json!({"id": "app-1", "coming_soon": false}))
                .expect("AdminApplication fields all default except id");
        let html = app_admin_row(&app).into_string();
        for marker in [
            r#"action="/admin/applications/app-1/field""#,
            r#"name="field" value="coming_soon""#,
            "Coming soon",
        ] {
            assert!(html.contains(marker), "row lost {marker}: {html}");
        }
    }

    /// `/admin/applications` is the one page rendering
    /// `[data-reorder-list]`, so it - and only it - must carry
    /// app-reorder.js; the negative half of this invariant lives in
    /// `views::layout::tests::document_head_loads_only_first_party_scripts`.
    #[test]
    fn admin_applications_page_ships_the_reorder_script() {
        let html = reorder_script().into_string();
        assert!(html.contains(r#"src="/assets/js/app-reorder.js?v="#));
        assert!(html.contains("defer"));
    }

    /// The admin confirms a hard delete by typing their password,
    /// so that input gets the reveal toggle, and this page is its own document
    /// so it ships the controller itself.
    #[test]
    fn app_delete_confirmation_reveals_the_password() {
        let html = app_danger_zone("app-1", None).into_string();
        for marker in [
            r#"data-pw-toggle="password""#,
            r#"aria-label="Show password""#,
            "/assets/js/password-field.js",
            r#"name="password""#,
        ] {
            assert!(html.contains(marker), "danger zone lost {marker}: {html}");
        }
    }

    /// Every action in this file reports failure through the
    /// server-rendered `?error=` channel, the one that still renders with
    /// JavaScript disabled (`error_box` in `applications`/`application_docs`),
    /// never the client-drained toast overlay - so an archive/create/edit
    /// failure on the same page always reports the same way.
    #[test]
    fn this_file_reports_every_failure_through_the_server_rendered_channel() {
        let src = include_str!("applications.rs");
        let markup = src
            .split("#[cfg(test)]")
            .next()
            .expect("split yields a head");
        let needle = concat!("toast", "_err");
        let other_needle = concat!("toast", "_ok");
        assert!(
            !markup.contains(needle) && !markup.contains(other_needle),
            "applications.rs must not redirect through the client-only toast channel"
        );
    }

    /// `parse_i32`'s `Err` for a non-numeric/out-of-range
    /// sort order must propagate as a validation error, not collapse to a
    /// silently-substituted `0` (`.unwrap_or(0)`) that then reports success.
    /// Scans the source rather than calling the handler directly, since
    /// `application_doc_create`/`application_doc_update` need a live
    /// `admin_guard` session to reach this far; mirrors the source-scanning
    /// guard this file already uses for the toast-channel invariant above.
    #[test]
    fn doc_sort_order_errors_propagate_instead_of_defaulting() {
        let src = include_str!("applications.rs");
        let markup = src
            .split("#[cfg(test)]")
            .next()
            .expect("split yields a head");
        assert!(
            !markup.contains(r#"parse_i32(&f.sort_order, "Sort order").unwrap_or(0)"#),
            "a non-numeric/out-of-range sort order must not be silently defaulted to 0"
        );
        let propagating_sites = markup
            .matches(r#"match crate::handlers::validate::parse_i32(&f.sort_order, "Sort order")"#)
            .count();
        assert_eq!(
            propagating_sites, 2,
            "expected both application_doc_create and application_doc_update to propagate \
             the sort-order validation error"
        );
    }

    fn doc(id: &str) -> AppDoc {
        AppDoc {
            id: id.into(),
            slug: "getting-started".into(),
            title: "Getting started".into(),
            body: "hello".into(),
            sort_order: 3,
        }
    }

    /// Pull every `<attr>="..."` value out of rendered markup.
    fn attr_values(html: &str, attr: &str) -> Vec<String> {
        let needle = format!(" {attr}=\"");
        html.match_indices(&needle)
            .map(|(i, _)| {
                let rest = &html[i + needle.len()..];
                rest[..rest.find('"').expect("attribute is quoted")].to_string()
            })
            .collect()
    }

    /// Every docs-editor label is explicitly associated with its
    /// control, and the ids stay unique when both edit forms and the add form
    /// render on one page.
    #[test]
    fn doc_fields_labels_are_explicit_and_ids_unique() {
        let (a, b) = (doc("aaa"), doc("bbb"));
        let page = format!(
            "{}{}{}",
            doc_fields("doc-aaa", Some(&a)).into_string(),
            doc_fields("doc-bbb", Some(&b)).into_string(),
            doc_fields("doc-new", None).into_string(),
        );

        let ids = attr_values(&page, "id");
        let fors = attr_values(&page, "for");
        assert_eq!(ids.len(), 12, "four fields across three forms carry an id");
        assert_eq!(fors.len(), page.matches("<label").count());
        for f in &fors {
            assert!(ids.contains(f), "label for={f} has no matching input id");
        }
        let mut unique = ids.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), ids.len(), "duplicate id emitted: {ids:?}");

        assert_eq!(
            page.matches(r#"class="text-sm font-medium""#).count(),
            fors.len(),
            "every label renders at the app-wide label weight"
        );
        assert!(page.contains(r#"value="Getting started""#) && page.contains(">hello<"));
        assert!(page.contains(r#"value="3""#) && page.contains(r#"value="0""#));
    }

    /// No label in this file goes back to implicit association.
    /// Every `<label>` opens with its `for`, so a label written without one
    /// fails here rather than shipping a second field idiom.
    #[test]
    fn every_label_in_this_file_is_explicitly_associated() {
        let src = include_str!("applications.rs");
        // Markup only: stop before this module (so the needle below is not
        // scanned) and drop comment lines (prose mentions the tag by name).
        let markup: String = src
            .split("#[cfg(test)]")
            .next()
            .expect("split yields a head")
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let needle = concat!("lab", "el ");
        for (i, _) in markup.match_indices(needle) {
            let rest = &markup[i + needle.len()..];
            assert!(
                rest.starts_with("for="),
                "label without an explicit `for`: {}",
                &markup[i..(i + 80).min(markup.len())]
            );
        }
    }
}
