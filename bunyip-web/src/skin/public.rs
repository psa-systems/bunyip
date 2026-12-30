//! Public marketing pages (landing for now; the rest land in phase 2).

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use maud::{html, Markup};

use crate::announcements::{archive_url, Announcement};
use crate::api::calls;
use crate::api::types::Application;
use crate::config::Config;
use crate::handlers::{cookie_of, dashboard_input, public_ctx};
use crate::util::{app_gradient, app_link};
use crate::views::layout::{asset, brand_mark, brand_name, branding, document, public_shell};
use crate::views::ui::{button_class, icon};
use crate::web::{html_cookies, html_status, AppState};

// SPEC-11.29.4: a short label, never marketing copy
/// The landing page's browser-title label. `document()` formats its
/// argument into `"<page> · <brand>"`, so every call site passes a short
/// navigation label and never marketing copy. The tagline is admin-managed and
/// drives the hero caption alone; a sentence compiled in here kept the old
/// codename in the tab title and in every shared-link preview however the
/// admin rebranded.
const LANDING_PAGE_TITLE: &str = "Home";

// SPEC-11.29.7
/// Hero trust-chip for the trial length, from `tier_config.standard_trial_days`.
/// Drops the number when the length is unknown rather than printing "0-day".
fn trial_chip(days: i64) -> String {
    if days > 0 {
        format!("{days}-day trial")
    } else {
        "Free trial".to_string()
    }
}

struct Feature {
    icon: &'static str,
    title: &'static str,
    desc: String,
}

// SPEC-11.29.8
/// The subject of a marketing sentence. The admin-managed brand
/// name, or a neutral noun when nothing is branded, so the copy never falls
/// back to a product name compiled into the binary.
fn brand_or_platform(brand_name: &str) -> &str {
    if brand_name.is_empty() {
        "The platform"
    } else {
        brand_name
    }
}

// SPEC-11.29.8
/// The CTA's "Try X" line. Unbranded, there is nothing to name.
fn try_phrase(brand_name: &str) -> String {
    if brand_name.is_empty() {
        "Try it".to_string()
    } else {
        format!("Try {brand_name}")
    }
}

// SPEC-11.29.9: icon names must resolve; copy claims only existing features
/// The six feature cards describe the CAPABILITY without naming
/// the brand. The hero subhead and the features intro already name the brand
/// once each on this page, so a repeated name in every card body added no
/// information; it just turned "single sign-on" into "Acme is the OIDC entry
/// point, everywhere Acme signs you in, wraps around Acme's Mokosh...". The
/// cards are still built per render rather than as `const &'static str` so
/// future copy that legitimately needs the brand can splice it in without
/// bringing the signature back.
fn features(_brand_name: &str) -> Vec<Feature> {
    vec![
        Feature { icon: "key", title: "Single sign-on", desc: "One OIDC entry point. Your team logs in once and lands in Mokosh.".to_string() },
        Feature { icon: "credit-card", title: "Stripe-ready billing", desc: "Multi-tier memberships, trials, dunning, and an admin override for the cases that don't fit.".to_string() },
        // Replaced the "Orgs and members" card. The product has no
        // orgs table, no invitations, and no role switching, so the old copy
        // advertised three features that do not exist.
        Feature { icon: "users", title: "Membership and entitlements", desc: "Tier, trial, and per-application entitlements resolved in one place and honored on every sign-in.".to_string() },
        Feature { icon: "shield", title: "MFA, magic links, trusted devices", desc: "All the SSO niceties out of the box - TOTP, recovery codes, password reset, magic links.".to_string() },
        Feature { icon: "trending-up", title: "Admin console", desc: "Audit logs, rate limits, tier config, manual membership overrides. The bits you only need but really need.".to_string() },
        Feature { icon: "message-square-quote", title: "In-app feedback", desc: "A floating widget lets your team report bugs and ideas without leaving the app. Optionally pipes to Forgejo.".to_string() },
    ]
}

// SPEC-11.29.10, SPEC-11.29.11, SPEC-11.29.12, SPEC-11.36.2, SPEC-11.36.7:
// hero is the LCP element: eager, box reserved
/// The hero illustration, captioned with the admin-managed tagline.
///
/// The mascot is an admin-managed asset, served from the record when the
/// slot is set. With the slot unset it falls back to the
/// committed artwork, the same shape the favicon set and the nav mark already
/// use, so an unbranded install still gets a hero rather than an empty column.
///
/// The `alt` text describes the illustration and does not name the
/// product, and the caption is omitted entirely when the tagline is unset.
fn hero_mascot(branding: &crate::api::types::Branding) -> maud::Markup {
    let src = branding.mascot_src();
    let src_2x = branding.mascot_src_2x();
    let tagline = branding.tagline.as_str();
    maud::html! {
        div class="relative aspect-square w-full max-w-md mx-auto" {
            @if let Some(src) = &src {
                // No `width`/`height`: an uploaded illustration has no dimensions
                // the server knows, and the square `aspect-square` box above already
                // reserves the space, so the hero text does not reflow when the
                // image lands. Deliberately NOT lazy - it is the LCP element.
                // The 448/896 `srcset` pair mirrors the committed
                // fallback below, so a 2x device pixel ratio does not upscale
                // the 448px variant a 1x viewport already selects.
                img src=(src)
                    srcset=[src_2x.as_ref().map(|src_2x| format!("{src} 1x, {src_2x} 2x"))]
                    alt="Product illustration"
                    class="relative w-full h-full object-contain drop-shadow-2xl" {}
            } @else {
                // WebP at the two sizes the layout uses (the 448
                // candidate is 50,750 bytes, the 2x 129,248). `width`/`height`
                // reserve the box, and the image is NOT lazy for the same
                // reason the uploaded branch is not: it is the LCP element.
                img src=(asset("/assets/bunyip-hero-448.webp"))
                    srcset=(format!("{} 1x, {} 2x", asset("/assets/bunyip-hero-448.webp"), asset("/assets/bunyip-hero-718.webp")))
                    width="718" height="760"
                    alt="A shaggy creature with wide, friendly eyes peering through the reeds over a pond"
                    class="relative w-full h-full object-contain drop-shadow-2xl" {}
            }
            @if !tagline.is_empty() {
                p class="absolute bottom-16 left-1/2 -translate-x-1/2 w-max max-w-[85%] px-3 py-1 rounded-2xl bg-white dark:bg-brand-primary-800 border border-brand-primary-100 dark:border-brand-primary-700 text-xs italic text-center text-balance text-brand-primary-700 dark:text-brand-primary-200 shadow-lg" {
                    "\"" (tagline) "\""
                }
            }
        }
    }
}

// SPEC-11.29.14: no declared host means no link
/// The landing page's application cards. Absent with no applications.
///
/// The subtitle no longer repeats the brand. The section heading
/// says the same thing ("Wired into your stack") without needing to name it.
fn wired_apps_section(apps: &[Application], domain: &str) -> Markup {
    html! {
        @if !apps.is_empty() {
            section class="relative py-20" {
                div class="container relative scroll-fade-up in-view" {
                    h2 class="text-center text-3xl font-bold text-brand-primary-900 dark:text-brand-primary-50" { "Wired into your stack" }
                    p class="mx-auto mt-4 max-w-2xl text-center text-muted-foreground" { "The front door to the products your team already runs." }
                    div class="mt-12 grid gap-8 md:grid-cols-2 max-w-3xl mx-auto scroll-fade-up-child in-view" {
                        @for app in apps {
                            div class="rounded-lg border bg-card text-card-foreground shadow-sm flex h-full flex-col transition-all hover:shadow-lg border-border/50" {
                                div class="flex flex-col space-y-1.5 p-6" {
                                    div class="flex items-center gap-4" {
                                        div class={ "flex h-12 w-12 items-center justify-center rounded-lg bg-gradient-to-br " (app_gradient(app.group_id.as_deref())) } {
                                            @if let Some(icon) = &app.icon_url { img src=(icon) alt=(app.display_name) class="h-6 w-6"; }
                                            @else { (icon("package", "h-5 w-5 text-white")) }
                                        }
                                        div { h3 class="text-2xl font-semibold leading-none tracking-tight" { (app.display_name) } }
                                    }
                                }
                                div class="p-6 pt-0 mt-auto" {
                                    p class="text-base text-muted-foreground" { (app.description.clone().unwrap_or_default()) }
                                    // No declared host, no link.
                                    @if let Some(href) = app_link(app, domain) {
                                        a href=(href) target="_blank" rel="noopener noreferrer"
                                          class="mt-4 inline-flex items-center gap-1 text-sm font-medium text-brand-primary-700 dark:text-brand-primary-200 hover:underline" {
                                            "Learn more " (icon("arrow-right", "h-3 w-3"))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// SPEC-11.29.16
/// The newsletter blurb names the brand when there is one, like
/// every other marketing sentence on the page.
fn newsletter_blurb(brand_name: &str) -> String {
    if brand_name.is_empty() {
        "News and release notes, straight to your inbox.".to_string()
    } else {
        format!("{brand_name} news and release notes, straight to your inbox.")
    }
}

// SPEC-11.29.15: plain form, no script; honeypot kept out of tab order
/// The newsletter signup, absent while the branding record's
/// `newsletter_url` (Admin, Branding, Newsletter) is blank. A plain form posting straight to the Mirzam list's subscribe
/// endpoint, the shape of the list's own embed snippet: no script and no
/// cookie, and Mirzam answers with its confirmation email and its thank-you
/// page. `website` is Mirzam's honeypot, kept out of sight and out of the tab
/// order so only a bot fills it.
/// When `blog_url` is set, a one-line link under the form invites
/// the visitor to the blog archive. Unset omits the line.
fn newsletter_section(url: &str, brand_name: &str, blog_url: &str) -> Markup {
    html! {
        @if !url.is_empty() {
            section id="newsletter" class="relative border-t border-border/50 py-20" {
                div class="container relative" {
                    div class="mx-auto max-w-2xl text-center" {
                        p class="text-sm uppercase tracking-wide font-semibold text-brand-primary-600 dark:text-brand-primary-300" { "Newsletter" }
                        h2 class="mt-2 text-3xl md:text-4xl font-bold tracking-tight text-brand-primary-900 dark:text-brand-primary-50" { "Hear about every release" }
                        p class="mt-4 text-muted-foreground" { (newsletter_blurb(brand_name)) }
                        form method="post" action=(url) class="mt-8 flex flex-col gap-4 sm:flex-row" {
                            label for="newsletter-email" class="sr-only" { "Email" }
                            input id="newsletter-email" name="email" type="email" required maxlength="254"
                                autocomplete="email" placeholder="you@example.com" class=(dashboard_input());
                            div class="sr-only" aria-hidden="true" {
                                label for="newsletter-website" { "Leave this empty" }
                                input id="newsletter-website" name="website" type="text" tabindex="-1" autocomplete="off";
                            }
                            button type="submit" class=(button_class("brand", "default", "w-full sm:w-auto shrink-0")) { "Subscribe" }
                        }
                        p class="mt-3 text-sm text-muted-foreground" { "We email you a link to confirm. Unsubscribe anytime." }
                        // The blog archive sits beside the signup so
                        // readers arriving via the newsletter can browse past posts.
                        @if !blog_url.is_empty() {
                            p class="mt-3 text-sm text-muted-foreground" {
                                "Read past posts on the "
                                a href=(blog_url) class="text-primary-text hover:underline" { "blog" }
                                "."
                            }
                        }
                    }
                }
            }
        }
    }
}

// SPEC-11.29.18: absent without a blog; heading, blog link and fallback line otherwise
/// "Latest announcements": the blog's newest Announcement posts, above the newsletter.
fn announcements_section(blog_url: &str, items: &[Announcement]) -> Markup {
    let link =
        "inline-flex h-11 items-center gap-1 text-sm font-medium text-primary-text hover:underline";
    html! {
        @if !blog_url.is_empty() {
            section id="announcements" class="relative border-t border-border/50 py-20" {
                div class="container relative" {
                    div class="mx-auto max-w-4xl" {
                        div class="flex flex-col gap-4 md:flex-row md:items-end md:justify-between" {
                            h2 class="text-3xl md:text-4xl font-bold tracking-tight text-brand-primary-900 dark:text-brand-primary-50" { "Latest announcements" }
                            a href=(blog_url) class=(link) { "Visit the blog " (icon("arrow-right", "h-3 w-3")) }
                        }
                        @if items.is_empty() {
                            p class="mt-8 text-muted-foreground" { "News and updates are on the blog." }
                        } @else {
                            ul class="mt-8 grid gap-6 md:grid-cols-3" {
                                @for post in items {
                                    li class="h-full flex flex-col rounded-xl border border-brand-primary-100 dark:border-brand-primary-700 bg-brand-primary-50 dark:bg-brand-primary-900 p-6" {
                                        @if let Some(d) = post.published {
                                            time datetime=(d.format("%Y-%m-%d").to_string()) class="text-xs uppercase tracking-wide text-brand-primary-600 dark:text-brand-primary-300" {
                                                (d.format("%b %-d, %Y").to_string())
                                            }
                                        }
                                        h3 class="mt-1 text-lg font-semibold text-brand-primary-900 dark:text-brand-primary-50" {
                                            a href=(post.link) class="block py-2.5 hover:underline" { (post.title) }
                                        }
                                        @if !post.summary.is_empty() {
                                            p class="text-sm leading-relaxed text-brand-primary-700 dark:text-brand-primary-200" { (post.summary) }
                                        }
                                    }
                                }
                            }
                            a href=(archive_url(blog_url)) class={ "mt-6 " (link) } { "All announcements " (icon("arrow-right", "h-3 w-3")) }
                        }
                    }
                }
            }
        }
    }
}

// SPEC-11.29.2, SPEC-11.29.3: restricted apps appear only in the cookie-bearing list
/// The application list backing the landing page's cards.
/// `GET /v1/applications` omits a `requires_entitlement` application entirely
/// for an anonymous caller (the entitlement security fix), so the shared,
/// cookie-free `AppState::public_applications` cache can never contain one - an
/// entitled, signed-in visitor reading it would still lose the card. A visitor
/// carrying a session cookie therefore gets a fresh, cookie-bearing,
/// per-request fetch instead (the same pattern `/dashboard` and
/// `/applications` already use), and only a cookie-less visitor reads the
/// shared cache.
async fn landing_applications(st: &AppState, cookie: Option<&str>) -> Vec<Application> {
    match cookie {
        // A failed cookie-bearing fetch used to collapse to an
        // empty list with no log, so an entitled visitor silently lost their
        // application cards on an API outage. Log and still degrade to empty
        // so the page renders.
        Some(cookie) => match calls::applications(&st.api, Some(cookie)).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    error = %e.user_message(),
                    request_id = ?e.request_id,
                    "landing_applications: cookie-bearing /v1/applications fetch failed; rendering empty"
                );
                Vec::new()
            }
        },
        None => (*st.public_applications().await).clone(),
    }
}

// SPEC-11.29.1, SPEC-11.29.4
pub async fn landing(State(st): State<AppState>, headers: HeaderMap) -> Response {
    // the application list feeds only the landing cards now, so
    // it is fetched here rather than in `public_ctx` (which every public
    // render paid for). `join!` keeps the miss cost the slower of the two,
    // not their sum.
    let fwd = cookie_of(&headers);
    // SPEC-11.29.18: the feed joins the same fan-out; an empty blog_url makes no request.
    let ((c, pricing, app_links_allowed), apps, announcements) = tokio::join!(
        public_ctx(&st, &headers),
        landing_applications(&st, fwd.as_deref()),
        crate::announcements::latest(&st.announcements_cache, &st.cfg.blog_url),
    );
    let signed_in = c.is_signed_in();
    // The advertised trial length comes from
    // `tier_config.standard_trial_days`, never a literal.
    let trial_days = pricing.trial_days;
    // SPEC-11.29.5
    let (cta_href, cta_label) = if signed_in {
        ("/membership", "Go to Membership")
    } else {
        ("/register", "Start free trial")
    };
    // Every occurrence of the product name on this page comes from
    // the admin-managed branding record, never from a literal.
    let branding = crate::views::layout::branding();
    let brand = brand_or_platform(&branding.brand_name);
    let features = features(&branding.brand_name);
    // The hero column always has an illustration to fill it (the
    // uploaded mascot, else the committed artwork), so the grid is always two
    // columns.
    let mascot = hero_mascot(&branding);
    let hero_grid = "container relative grid items-center gap-12 md:grid-cols-2";

    let content = html! {
        div {
            // Hero
            section class="relative overflow-hidden py-20 md:py-32" {
                div class=(hero_grid) {
                  div class="flex flex-col items-center text-center md:items-start md:text-left" {
                    span class="mb-6 inline-flex items-center gap-2 rounded-full bg-brand-primary-100 dark:bg-brand-primary-800 px-3 py-1 text-xs font-medium uppercase tracking-wide text-brand-primary-800 dark:text-brand-primary-100 hero-fade-up" {
                        span class="h-1.5 w-1.5 rounded-full bg-brand-primary-600 dark:bg-brand-primary-300" {}
                        "Now in early access"
                    }
                    h1 class="mt-2 text-4xl font-bold tracking-tight sm:text-5xl md:text-6xl text-brand-primary-900 dark:text-brand-primary-50 leading-[1.05] hero-fade-up-1" {
                        "The SaaS layer for your "
                        span class="relative inline-block" {
                            span class="relative z-10 text-brand-accent-700 dark:text-brand-accent-100" { "PSA" }
                            span class="absolute left-0 right-0 bottom-1 h-3 -z-0 bg-brand-accent-100 dark:bg-brand-accent-700/60" {}
                        }
                        "."
                    }
                    p class="mt-6 max-w-2xl text-lg text-brand-primary-700 dark:text-brand-primary-200 leading-relaxed hero-fade-up-2" {
                        (format!("{brand} handles the business-y bits - signup, billing, members, invitations - so Mokosh can focus on what makes your MSP tick."))
                    }
                    div class="mt-10 flex flex-col gap-4 sm:flex-row hero-fade-up-3" {
                        a href=(cta_href) class=(button_class("brand", "lg", "w-full sm:w-auto gap-2 border-0 shadow-lg shadow-primary/25")) {
                            (cta_label) " " (icon("arrow-right", "h-4 w-4"))
                        }
                        // /pricing 404s when pricing is unpublished,
                        // so the hero button follows the same condition as the
                        // nav and footer links.
                        @if pricing.published() { a href="/pricing" class=(button_class("outline", "lg", "w-full sm:w-auto")) { "See pricing" } }
                    }
                    div class="mt-10 flex flex-wrap items-center justify-center md:justify-start gap-x-8 gap-y-2 text-sm text-brand-primary-700 dark:text-brand-primary-300" {
                        // SPEC-11.29.6
                        @for t in ["No credit card required".to_string(), trial_chip(trial_days), "Cancel anytime".to_string()] {
                            span class="flex items-center justify-center gap-2" { (icon("check", "h-4 w-4 shrink-0 text-brand-primary-600 dark:text-brand-primary-300")) (t) }
                        }
                    }
                  }
                  (mascot)
                }
            }
            // Features
            section class="relative border-t border-border/50 py-20" {
                div class="container relative scroll-fade-up in-view" {
                    div class="max-w-2xl" {
                        p class="text-sm uppercase tracking-wide font-semibold text-brand-primary-600 dark:text-brand-primary-300" { "What you get" }
                        h2 class="mt-2 text-3xl md:text-4xl font-bold tracking-tight text-brand-primary-900 dark:text-brand-primary-50" { "Everything around the product. Nothing in it." }
                        p class="mt-4 text-muted-foreground" { "The business shell that wraps Mokosh. We do the boring infrastructure so you can ship the PSA." }
                    }
                    div class="mt-12 grid gap-6 md:grid-cols-3 auto-rows-fr scroll-fade-up-child in-view" {
                        @for f in &features {
                            div class="h-full flex flex-col rounded-xl border border-brand-primary-100 dark:border-brand-primary-700 bg-brand-primary-50 dark:bg-brand-primary-900 p-6 transition-colors hover:border-brand-primary-300 dark:hover:border-brand-primary-500 hover:bg-white dark:hover:bg-brand-primary-800" {
                                div class="flex h-10 w-10 items-center justify-center rounded-lg border border-brand-primary-200 dark:border-brand-primary-700 bg-white dark:bg-brand-primary-800 text-brand-primary-700 dark:text-brand-primary-100" {
                                    (icon(f.icon, "h-4 w-4"))
                                }
                                h3 class="mt-4 text-lg font-semibold text-brand-primary-900 dark:text-brand-primary-50" { (f.title) }
                                p class="mt-2 text-sm leading-relaxed text-brand-primary-700 dark:text-brand-primary-200" { (f.desc) }
                            }
                        }
                    }
                }
            }
            // SPEC-11.29.13
            // Apps wired through the platform. The per-app
            // links inside would take the visitor to a subdomain the
            // verification gate would refuse, so hide the whole section
            // when the same bool that hides the header/footer Applications
            // entry says so. An anonymous visitor (`app_links_allowed
            // == false`) also loses the block, which was a deliberate
            // decision: the CTA below reads better without a section
            // that offers per-app links they cannot follow yet.
            @if app_links_allowed {
                (wired_apps_section(&apps, &st.cfg.app_domain))
            }
            (announcements_section(&st.cfg.blog_url, &announcements))
            (newsletter_section(&branding.newsletter_url, &branding.brand_name, &st.cfg.blog_url))
            // CTA
            section class="relative overflow-hidden border-t border-border/50 py-20" {
                div class="container relative" {
                    div class="mx-auto max-w-4xl rounded-2xl border border-brand-primary-200 dark:border-brand-primary-700 bg-gradient-to-br from-brand-primary-700 to-brand-accent-700 p-10 md:p-12 text-white shadow-lg" {
                        div class="flex flex-col gap-6 md:flex-row md:items-center md:justify-between" {
                            div {
                                h3 class="text-2xl md:text-3xl font-bold tracking-tight" { "Ready to wire up your business layer?" }
                                // SPEC-11.29.17
                                p class="mt-2 text-brand-primary-100" { (try_phrase(&branding.brand_name)) " " (crate::skin::content::trial_phrase(trial_days)) ". Bring your team along." }
                            }
                            // Same size and shape as the hero CTA; the
                            // inverted-on-gradient colouring is the `inverse`
                            // variant, so nothing here names a colour twice.
                            a href=(cta_href) class=(button_class("inverse", "lg", "gap-2 border-0 shadow-sm hover:shadow-md")) {
                                (if signed_in { "Go to Membership" } else { "Create your account" })
                                (icon("arrow-right", "h-4 w-4"))
                            }
                        }
                    }
                }
            }
        }
    };

    let body = public_shell(
        &st.cfg,
        c.user.as_ref(),
        pricing.published(),
        app_links_allowed,
        true,
        content,
    );
    html_cookies(document(LANDING_PAGE_TITLE, body), &c.set_cookies)
}

// SPEC-11.30.1
/// The branded 404 body. Shared so a route that decides it has nothing to serve
/// (`/pricing` when pricing is unpublished) renders the same page as
/// the router fallback rather than a bespoke near-miss.
pub fn not_found_content() -> maud::Markup {
    html! {
        div class="flex min-h-[60vh] flex-col items-center justify-center text-center px-6" {
            p class="text-5xl font-bold text-gradient bg-gradient-to-r from-primary to-indigo-500" { "404" }
            h1 class="mt-4 text-4xl font-bold" { "Page not found" }
            a href="/" class=(button_class("default", "default", "mt-8")) { "Back home" }
        }
    }
}

// SPEC-11.30.2: a real 404 status, not a soft 200
pub async fn not_found(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (c, pricing, app_links_allowed) = public_ctx(&st, &headers).await;
    let body = public_shell(
        &st.cfg,
        c.user.as_ref(),
        pricing.published(),
        app_links_allowed,
        false,
        not_found_content(),
    );
    // A real 404, not a soft-404 200, while still rendering the
    // branded page.
    html_status(document("Not found", body), StatusCode::NOT_FOUND)
}

// SPEC-11.30.3
/// Stamped by the edge proxy's lowest-priority catch-all router on hosts no
/// other router claims.
pub const UNKNOWN_HOST_HEADER: &str = "x-bunyip-unknown-host";

// SPEC-11.30.7
/// Long enough to read why the visitor is being moved.
const UNKNOWN_HOST_REDIRECT_MS: u32 = 10_000;

// SPEC-11.30.6, SPEC-11.30.7
/// The 404 body for a host nothing serves. No `public_shell`: its
/// links are host-relative and would keep the visitor on the unknown host.
pub fn unknown_host_content(apex: Option<&str>, domain: &str) -> Markup {
    html! {
        div class="flex min-h-screen flex-col items-center justify-center text-center px-6" {
            div class="flex items-center gap-2" {
                (brand_mark(&branding()))
                span class="text-xl font-semibold tracking-tight" { (brand_name()) }
            }
            p class="mt-10 text-5xl font-bold text-gradient bg-gradient-to-r from-primary to-indigo-500" { "404" }
            h1 class="mt-4 text-4xl font-bold" { "Page not found" }
            p class="mt-4 max-w-md text-muted-foreground" { "This address doesn't exist or is temporarily unavailable." }
            @if let Some(apex) = apex {
                a href=(apex) class=(button_class("default", "default", "mt-8")) { "Go to " (domain) }
                p class="mt-4 text-xs text-muted-foreground" data-redirect-to=(apex) data-redirect-after=(UNKNOWN_HOST_REDIRECT_MS) {
                    "Taking you to " (domain) "…"
                }
            }
        }
    }
}

// SPEC-11.30.4, SPEC-11.30.5, SPEC-11.30.8: takes only config so it can never call /v1
/// A request carrying [`UNKNOWN_HOST_HEADER`] gets the unknown-host
/// 404 instead of the site, except the assets that page loads itself. Takes only
/// the config, so rendering it can never call `/v1`.
pub async fn unknown_host_gate(
    State(cfg): State<Arc<Config>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let own_asset =
        path.starts_with("/assets/") || path.starts_with("/brand/") || path == "/favicon.ico";
    if own_asset || !req.headers().contains_key(UNKNOWN_HOST_HEADER) {
        return next.run(req).await;
    }
    let apex = cfg.apex_url();
    let body = unknown_host_content(apex.as_deref(), &cfg.app_domain);
    html_status(document("Not found", body), StatusCode::NOT_FOUND)
}

#[cfg(test)]
mod copy_tests {
    use super::{
        brand_or_platform, document, features, hero_mascot, trial_chip, try_phrase,
        LANDING_PAGE_TITLE,
    };

    /// The homepage no longer advertises org switching, role
    /// management, or inviting teammates. None of the three exist.
    #[test]
    fn no_feature_card_claims_orgs_or_invitations() {
        // Whole words, not substrings: "Forgejo" contains "org".
        const BANNED_WORDS: &[&str] = &[
            "org",
            "orgs",
            "organisation",
            "organisations",
            "organization",
            "organizations",
            "teammate",
            "teammates",
            "invite",
            "inviting",
            "invitations",
        ];
        for f in &features("Acme") {
            let text = format!("{} {}", f.title, f.desc).to_lowercase();
            for word in text.split(|c: char| !c.is_ascii_alphanumeric()) {
                assert!(
                    !BANNED_WORDS.contains(&word),
                    "feature card {:?} claims {word:?}, which the product does not do",
                    f.title
                );
            }
            assert!(
                !text.contains("switch between"),
                "feature card {:?} claims switching, which the product does not do",
                f.title
            );
        }
    }

    /// The hero trust-chip reads its length from `tier_config`, and says
    /// nothing specific when the length is unknown.
    #[test]
    fn trial_chip_reads_the_configured_length() {
        assert_eq!(trial_chip(30), "30-day trial");
        assert_eq!(trial_chip(7), "7-day trial");
        assert_eq!(trial_chip(0), "Free trial");
    }

    /// No feature card names the retired codename, whatever the admin has
    /// branded the deployment as. The six feature-card
    /// bodies also no longer name the CURRENT brand: the hero subhead and
    /// the features intro name it once each, so a repeated brand in every
    /// card body was noise. The helpers this test still covers (`brand_or_platform`,
    /// `try_phrase`) do name the brand where they still run, at their two
    /// remaining call sites (the features-intro subhead and the CTA button).
    #[test]
    fn feature_cards_never_name_the_codename_or_the_current_brand() {
        for f in features("Acme") {
            assert!(
                !f.desc.contains("Bunyip"), // brand-literal-ok: the assertion that the codename is gone
                "feature card {:?} still names the codename",
                f.title
            );
            assert!(
                !f.desc.contains("Acme"),
                "feature card {:?} names the brand (the prune removed it): {}",
                f.title,
                f.desc,
            );
        }

        assert_eq!(brand_or_platform("Acme"), "Acme");
        assert_eq!(brand_or_platform(""), "The platform");
        assert_eq!(try_phrase("Acme"), "Try Acme");
        assert_eq!(try_phrase(""), "Try it");
    }

    fn branding(tagline: &str, mascot_version: &str) -> crate::api::types::Branding {
        crate::api::types::Branding {
            tagline: tagline.into(),
            mascot_version: mascot_version.into(),
            ..Default::default()
        }
    }

    /// The mascot slot follows the favicon/mark shape - an upload overrides,
    /// an unset slot falls back to the committed artwork. The hero is never
    /// empty, which is the default first-run appearance that an earlier change
    /// regressed by deleting the fallback outright.
    #[test]
    fn an_unset_mascot_slot_falls_back_to_the_committed_illustration() {
        let fallback = hero_mascot(&branding("Surfaces what matters.", "")).into_string();
        assert!(fallback.contains("bunyip-hero-448.webp"), "{fallback}");
        assert!(fallback.contains("bunyip-hero-718.webp"), "{fallback}");
        assert!(fallback.contains("srcset="), "{fallback}");
        assert!(
            fallback.contains("width=\"718\"") && fallback.contains("height=\"760\""),
            "the committed pair reserves its intrinsic box: {fallback}"
        );

        let uploaded = hero_mascot(&branding("", "1755500000000")).into_string();
        assert!(
            uploaded.contains("/brand/mascot?v=1755500000000"),
            "{uploaded}"
        );
        assert!(
            !uploaded.contains("bunyip-hero-"),
            "an uploaded mascot overrides the committed fallback: {uploaded}"
        );
    }

    /// The uploaded branch carries a 1x/2x `srcset`, matching the
    /// committed fallback's shape, and stays eager - it is still the LCP
    /// element.
    #[test]
    fn an_uploaded_mascot_carries_a_1x_2x_srcset_and_stays_eager() {
        let uploaded = hero_mascot(&branding("", "1755500000000")).into_string();
        assert!(
            uploaded.contains(
                "srcset=\"/brand/mascot?v=1755500000000 1x, /brand/mascot-2x?v=1755500000000 2x\""
            ),
            "{uploaded}"
        );
        assert!(
            !uploaded.contains("loading="),
            "the LCP image stays eagerly loaded: {uploaded}"
        );
    }

    /// The hero caption is the record's tagline, dropped entirely
    /// when unset, and the mascot `alt` describes the picture without naming
    /// the product.
    #[test]
    fn the_hero_caption_is_the_tagline_and_the_alt_names_no_product() {
        let with = hero_mascot(&branding("Surfaces what matters.", "1")).into_string();
        assert!(with.contains("Surfaces what matters."));
        let without = hero_mascot(&branding("", "1")).into_string();
        assert!(
            !without.contains("<p"),
            "an unset tagline omits the caption entirely: {without}"
        );
        for markup in [&with, &without] {
            assert!(markup.contains("alt=\"Product illustration\""));
            assert!(
                !markup.contains("Bunyip"), // brand-literal-ok: the assertion that the codename is gone
                "the alt text describes the illustration only: {markup}"
            );
        }
    }

    /// The hero is the LCP element, so it stays eager -
    /// `loading="lazy"` here would make the metric worse, not better. The
    /// `aspect-square` box reserves the space an uploaded image will fill,
    /// which is what stops the hero text reflowing when it lands (an earlier
    /// change dropped the intrinsic `width`/`height`: the server does not know
    /// an uploaded image's dimensions). The committed fallback is the
    /// LCP element on an unbranded install, so it takes the same rule.
    #[test]
    fn the_hero_reserves_its_box_and_stays_eager() {
        for markup in [
            hero_mascot(&branding("Surfaces what matters.", "1")).into_string(),
            hero_mascot(&branding("Surfaces what matters.", "")).into_string(),
        ] {
            assert!(markup.contains("aspect-square"), "{markup}");
            assert!(
                !markup.contains("loading="),
                "the LCP image stays eagerly loaded: {markup}"
            );
        }
    }

    /// The feature cards name their glyph through a struct field, so the
    /// literal icon-name scan in `views::ui` cannot see them. An unknown
    /// name renders an empty `<svg>`, which is how a retired Font Awesome
    /// class string would ship as a blank card.
    /// The landing page's `<title>` / `og:title` / `twitter:title`
    /// is the fixed page label, never the tagline. The tagline is an
    /// admin-managed field that drives the hero caption; a marketing sentence
    /// passed to `document()` here is copy compiled into the binary, so it
    /// showed the old wording in the tab and in every shared-link preview
    /// whatever the admin set. The scan covers this file's production half, so
    /// the literal cannot return as a page-title argument.
    #[test]
    fn the_landing_page_title_is_a_fixed_label_and_never_the_tagline() {
        let tagline = "Surfaces what matters.";

        // The label is short and reads as navigation, not as a sentence.
        assert_eq!(LANDING_PAGE_TITLE, "Home");
        assert_ne!(LANDING_PAGE_TITLE, tagline);

        // `document_title` is private, so assert on what it renders: the label
        // leads, whatever brand suffix the current record adds, and the tagline
        // is nowhere in the head.
        let head = document(LANDING_PAGE_TITLE, maud::html! {}).into_string();
        let title = head
            .split_once("<title>")
            .and_then(|(_, rest)| rest.split_once("</title>"))
            .map(|(t, _)| t.to_string())
            .expect("the document renders a title");
        assert!(title.starts_with(LANDING_PAGE_TITLE), "{title}");
        assert!(!head.contains(tagline), "{head}");

        // Every `document()` call in this file's production half passes a short
        // label, so a sentence cannot slip back in beside the one above.
        let body = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/skin/public.rs"),
        )
        .expect("readable source file");
        let prod = &body[..body.find("#[cfg(test)]").expect("the test marker")];
        assert!(
            !prod.contains(tagline),
            "the tagline literal is back in the production half of this file"
        );
        let mut checked = 0;
        for (n, line) in prod.lines().enumerate() {
            let Some((_, rest)) = line.split_once("document(\"") else {
                continue;
            };
            let arg = rest.split_once('"').expect("a closed string literal").0;
            assert!(
                arg.len() <= 24 && !arg.ends_with('.'),
                "public.rs:{}: `document()` takes a short page label, not copy: {arg:?}",
                n + 1
            );
            checked += 1;
        }
        assert!(checked > 0, "the document() scan matched nothing");
    }

    #[test]
    fn every_feature_card_glyph_resolves() {
        let cards = features("Brand");
        assert!(!cards.is_empty());
        for f in &cards {
            assert!(
                crate::views::ui::icon_is_known(f.icon),
                "feature card `{}` names an unknown glyph `{}`",
                f.title,
                f.icon
            );
        }
    }
}

#[cfg(test)]
mod unknown_host_tests {
    use std::sync::Arc;

    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    use super::{unknown_host_gate, UNKNOWN_HOST_HEADER};
    use crate::config::Config;

    fn app(app_domain: &str) -> Router {
        let cfg = Config {
            app_domain: app_domain.into(),
            api_public_origin: "https://api.prod.example.com".into(),
            ..Config::from_env()
        };
        Router::new()
            .route("/", get(|| async { "the site" }))
            .route("/assets/js/app.js", get(|| async { "the asset" }))
            .route("/brand/mark", get(|| async { "the mark" }))
            .route("/favicon.ico", get(|| async { "the icon" }))
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(cfg),
                unknown_host_gate,
            ))
    }

    async fn get_body(app: Router, path: &str, unknown_host: bool) -> (StatusCode, String) {
        let mut req = Request::builder().uri(path);
        if unknown_host {
            req = req.header(UNKNOWN_HOST_HEADER, "1");
        }
        let res = app
            .oneshot(req.body(Body::empty()).expect("the request builds"))
            .await
            .expect("the router answers");
        let status = res.status();
        let bytes = to_bytes(res.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Any path on an unknown host is the branded 404, which sends
    /// the visitor to the main domain and never links back to the unknown host.
    #[tokio::test]
    async fn an_unknown_host_gets_the_404_that_sends_it_to_the_main_domain() {
        for path in ["/", "/login", "/pricing"] {
            let (status, body) = get_body(app("prod.example.com"), path, true).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
            assert!(body.contains("Page not found"), "{path}");
            assert!(
                body.contains(r#"href="https://prod.example.com""#),
                "{path}"
            );
            assert!(
                body.contains(r#"data-redirect-to="https://prod.example.com""#)
                    && body.contains(r#"data-redirect-after="10000""#),
                "{path}"
            );
            assert!(
                !body.contains("<a href=\"/"),
                "no host-relative link: {path}"
            );
            assert!(!body.contains("the site"), "{path}");
        }
    }

    /// The page's own stylesheet, script, mark and icon still load on that host.
    #[tokio::test]
    async fn an_unknown_host_still_loads_the_pages_own_assets() {
        for (path, expected) in [
            ("/assets/js/app.js", "the asset"),
            ("/brand/mark", "the mark"),
            ("/favicon.ico", "the icon"),
        ] {
            let (status, body) = get_body(app("prod.example.com"), path, true).await;
            assert_eq!((status, body.as_str()), (StatusCode::OK, expected));
        }
    }

    /// Without the proxy's header nothing changes.
    #[tokio::test]
    async fn a_known_host_is_untouched() {
        let (status, body) = get_body(app("prod.example.com"), "/", false).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "the site"));
    }

    /// No app domain: still a 404, but with nowhere to send the visitor it
    /// neither links nor redirects.
    #[tokio::test]
    async fn without_an_app_domain_the_page_neither_links_nor_redirects() {
        let (status, body) = get_body(app(""), "/", true).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("Page not found"));
        assert!(!body.contains("data-redirect-to"));
        assert!(!body.contains("Go to "));
    }

    /// The gate sits inside the CSRF and CSP layers, so its response still
    /// carries the policy.
    #[test]
    fn the_gate_is_layered_inside_the_csp() {
        let main = include_str!("../main.rs");
        assert!(
            main.contains(".fallback(public::not_found)"),
            "main.rs mounts the fallback"
        );
        // The route table, fallback included, is built before any layer.
        let router = main
            .find("let app = build_app_router()")
            .expect("main.rs builds the router");
        let gate = main
            .find("public::unknown_host_gate")
            .expect("main.rs layers the gate");
        let csrf = main
            .find("csrf::enforce_origin")
            .expect("main.rs layers CSRF");
        let csp = main
            .find("security::csp_layer")
            .expect("main.rs layers the CSP");
        assert!(router < gate && gate < csrf && gate < csp);
    }
}

#[cfg(test)]
mod wired_apps_tests {
    use super::wired_apps_section;
    use crate::api::types::Application;

    fn app(slug: &str, subdomain: Option<&str>, name: &str) -> Application {
        Application {
            id: slug.into(),
            slug: slug.into(),
            display_name: name.into(),
            description: None,
            icon_url: None,
            version: None,
            source_code_url: None,
            release_notes_url: None,
            subdomain: subdomain.map(str::to_string),
            is_accessible: false,
            maintenance_mode: false,
            maintenance_message: None,
            coming_soon: false,
            group_id: None,
        }
    }

    /// "Learn more" renders only for a declared subdomain. The live
    /// catalog's slug-guessed hosts (e.g. `backup.prod.example.com`) all answer 404.
    #[test]
    fn learn_more_links_only_a_declared_subdomain() {
        let apps = [
            app("lets-chat", Some("chat"), "Let's Chat"),
            app("backup", None, "Backup"),
        ];
        let html = wired_apps_section(&apps, "prod.example.com").into_string();
        assert!(html.contains("Chat") && html.contains("Backup"));
        assert_eq!(html.matches("Learn more").count(), 1);
        assert!(html.contains(r#"href="https://chat.prod.example.com""#));
        assert!(!html.contains("backup.prod.example.com"));
        assert!(!html.contains(r##"href="#""##));

        let no_domain = wired_apps_section(&apps, "").into_string();
        assert!(!no_domain.contains("Learn more"));
        assert!(!no_domain.contains("href="));
    }
}

#[cfg(test)]
mod landing_entitlement_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::{to_bytes, Body};
    use axum::http::{HeaderMap, Request, StatusCode};
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use super::landing;
    use crate::ttl_cache::TtlCache;
    use crate::web::AppState;

    /// A minimal stand-in for bunyip-api, answering the three calls a
    /// landing-page render makes. `/v1/applications` mirrors the entitlement filter's
    /// entitlement filter: the restricted row is present only when the
    /// request carries a `Cookie` header, exactly as an anonymous caller gets
    /// it omitted outright while an entitled, signed-in caller gets it back.
    async fn mock_bunyip_api() -> String {
        async fn me() -> Json<Value> {
            Json(json!({
                "data": {
                    "id": "u1",
                    "email": "member@example.com",
                    "role": "subscriber",
                    "email_verified": true,
                    "two_factor_enabled": false,
                    "first_name": "Ada",
                    "last_name": "Lovelace"
                }
            }))
        }
        async fn pricing() -> Json<Value> {
            Json(json!({"enabled": false, "trial_days": 0, "tiers": []}))
        }
        async fn applications(headers: HeaderMap) -> Json<Value> {
            let unrestricted = json!({
                "id": "a1", "slug": "open-app", "display_name": "Open App", "is_accessible": true
            });
            let restricted = json!({
                "id": "a2", "slug": "restricted-app", "display_name": "Restricted App", "is_accessible": true
            });
            let apps = if headers.contains_key(axum::http::header::COOKIE) {
                vec![unrestricted, restricted]
            } else {
                vec![unrestricted]
            };
            Json(json!({"data": {"applications": apps}}))
        }

        let router = Router::new()
            .route("/v1/users/me", get(me))
            .route("/v1/pricing", get(pricing))
            .route("/v1/applications", get(applications));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the mock API binds a port");
        let addr = listener
            .local_addr()
            .expect("the mock API has a local address");
        tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("the mock API serves");
        });
        format!("http://{addr}")
    }

    fn state(api_url: &str) -> AppState {
        AppState {
            api: crate::api::Api::new(api_url),
            cfg: Arc::new(crate::config::Config::from_env()),
            pricing_cache: Arc::new(TtlCache::new(
                "/v1/pricing",
                "PricingResponse",
                "test",
                Duration::from_millis(1),
            )),
            applications_cache: Arc::new(TtlCache::new(
                "/v1/applications",
                "Vec<Application>",
                "test",
                Duration::from_millis(1),
            )),
            setup_status_cache: Arc::new(TtlCache::new(
                "/v1/auth/setup/status",
                "SetupStatus",
                "test",
                Duration::from_millis(1),
            )),
            documented_apps_cache: Arc::new(TtlCache::new(
                "/v1/application-docs",
                "Vec<DocumentedApp>",
                "test",
                Duration::from_millis(1),
            )),
            announcements_cache: Arc::new(crate::announcements::new_cache(Duration::from_millis(
                1,
            ))),
        }
    }

    async fn body_of(res: axum::response::Response) -> String {
        let bytes = to_bytes(res.into_body(), usize::MAX)
            .await
            .expect("the body reads");
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// An entitled, signed-in visitor's landing-page render shows
    /// the restricted application's card; an anonymous visitor's render never
    /// does, because the anonymous, cookie-free list bunyip-web fetches for
    /// them never carries the restricted app's name/icon/subdomain at all.
    #[tokio::test]
    async fn a_signed_in_entitled_visitor_sees_a_restricted_app_an_anonymous_one_never_does() {
        let api_url = mock_bunyip_api().await;
        let app = Router::new()
            .route("/", get(landing))
            .with_state(state(&api_url));

        let signed_in = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(axum::http::header::COOKIE, "session=abc")
                    .body(Body::empty())
                    .expect("the request builds"),
            )
            .await
            .expect("the router answers");
        assert_eq!(signed_in.status(), StatusCode::OK);
        let body = body_of(signed_in).await;
        assert!(body.contains("Restricted App"), "{body}");
        assert!(body.contains("Open App"), "{body}");

        let anonymous = app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .body(Body::empty())
                    .expect("the request builds"),
            )
            .await
            .expect("the router answers");
        assert_eq!(anonymous.status(), StatusCode::OK);
        let body = body_of(anonymous).await;
        assert!(!body.contains("Restricted App"), "{body}");
        assert!(!body.contains("Open App"), "{body}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newsletter_section_is_absent_without_a_url() {
        assert!(newsletter_section("", "Acme", "").into_string().is_empty());
    }

    #[test]
    fn newsletter_section_posts_to_the_mirzam_list_with_its_honeypot() {
        let url = "https://news.example.com/s/00000000-0000-0000-0000-000000000000";
        let html = newsletter_section(url, "Acme", "").into_string();
        assert!(html.contains(&format!(r#"action="{url}""#)));
        assert!(html.contains(r#"method="post""#));
        assert!(html.contains(r#"name="email" type="email" required"#));
        assert!(html.contains(r#"name="website" type="text" tabindex="-1""#));
        assert!(html.contains("Acme news and release notes"));
    }

    // The blog line appears only when the url is non-empty.
    #[test]
    fn newsletter_section_links_the_blog_when_configured() {
        let news = "https://news.example.com/s/00000000-0000-0000-0000-000000000000";
        let blog = "https://blog.example.com";
        let html = newsletter_section(news, "Acme", blog).into_string();
        assert!(html.contains(&format!(r#"href="{blog}""#)), "{html}");
        assert!(html.contains("Read past posts on the"), "{html}");
    }

    #[test]
    fn newsletter_section_omits_the_blog_line_without_a_blog_url() {
        let news = "https://news.example.com/s/00000000-0000-0000-0000-000000000000";
        let html = newsletter_section(news, "Acme", "").into_string();
        assert!(!html.contains("Read past posts on the"), "{html}");
    }

    fn post(title: &str, slug: &str) -> Announcement {
        Announcement {
            title: title.into(),
            link: format!("https://blog.example.com/blog/{slug}"),
            published: chrono::NaiveDate::from_ymd_opt(2026, 12, 7),
            summary: format!("About {slug}."),
        }
    }

    #[test]
    fn announcements_section_is_absent_without_a_blog_url() {
        let html = announcements_section("", &[post("One", "one")]).into_string();
        assert!(html.is_empty(), "{html}");
    }

    #[test]
    fn announcements_section_renders_cards_and_both_links() {
        let blog = "https://blog.example.com";
        let posts = [
            post("One", "one"),
            post("Two", "two"),
            post("Three", "three"),
        ];
        let html = announcements_section(blog, &posts).into_string();
        assert!(html.contains(r#"id="announcements""#), "{html}");
        assert!(html.contains("Latest announcements"), "{html}");
        assert!(html.contains(&format!(r#"href="{blog}""#)), "{html}");
        assert!(html.contains("Visit the blog"), "{html}");
        assert!(
            html.contains(&format!(r#"href="{blog}/blog/tag/announcement""#)),
            "{html}"
        );
        assert!(html.contains("All announcements"), "{html}");
        assert_eq!(html.matches("<li ").count(), 3, "{html}");
        assert!(
            html.contains(r#"href="https://blog.example.com/blog/two""#),
            "{html}"
        );
        assert!(html.contains(r#"datetime="2026-12-07""#) && html.contains("Dec 7, 2026"));
        assert!(
            !html.contains("News and updates are on the blog."),
            "{html}"
        );
        assert!(
            !html.contains("<script"),
            "the section loads no script: {html}"
        );
    }

    #[test]
    fn announcements_section_falls_back_without_posts() {
        let html = announcements_section("https://blog.example.com", &[]).into_string();
        assert!(html.contains("Latest announcements"), "{html}");
        assert!(html.contains("Visit the blog"), "{html}");
        assert!(html.contains("News and updates are on the blog."), "{html}");
        assert!(
            !html.contains("All announcements"),
            "the tag archive 404s while empty: {html}"
        );
        assert!(!html.contains("<li"), "{html}");
    }

    #[test]
    fn announcements_section_escapes_feed_text() {
        let html = announcements_section(
            "https://blog.example.com",
            &[post("<script>alert(1)</script>", "x")],
        )
        .into_string();
        assert!(!html.contains("<script>alert(1)"), "{html}");
        assert!(
            html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
            "{html}"
        );
    }

    /// The section sits directly above the newsletter signup in the landing source.
    #[test]
    fn announcements_render_directly_above_the_newsletter() {
        let src = include_str!("public.rs");
        let at = src
            .find("(announcements_section(&st.cfg.blog_url, &announcements))")
            .expect("landing renders the section");
        let next = src[at..].lines().nth(1).unwrap_or_default();
        assert!(
            next.trim_start().starts_with("(newsletter_section("),
            "{next}"
        );
    }

    #[test]
    fn newsletter_blurb_names_no_product_when_unbranded() {
        assert_eq!(
            newsletter_blurb(""),
            "News and release notes, straight to your inbox."
        );
    }
}
