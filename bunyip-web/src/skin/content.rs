//! Content + marketing pages: pricing, our story, terms, privacy, feedback.

use axum::extract::{Multipart, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use maud::{html, Markup, PreEscaped};
use serde::Deserialize;

use crate::api::calls::{self, FeedbackAttachment, FeedbackInput};
use crate::api::types::{Application, DocumentedApp, PricingResponse, User};
use crate::api::ApiError;
use crate::handlers::dashboard::tier_name;
use crate::handlers::{dashboard_input, public_ctx, public_response};
use crate::util::{format_stripe_amount, price_period};
use crate::views::form_errors::{aria_invalid, field_error_slot, field_invalid_class};
use crate::views::ui::{
    back_link, button_class, disabled_button, empty_state, error_box, error_box_for, icon,
};
use crate::web::AppState;

// SPEC-11.32.7
/// Displayed at the top of /terms and /privacy. Bump this string the SAME
/// COMMIT you review the policy body for accuracy - do not bump it reflexively
/// to make the page look fresh. The bump is a signal to anyone reading the
/// commit that the policy text was re-read and confirmed current.
const POLICY_LAST_UPDATED: &str = "August 2026";

// --- pricing ----------------------------------------------------------------

// SPEC-11.31.4
// "Up to 5 members per org" is gone. There is no orgs table and no
// membership cap in the product, so the bullet advertised something that does
// not exist.
const PERSONAL: [&str; 5] = [
    "Single sign-on into Mokosh",
    "Stripe-backed billing and trials",
    "MFA, magic links, password reset",
    "In-app feedback widget",
    "Cancel anytime",
];

// SPEC-11.31.10
/// Trial length sentence fragment, from `tier_config.standard_trial_days`.
/// The page used to say "14 days" while the configured default was
/// 30, so the marketing copy advertised a trial the application did not honour.
/// `0` means the length is unknown (the API did not answer), so the copy drops
/// the number rather than inventing one.
pub(super) fn trial_phrase(days: i64) -> String {
    if days > 0 {
        format!("free for {days} days")
    } else {
        "free".to_string()
    }
}

// SPEC-11.31.5
/// The per-card value line under the price. Each tier states its own
/// trial length; Lifetime is a price-locked membership, not a trial, so its line
/// never says "trial". A paid tier with no trial falls back to the price-lock
/// line rather than advertising a trial it does not have.
pub(super) fn card_value_line(is_lifetime: bool, trial_days: i64) -> String {
    if is_lifetime || trial_days <= 0 {
        "Price locked for life when you join".to_string()
    } else {
        format!("Free {trial_days}-day trial, then price locked for life")
    }
}

// SPEC-11.31.6
/// An honest scarcity line for a limited tier that still has slots.
/// An unlimited tier (`None`) or a sold-out one returns `""` (the sold-out CTA
/// already carries that state), so nothing is invented.
pub(super) fn scarcity_line(slots_remaining: Option<i64>, available: bool) -> String {
    match slots_remaining {
        Some(1) if available => "Only 1 spot left".to_string(),
        Some(n) if available && n > 0 => format!("Only {n} spots left"),
        _ => String::new(),
    }
}

// SPEC-11.31.4, SPEC-11.31.7, SPEC-11.31.8
#[allow(clippy::too_many_arguments)]
fn pricing_card(
    title: &str,
    desc: &str,
    price: &str,
    period: &str,
    value_line: &str,
    features: &[&str],
    scarcity: &str,
    available: bool,
    highlight: bool,
    stripe: bool,
    cta_href: &str,
    cta_label: &str,
) -> Markup {
    let border = if highlight {
        "w-full border-2 border-primary relative"
    } else {
        "w-full border-primary"
    };
    html! {
        div class={ "rounded-lg border bg-card text-card-foreground shadow-sm " (border) } {
            div class="flex flex-col space-y-1.5 p-6 text-center" {
                h3 class="text-2xl font-semibold leading-none tracking-tight" { (title) }
                p class="text-sm text-muted-foreground" { (desc) }
                div class="mt-6" {
                    span class="text-5xl font-bold" { (price) }
                    span class="text-muted-foreground" { "/" (period) }
                }
                // Per-tier, so the trial length shown is this tier's
                // own, not one number pretending to be global.
                p class="mt-2 text-sm text-muted-foreground" { (value_line) }
            }
            div class="p-6 pt-0" {
                ul class="space-y-4" {
                    @for f in features {
                        li class="flex items-center gap-3" { (icon("check", "h-5 w-5 text-primary-text flex-shrink-0")) span { (f) } }
                    }
                }
                // Sold-out tiers get a disabled CTA rather than a
                // sign-up link that cannot be honoured.
                @if !available {
                    div class="mt-8" {
                        (disabled_button("default", "lg", "w-full", "Sold out"))
                    }
                } @else if stripe {
                    a href=(cta_href) class=(button_class("default", "lg", "mt-8 w-full")) { (cta_label) }
                } @else {
                    div class="mt-8" {
                        (disabled_button("default", "lg", "w-full", "Payment is not configured"))
                    }
                }
                // Honest scarcity for a limited tier with slots left.
                @if !scarcity.is_empty() {
                    p class="mt-3 text-center text-sm font-medium text-primary-text" { (scarcity) }
                }
                // Policy constant, not tier configuration: it matches the Terms
                // of Service text further down this module.
                p class="mt-4 text-center text-sm text-muted-foreground" { "Grace period if payment fails" }
            }
        }
    }
}

// SPEC-11.31.3, SPEC-11.31.4, SPEC-11.31.9: every figure comes from the API payload
/// The pricing page body. Split out from the handler so the rendering is unit
/// testable against a `PricingResponse` without an API round trip.
pub(super) fn pricing_content(pricing: &PricingResponse, stripe: bool, signed_in: bool) -> Markup {
    let (cta_href, cta_label) = if signed_in {
        ("/membership", "Go to Membership")
    } else {
        ("/register", "Sign up")
    };
    // All three tiers can publish now, so the grid widens to match
    // rather than wrapping the third card under a two-column layout.
    let grid = match pricing.tiers.len() {
        0 | 1 => "max-w-md",
        2 => "md:grid-cols-2 max-w-4xl",
        _ => "md:grid-cols-3 max-w-4xl",
    };
    html! {
        div class="py-20" {
            div class="container" {
                div class="text-center" {
                    h1 class="text-4xl font-bold" { "Simple, transparent pricing" }
                    // The subhead no longer prints one tier's trial
                    // length as if it applied to all three. Each card states its
                    // own trial below.
                    p class="mt-4 text-lg text-muted-foreground" {
                        "The business layer for your PSA. No credit card required."
                    }
                }
                div class={ "mt-16 grid gap-8 mx-auto " (grid) } {
                    @for t in &pricing.tiers {
                        // Route the tier title through tier_name so this
                        // marketing page and the in-app Membership / Settings
                        // labels are byte-identical. Renaming the tier (e.g.
                        // "Standard" -> "Starter") is a one-line change in
                        // `handlers::dashboard::tier_name`.
                        @let is_lifetime = matches!(t.tier, crate::api::types::MembershipTier::Lifetime);
                        (pricing_card(
                            tier_name(&t.tier),
                            "Everything around the product, nothing in it",
                            &format_stripe_amount(Some(t.amount), &t.currency),
                            price_period(t.interval.as_deref()),
                            &card_value_line(is_lifetime, t.trial_days),
                            &PERSONAL,
                            &scarcity_line(t.slots_remaining, t.available),
                            t.available,
                            false,
                            stripe,
                            cta_href,
                            cta_label,
                        ))
                    }
                }
            }
        }
    }
}

// SPEC-11.31.1, SPEC-11.31.2: link visibility follows the same published() condition
/// 404 unless an admin published pricing AND a tier resolves to a
/// usable Stripe price. A pricing page with no pricing has nothing to say, and
/// the nav / footer / hero links are hidden on exactly the same condition.
pub async fn pricing(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (c, pricing, app_links_allowed) = public_ctx(&st, &headers).await;
    if !pricing.published() {
        let mut resp = public_response(
            &st,
            &c,
            &pricing,
            app_links_allowed,
            "Not found",
            false,
            crate::skin::public::not_found_content(),
        );
        *resp.status_mut() = axum::http::StatusCode::NOT_FOUND;
        return resp;
    }
    // An unreadable setup status defaults to "payment configured"
    // so a working Stripe account is never hidden behind a disabled button, but
    // it says so first: without the log the CTA silently flips behaviour.
    // Read through the shared TTL cache, so the flags are fetched at
    // most once per TTL instead of once per public render.
    let stripe = st.stripe_enabled().await;
    let content = pricing_content(&pricing, stripe, c.is_signed_in());
    public_response(
        &st,
        &c,
        &pricing,
        app_links_allowed,
        "Pricing",
        true,
        content,
    )
}

// --- our story --------------------------------------------------------------

// SPEC-11.32.2
/// The "Why X?" heading, from the admin-managed brand. Unbranded,
/// the question stands on its own rather than naming a compiled-in product.
fn why_heading(brand_name: &str) -> String {
    if brand_name.is_empty() {
        "Why this exists".to_string()
    } else {
        format!("Why {brand_name}?")
    }
}

// SPEC-11.34.4
/// The `/docs` index lead line.
fn docs_index_note(brand_name: &str) -> String {
    let subject = if brand_name.is_empty() {
        "Mokosh and this platform".to_string()
    } else {
        format!("Mokosh and {brand_name}")
    };
    format!("Guides and runbooks for {subject}. Temporary home while the dedicated docs app is built out.")
}

// SPEC-11.34.12
/// The "this page is personalized" note above a doc.
fn personalized_note(brand_name: &str) -> String {
    if brand_name.is_empty() {
        "Personalized with your username. ".to_string()
    } else {
        format!("Personalized with your {brand_name} username. ")
    }
}

// SPEC-11.32.1, SPEC-11.32.2
pub async fn our_story(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (c, pricing, app_links_allowed) = public_ctx(&st, &headers).await;
    // The product name comes from the admin-managed record.
    let brand_name = crate::views::layout::brand_name();
    let brand = if brand_name.is_empty() {
        "The platform"
    } else {
        &brand_name
    };
    let content = html! {
        div class="container max-w-4xl py-12" {
            h1 class="text-4xl font-bold mb-8" { "Our Story" }
            div class="max-w-none space-y-8" {
                section {
                    h2 class="text-2xl font-semibold mb-4" { (why_heading(&brand_name)) }
                    div class="space-y-4 text-muted-foreground" {
                        p { "Mokosh is a focused PSA: the product your MSP actually uses to run service delivery. But every product needs a business layer around it - signup, billing, members, invitations, single sign-on - and that layer is the same boring infrastructure everyone reinvents." }
                        p { (format!("We pulled that layer out into its own surface so the PSA never has to carry it. {brand} owns identity, billing, and memberships; Mokosh owns the work. Each does one thing well.")) }
                        p { "The name is the lake cryptid that surfaces what matters. That is the job: lift the business-y bits up out of the product and keep them out of the way." }
                    }
                }
                section {
                    h2 class="text-2xl font-semibold mb-4" { "The business shell" }
                    div class="space-y-4 text-muted-foreground" {
                        p { (format!("{brand} is the business shell that wraps Mokosh. It is the OIDC entry point, the Stripe-backed billing engine, the membership and entitlement directory, and the admin console - everything around the product, nothing in it.")) }
                        p { (format!("Your team logs in once through {brand} and lands in Mokosh. Billing, trials, dunning, MFA, magic links, and trusted devices come out of the box, so the PSA stays focused on what makes your MSP tick.")) }
                    }
                }
            }
        }
    };
    public_response(
        &st,
        &c,
        &pricing,
        app_links_allowed,
        "Our Story",
        true,
        content,
    )
}

// --- roadmap ----------------------------------------------------------------

// SPEC-11.32.3
// Seed roadmap items, grouped by status bucket. Each entry is a (title,
// one-line description) pair. Editing the page is a one-line change here,
// the same shape as PERSONAL above. Placeholder content until a
// data-backed source lands; keep copy in American English
// with no em-dashes.
const ROADMAP_SHIPPING_SOON: [(&str, &str); 2] = [
    (
        "Single sign-on hardening",
        "Tighter session rotation and trusted-device controls across every app the platform signs you in to.",
    ),
    (
        "Org switching polish",
        "Faster switching between orgs with clearer role and membership context.",
    ),
];
const ROADMAP_PLANNED: [(&str, &str); 2] = [
    (
        "Org-level billing roles",
        "Delegate billing and invoices to a finance contact without granting full admin.",
    ),
    (
        "Usage and audit exports",
        "Download audit logs and membership history as CSV.",
    ),
];
const ROADMAP_EXPLORING: [(&str, &str); 2] = [
    (
        "Self-serve org migration",
        "Move members and entitlements between orgs without support involvement.",
    ),
    (
        "Public status page",
        "A live view of platform availability and incident history.",
    ),
];

fn roadmap_section(title: &str, blurb: &str, items: &[(&str, &str)]) -> Markup {
    html! {
        section {
            h2 class="text-2xl font-semibold mb-2" { (title) }
            p class="text-muted-foreground mb-6" { (blurb) }
            div class="grid gap-4 md:grid-cols-2" {
                @for (name, desc) in items {
                    div class="rounded-lg border bg-card text-card-foreground shadow-sm p-6" {
                        div class="flex items-start gap-3" {
                            (icon("check", "h-5 w-5 text-primary-text flex-shrink-0 mt-0.5"))
                            div {
                                h3 class="text-2xl font-semibold leading-none tracking-tight" { (name) }
                                p class="mt-2 text-sm text-muted-foreground" { (desc) }
                            }
                        }
                    }
                }
            }
        }
    }
}

// SPEC-11.32.3
pub async fn roadmap(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (c, pricing, app_links_allowed) = public_ctx(&st, &headers).await;
    let content = html! {
        div class="container max-w-4xl py-12" {
            div class="mb-12" {
                h1 class="text-4xl font-bold mb-4" { "Roadmap" }
                p class="text-lg text-muted-foreground" { "What we are working on and what is coming next. This is a living view, so expect it to change as we ship." }
            }
            div class="space-y-12" {
                (roadmap_section("Shipping soon", "In progress and landing in the near term.", &ROADMAP_SHIPPING_SOON))
                (roadmap_section("Planned", "Committed work that has not started yet.", &ROADMAP_PLANNED))
                (roadmap_section("Exploring", "Ideas we are considering. No commitment yet.", &ROADMAP_EXPLORING))
            }
        }
    };
    public_response(
        &st,
        &c,
        &pricing,
        app_links_allowed,
        "Roadmap",
        true,
        content,
    )
}

// --- legal ------------------------------------------------------------------

fn legal_p(title: &str, body: Markup) -> Markup {
    html! { section { h2 class="text-2xl font-semibold mb-4" { (title) } p class="text-muted-foreground" { (body) } } }
}
fn legal_ul(title: &str, items: &[&str]) -> Markup {
    html! {
        section {
            h2 class="text-2xl font-semibold mb-4" { (title) }
            ul class="list-disc pl-6 space-y-2 text-muted-foreground" { @for i in items { li { (i) } } }
        }
    }
}

// SPEC-11.32.4, SPEC-11.32.6
pub async fn terms(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (c, pricing, app_links_allowed) = public_ctx(&st, &headers).await;
    let d = st.cfg.domain_or_localhost();
    let content = html! {
        div class="container max-w-4xl py-12" {
            h1 class="text-4xl font-bold mb-8" { "Terms of Service" }
            p class="text-muted-foreground mb-8" { "Last updated: " (POLICY_LAST_UPDATED) }
            div class="max-w-none space-y-8" {
                (legal_p("1. Acceptance of Terms", html! { "By accessing or using " (d) " (\"the Service\"), you agree to be bound by these Terms of Service. If you do not agree to these terms, please do not use the Service." }))
                (legal_p("2. Description of Service", html! { (d) " provides a membership-based platform offering access to developer productivity tools." }))
                (legal_ul("3. Membership and Payment", &[
                    "The Service is offered as a paid monthly membership; current pricing is shown on our pricing page.",
                    "Early adopters who join now will have their price locked for life.",
                    "Payments are processed through Stripe. By joining, you also agree to Stripe's terms of service.",
                    "Memberships renew automatically each month unless cancelled.",
                    "You may cancel your membership at any time through your account settings.",
                    "Upon cancellation, you retain access until the end of your current billing period.",
                ]))
                (legal_p("4. Grace Period", html! { "If a payment fails, you will be granted a grace period during which you retain full access to the Service. If payment is not resolved within that period, your membership will be cancelled and access will be revoked." }))
                (legal_ul("5. Acceptable Use", &[
                    "Do not use the Service for any illegal or unauthorized purpose.",
                    "Do not attempt to gain unauthorized access to any part of the Service.",
                    "Do not interfere with or disrupt the Service or servers connected to it.",
                    "Do not transmit malware, spam, or other harmful content.",
                ]))
                (legal_p("6. Limitation of Liability", html! { (d) " shall not be liable for any indirect, incidental, special, consequential, or punitive damages resulting from your access to or use of the Service." }))
                (legal_p("7. Contact", html! { "For any questions about these Terms, contact us at " a href=(format!("mailto:support@{d}")) class="text-primary-text hover:underline" { "support@" (d) } "." }))
            }
        }
    };
    public_response(
        &st,
        &c,
        &pricing,
        app_links_allowed,
        "Terms of Service",
        true,
        content,
    )
}

// SPEC-11.32.5, SPEC-11.32.6
pub async fn privacy(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (c, pricing, app_links_allowed) = public_ctx(&st, &headers).await;
    let d = st.cfg.domain_or_localhost();
    let content = html! {
        div class="container max-w-4xl py-12" {
            h1 class="text-4xl font-bold mb-8" { "Privacy Policy" }
            p class="text-muted-foreground mb-8" { "Last updated: " (POLICY_LAST_UPDATED) }
            div class="max-w-none space-y-8" {
                (legal_p("1. Introduction", html! { "This Privacy Policy describes how " (d) " collects, uses, and protects your personal information when you use our services." }))
                (legal_ul("2. Information We Collect", &[
                    "Account Information: Email address, password (hashed), and account preferences.",
                    "Payment Information: Processed securely through Stripe. We do not store full credit card numbers.",
                    "Usage Data: How you interact with our services, features used, and actions taken.",
                    "Cookies: Session cookies for authentication and preferences.",
                ]))
                (legal_ul("3. How We Use Your Information", &[
                    "To provide and maintain our services.",
                    "To process payments and manage memberships.",
                    "To communicate with you about your account and services.",
                    "To prevent fraud and ensure security.",
                    "To comply with legal obligations.",
                ]))
                (legal_ul("4. Data Security", &[
                    "Passwords are hashed using Argon2id.",
                    "All connections are encrypted with TLS/SSL.",
                    "Authentication tokens are cryptographically signed.",
                    "Regular security audits and monitoring.",
                ]))
                (legal_p("5. Your Rights", html! { "You may request access to, correction of, or deletion of your personal data. To exercise these rights, contact us at " a href=(format!("mailto:privacy@{d}")) class="text-primary-text hover:underline" { "privacy@" (d) } "." }))
                (legal_p("6. Cookies", html! { "We use essential cookies for authentication and session management. We do not use third-party tracking or advertising cookies." }))
            }
        }
    };
    public_response(
        &st,
        &c,
        &pricing,
        app_links_allowed,
        "Privacy Policy",
        true,
        content,
    )
}

// --- feedback ---------------------------------------------------------------

// SPEC-11.33.4
const FEEDBACK_TAGS: [&str; 4] = ["Bug", "Feature", "Flow", "Idea"];

const FEEDBACK_DEFAULT_PATH: &str = "/feedback";

// SPEC-11.33.8: limits mirror the API so the user sees an inline error
/// Mirrors bunyip-api's per-form limits (`bunyip-api/src/handlers/feedback.rs:29-35`
/// and lines 151, 161). Enforced upstream of the multipart -> reqwest
/// hop so the user sees an inline error banner rather than the API's
/// bare 422 text after upload completes.
const FEEDBACK_MAX_ATTACHMENTS: usize = 3;
const FEEDBACK_MAX_ATTACHMENT_BYTES: usize = 5 * 1024 * 1024;
const FEEDBACK_ALLOWED_MIMES: [&str; 5] = [
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "text/plain",
];
// SPEC-11.33.6
/// Per-route axum body limit on `/feedback`. The default is 2 MB and
/// would reject any reasonable file. Cap at 3 files × 5 MB + ~1 MB of
/// form overhead, rounded up. Applied only to this route in
/// `main.rs`; the rest of the app stays on the default.
pub const FEEDBACK_BODY_LIMIT_BYTES: usize = 16 * 1024 * 1024;

// SPEC-11.33.1: cheap guard for the hidden field
/// Validate a candidate `page_path` value (from a `?from=` query or from a
/// previously-rendered hidden form field) before round-tripping it back into
/// the markup. Trims, then requires it to start with `/` and stay under the
/// API's 255-char limit (matches the validation at
/// `bunyip-api/src/handlers/feedback.rs:223`). Anything else is treated as
/// missing - cheap open-redirect-style guard for the hidden field.
fn sanitize_page_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') && trimmed.len() <= 255 {
        Some(trimmed.to_string())
    } else {
        None
    }
}

#[derive(Deserialize)]
pub struct FeedbackQuery {
    /// Path the visitor came from when they opened the feedback page (e.g.
    /// from the floating launcher or a deep link). Rendered as a hidden
    /// `page_path` input so the submit round-trips it to the API.
    #[serde(default)]
    pub from: Option<String>,
}

/// Values that survive a submit: on a fresh GET they come pre-filled from the
/// signed-in user (Name / Email); on a failed POST they carry the
/// visitor's own input back into the redraw so a single validation error does
/// not wipe the message they typed.
#[derive(Default)]
struct FeedbackDraft {
    name: String,
    email: String,
    subject: String,
    message: String,
    tags: Vec<String>,
}

impl FeedbackDraft {
    // SPEC-11.33.3
    /// Pre-fill Name / Email from the signed-in user so they do not retype
    /// from the signed-in user. Name is "first last" with either half optional; the fields
    /// stay editable. Anonymous visitors get an empty draft.
    fn from_user(user: Option<&User>) -> Self {
        let Some(u) = user else {
            return Self::default();
        };
        let name = [u.first_name.as_deref(), u.last_name.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        Self {
            name,
            email: u.email.clone(),
            ..Self::default()
        }
    }

    // SPEC-11.33.12
    /// Carry a failed submission's fields back into the error redraw.
    fn from_input(input: &FeedbackInput) -> Self {
        Self {
            name: input.name.clone(),
            email: input.email.clone(),
            subject: input.subject.clone(),
            message: input.message.clone(),
            tags: input.tags.clone(),
        }
    }
}

/// Shared hero header (heading + pill + subhead) above whichever card the page
/// shows - the form or the thank-you state.
fn feedback_hero() -> Markup {
    // The product name is the admin-managed record; unbranded, the
    // sentence drops the name rather than naming a compiled-in product.
    let brand_name = crate::views::layout::brand_name();
    html! {
        div class="mx-auto max-w-3xl text-center" {
            div class="inline-flex items-center gap-2 rounded-full bg-brand-primary-100 dark:bg-brand-primary-800 px-4 py-1.5 text-sm font-medium text-brand-primary-800 dark:text-brand-primary-100" {
                (icon("smile-plus", "h-4 w-4")) "Help shape what ships next"
            }
            h1 class="mt-6 text-4xl font-bold tracking-tight sm:text-5xl" {
                @if brand_name.is_empty() { "Tell us what would make this better." } @else { "Tell us what would make " span class="text-brand-primary-900 dark:text-brand-primary-50" { (brand_name) } " better." }
            }
            p class="mx-auto mt-4 max-w-2xl text-lg text-muted-foreground" { "Share bugs, missing features, rough edges, or ideas. We read everything." }
        }
    }
}

// SPEC-11.33.14
/// The thank-you state shown after a successful submit. Replaces
/// the form outright rather than re-rendering an empty form under a banner, so
/// there is no doubt the feedback went through, and offers a way to send more.
fn feedback_thanks(page_path: Option<&str>) -> Markup {
    let more = match page_path {
        Some(p) => format!("/feedback?from={}", crate::util::urlenc(p)),
        None => "/feedback".to_string(),
    };
    html! {
        div class="relative overflow-hidden py-20" {
            div class="container relative" {
                (feedback_hero())
                div class="rounded-lg border bg-card text-card-foreground shadow-sm mx-auto mt-12 max-w-2xl border-border/60" {
                    div class="flex flex-col items-center gap-4 p-10 text-center" {
                        span class="inline-flex h-14 w-14 items-center justify-center rounded-full bg-teal-500/15" {
                            (icon("check-circle", "h-7 w-7 text-teal-600 dark:text-teal-400"))
                        }
                        h3 class="text-2xl font-semibold leading-none tracking-tight" { "Thanks. We read everything." }
                        p class="max-w-md text-muted-foreground" { "Your feedback is with the team. If you left an email and it needs a reply, we will be in touch." }
                        div class="mt-2 flex flex-wrap items-center justify-center gap-3" {
                            a href=(more) class=(button_class("default", "default", "gap-2")) {
                                (icon("message-square-quote", "h-4 w-4")) "Send more feedback"
                            }
                            a href="/" class=(button_class("outline", "default", "")) { "Back to home" }
                        }
                    }
                }
            }
        }
    }
}

/// The feedback form's own field class: `views::form_errors::field_invalid_class`
/// plus this form's `dashboard_input()` base.
fn feedback_field_class(extra: &str) -> String {
    field_invalid_class(dashboard_input(), extra)
}

// SPEC-11.33.4, SPEC-11.33.5, SPEC-11.27.6: inline errors keyed by input id
/// Validation errors render inline under the field they belong to
/// (`views::form_errors::field_error_slot`, keyed by input id, extracted as a
/// named helper), not as a top-of-form banner. `form_error`
/// stays for the non-field cases (a multipart read failure or an API submit
/// failure) that no single field owns.
fn feedback_form(
    field_error: Option<(&str, &str)>,
    form_error: Option<&str>,
    page_path: Option<&str>,
    draft: &FeedbackDraft,
) -> Markup {
    let err_for = |field: &str| -> Option<&str> {
        field_error.and_then(|(f, m)| if f == field { Some(m) } else { None })
    };
    let name_err = err_for("name");
    let email_err = err_for("email");
    let subject_err = err_for("subject");
    let message_err = err_for("message");
    html! {
        div class="relative overflow-hidden py-20" {
            div class="container relative" {
                (feedback_hero())
                div class="rounded-lg border bg-card text-card-foreground shadow-sm mx-auto mt-12 max-w-2xl border-border/60" {
                    div class="flex flex-col space-y-1.5 p-6" {
                        h3 class="text-2xl font-semibold leading-none tracking-tight" { "Send feedback" }
                        p class="text-sm text-muted-foreground" { "Leave your email if you would like a follow-up." }
                    }
                    div class="p-6 pt-0" {
                        @if let Some(e) = form_error {
                            div class="mb-6" { (error_box(e)) }
                        }
                        // `enctype="multipart/form-data"` is required so the
                        // file input below can carry binary file parts. The
                        // form-handler reads via axum's Multipart extractor.
                        // `data-feedback-form` opts this form into the
                        // progressive-enhancement behaviour in `app.js` (submit
                        // spinner, client-side attachment validation, and the
                        // inline field validation that catches the
                        // common invalid case before a round-trip); the no-JS
                        // path stays fully functional and the server is the
                        // source of truth for validation.
                        form method="post" action="/feedback" enctype="multipart/form-data" class="space-y-4" novalidate data-feedback-form {
                            div class="grid gap-4 md:grid-cols-2" {
                                div class="grid gap-2" {
                                    label for="name" class="text-sm font-medium" { "Name" }
                                    input id="name" name="name" maxlength="100" placeholder="Optional" value=(draft.name)
                                        aria-describedby="name-error" aria-invalid=(aria_invalid(name_err.is_some())) class=(feedback_field_class(""));
                                    (field_error_slot("name", name_err))
                                }
                                div class="grid gap-2" {
                                    label for="email" class="text-sm font-medium" { "Email" }
                                    input id="email" name="email" type="email" maxlength="254" placeholder="you@example.com" value=(draft.email)
                                        aria-describedby="email-error" aria-invalid=(aria_invalid(email_err.is_some())) class=(feedback_field_class(""));
                                    (field_error_slot("email", email_err))
                                }
                            }
                            div class="grid gap-2" {
                                label for="subject" class="text-sm font-medium" { "Subject" }
                                input id="subject" name="subject" maxlength="200" placeholder="Optional" value=(draft.subject)
                                    aria-describedby="subject-error" aria-invalid=(aria_invalid(subject_err.is_some())) class=(feedback_field_class(""));
                                (field_error_slot("subject", subject_err))
                            }
                            div class="grid gap-3" {
                                label class="text-sm font-medium" { "Tags " span class="text-muted-foreground font-normal" { "(optional, pick any)" } }
                                div class="flex flex-wrap gap-2" {
                                    @for tag in FEEDBACK_TAGS {
                                        // Whole pill is the toggle: a wrapping
                                        // label with a visually-hidden checkbox
                                        // (still keyboard reachable, toggles on
                                        // Space). `has-[:checked]:` fills the
                                        // pill so the selected state is obvious
                                        // with no JS; multiple stay selectable
                                        //
                                        label class="inline-flex items-center gap-1.5 rounded-full border border-border px-3.5 py-1.5 text-sm font-medium cursor-pointer select-none transition-colors hover:bg-muted has-[:checked]:border-brand-primary-600 has-[:checked]:bg-brand-primary-600 has-[:checked]:text-white has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring has-[:focus-visible]:ring-offset-2 has-[:focus-visible]:ring-offset-background" {
                                            input type="checkbox" name="tags" value=(tag) checked[draft.tags.iter().any(|t| t == tag)] class="sr-only";
                                            (tag)
                                        }
                                    }
                                }
                            }
                            div class="hidden" { input name="website" autocomplete="off" tabindex="-1"; }
                            @if let Some(p) = page_path {
                                input type="hidden" name="page_path" value=(p);
                            }
                            div class="grid gap-2" {
                                label for="message" class="text-sm font-medium flex items-center gap-1" {
                                    "Message"
                                    span class="text-destructive-text" aria-hidden="true" { "*" }
                                    span class="sr-only" { "(required)" }
                                }
                                textarea id="message" name="message" rows="7" required aria-required="true" maxlength="16000" placeholder="What would you like to see improved?"
                                    aria-describedby="message-error" aria-invalid=(aria_invalid(message_err.is_some())) class=(feedback_field_class("min-h-[168px]")) { (draft.message) }
                                (field_error_slot("message", message_err))
                            }
                            div class="grid gap-2" {
                                label for="attachments" class="text-sm font-medium" { "Attachments " span class="text-muted-foreground font-normal" { "(optional)" } }
                                // Styled upload: a label-as-button opens the
                                // picker (works with no JS because the native
                                // input keeps its `id`); `app.js` fills in the
                                // file list, image previews and client-side
                                // type/size/count validation. The native input
                                // is the no-JS fallback and the server still
                                // enforces the caps.
                                div class="rounded-md border border-dashed border-input bg-background p-4" data-feedback-attachments {
                                    div class="flex flex-wrap items-center gap-3" {
                                        label for="attachments" class=(button_class("outline", "sm", "gap-2 cursor-pointer")) {
                                            (icon("upload", "h-4 w-4")) "Choose files"
                                        }
                                        span class="text-sm text-muted-foreground" data-feedback-filelabel { "No file chosen" }
                                    }
                                    input id="attachments" name="attachments" type="file" multiple
                                        accept="image/png,image/jpeg,image/webp,image/gif,text/plain"
                                        class="sr-only" data-feedback-input;
                                    div class="mt-3 hidden grid grid-cols-1 gap-2 sm:grid-cols-2" data-feedback-previews {}
                                    p class="mt-2 hidden text-sm text-destructive-text" data-feedback-fileerror role="alert" {}
                                    p class="mt-2 text-xs text-muted-foreground" { "PNG, JPEG, WebP, GIF, or plain text. Up to 3 files, 5 MB each." }
                                }
                            }
                            div class="flex justify-end" {
                                button type="submit" data-feedback-submit class=(button_class("default", "default", "gap-2")) {
                                    span class="hidden" data-feedback-spinner { (icon("loader", "h-4 w-4 animate-spin")) }
                                    span data-feedback-submit-label { "Send feedback" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// SPEC-11.33.2, SPEC-11.33.3
pub async fn feedback_get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FeedbackQuery>,
) -> Response {
    let (c, pricing, app_links_allowed) = public_ctx(&st, &headers).await;
    let from = q.from.as_deref().and_then(sanitize_page_path);
    // Pre-fill Name / Email for a signed-in visitor.
    let draft = FeedbackDraft::from_user(c.user.as_ref());
    public_response(
        &st,
        &c,
        &pricing,
        app_links_allowed,
        "Feedback",
        false,
        feedback_form(None, None, from.as_deref(), &draft),
    )
}

// SPEC-11.33.7, SPEC-11.33.8, SPEC-11.33.9, SPEC-11.33.10: check order: size, count, type
/// Consume the multipart body into a [`FeedbackInput`].
///
/// On a per-form ceiling violation (too many files, oversize file,
/// disallowed MIME) returns `Err(message)` so the caller can re-render
/// the form with the standard inline error banner. Skips files
/// produced by an empty input (the browser sends a zero-length
/// `application/octet-stream` part for empty file slots), preserves
/// repeated `tags` keys for the multi-checkbox row, sanitizes
/// `page_path` the same way the previous `application/x-www-form-urlencoded`
/// parser did, and tolerates unknown text fields silently.
///
/// Pure I/O error path: an underlying multipart read failure (likely
/// a malformed body or a connection drop mid-upload) also becomes an
/// inline `Err`, mirroring the "graceful 422 -> inline"
/// posture for the old text-only form.
async fn read_feedback_multipart(multipart: &mut Multipart) -> Result<FeedbackInput, String> {
    let mut input = FeedbackInput {
        name: String::new(),
        email: String::new(),
        subject: String::new(),
        message: String::new(),
        tags: Vec::new(),
        page_path: FEEDBACK_DEFAULT_PATH.into(),
        website: String::new(),
        attachments: Vec::new(),
    };
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            // SPEC-11.33.10
            // Log the multer error at warn so the cause
            // reaches the operator; surface a fixed message that does
            // not leak library text to the visitor.
            Err(e) => {
                tracing::warn!(error = %e, "feedback form: multipart next_field failed");
                return Err("Could not read the submitted form.".to_string());
            }
        };
        let field_name = field.name().map(str::to_string).unwrap_or_default();
        let file_name = field.file_name().map(str::to_string);
        let content_type = field.content_type().map(str::to_string);
        let bytes = match field.bytes().await {
            Ok(b) => b,
            // SPEC-11.33.10
            // Same pattern; log the real cause, show a
            // fixed message.
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    field = %field_name,
                    "feedback form: multipart field body read failed",
                );
                return Err("Could not read a form field.".to_string());
            }
        };
        if let Some(filename) = file_name {
            // File field. The browser sends a zero-length part for
            // every empty file input slot; skip those instead of
            // turning them into a "0-byte file" the API would reject.
            if bytes.is_empty() {
                continue;
            }
            if bytes.len() > FEEDBACK_MAX_ATTACHMENT_BYTES {
                return Err(format!(
                    "Each attachment must be {} MB or smaller. \"{filename}\" exceeds the limit.",
                    FEEDBACK_MAX_ATTACHMENT_BYTES / (1024 * 1024)
                ));
            }
            if input.attachments.len() >= FEEDBACK_MAX_ATTACHMENTS {
                return Err(format!(
                    "Up to {FEEDBACK_MAX_ATTACHMENTS} attachments only."
                ));
            }
            let mime = content_type.unwrap_or_else(|| "application/octet-stream".to_string());
            if !FEEDBACK_ALLOWED_MIMES.contains(&mime.as_str()) {
                return Err("Only PNG, JPEG, WebP, GIF, and plain text files are allowed.".into());
            }
            // SPEC-11.33.9
            // Strip path separators - safe filename only. Matches the
            // API's sanitization at `bunyip-api/src/handlers/feedback.rs:177-181`.
            let safe = std::path::Path::new(&filename)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("attachment")
                .to_string();
            input.attachments.push(FeedbackAttachment {
                filename: safe,
                mime,
                bytes: bytes.to_vec(),
            });
            continue;
        }
        let value = String::from_utf8_lossy(&bytes).to_string();
        match field_name.as_str() {
            "name" => input.name = value,
            "email" => input.email = value,
            "subject" => input.subject = value,
            "message" => input.message = value,
            "website" => input.website = value,
            "page_path" => {
                if let Some(p) = sanitize_page_path(&value) {
                    input.page_path = p;
                }
            }
            "tags" => {
                let s = value.trim();
                if !s.is_empty() {
                    input.tags.push(s.to_string());
                }
            }
            _ => {}
        }
    }
    Ok(input)
}

// SPEC-11.33.11, SPEC-11.33.12, SPEC-11.33.13, SPEC-11.33.14, SPEC-11.33.15
pub async fn feedback_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let (c, pricing, app_links_allowed) = public_ctx(&st, &headers).await;
    let cookie = c.forward.clone();
    let parsed = read_feedback_multipart(&mut multipart).await;
    // On any error redraw we carry the visitor's own input back into
    // the form (`FeedbackDraft::from_input`) so a single validation failure does
    // not wipe the message; a success renders the dedicated thank-you state
    // instead of an empty form under a banner.
    let content = match parsed {
        // SPEC-11.33.13
        // A multipart read / attachment-ceiling failure belongs to no single
        // field, so it stays a top-of-form banner.
        Err(msg) => feedback_form(None, Some(&msg), None, &FeedbackDraft::default()),
        Ok(input) => {
            // Round-trip the captured path on error redraw so the next submit
            // attempt keeps the context (otherwise a typo on the message field
            // would strip the `?from=` context after the first failed submit).
            let render_path = if input.page_path == FEEDBACK_DEFAULT_PATH {
                None
            } else {
                Some(input.page_path.clone())
            };
            // Web-edge validation. Bound each field to the limits
            // the HTML form carries (feedback.name max 100, subject max 200,
            // email max 254, message capped at MESSAGE_MAX below) and
            // shape-check email. Over-length input used to hit the API and
            // surface as a raw 500 when Postgres rejected the over-length
            // value; malformed email round-tripped without complaint.
            // The previous comment misstated the limits as
            // DB VARCHARs (255 / 64k) when the form uses 254 / 16000.
            use crate::handlers::validate;
            const MESSAGE_MAX: usize = 16_000;
            // SPEC-11.33.11, SPEC-11.33.12: first failing field only
            // The backstop error is bound to the field id it belongs
            // to (matching the client keys), so the redraw shows it inline under
            // that field, not as a top banner. This is the authoritative check;
            // the client catches the common cases before a round-trip.
            let mut err: Option<(&'static str, String)> = None;
            if !input.name.trim().is_empty() {
                if let Err(msg) = validate::trim_bounded(&input.name, "Name", 100) {
                    err = Some(("name", msg));
                }
            }
            if err.is_none() && !input.email.trim().is_empty() {
                if let Err(msg) = validate::email(&input.email, "Email") {
                    err = Some(("email", msg));
                }
            }
            if err.is_none() && !input.subject.trim().is_empty() {
                if let Err(msg) = validate::trim_bounded(&input.subject, "Subject", 200) {
                    err = Some(("subject", msg));
                }
            }
            if err.is_none() {
                if input.message.trim().is_empty() {
                    err = Some(("message", "Please enter a message.".to_string()));
                } else if input.message.chars().count() > MESSAGE_MAX {
                    // Previously `.len()` (bytes); the error
                    // says "characters" and the `maxlength` attribute on
                    // the textarea is character-based too.
                    err = Some((
                        "message",
                        format!("Message must be {MESSAGE_MAX} characters or fewer"),
                    ));
                }
            }
            match err {
                Some((field, msg)) => feedback_form(
                    Some((field, &msg)),
                    None,
                    render_path.as_deref(),
                    &FeedbackDraft::from_input(&input),
                ),
                None => match calls::submit_feedback(&st.api, cookie.as_deref(), &input).await {
                    Ok(()) => feedback_thanks(render_path.as_deref()),
                    // An API-side failure is not tied to a field either.
                    Err(e) => {
                        let msg = e.user_message();
                        feedback_form(
                            None,
                            Some(&msg),
                            render_path.as_deref(),
                            &FeedbackDraft::from_input(&input),
                        )
                    }
                },
            }
        }
    };
    public_response(
        &st,
        &c,
        &pricing,
        app_links_allowed,
        "Feedback",
        false,
        content,
    )
}

// --- docs (public product docs, curated for users) -------------------------
//
// Public PRODUCT docs under /docs, for people using this platform to access and
// download apps (e.g. Mokosh). This set is user-facing by design: internal
// developer runbooks (e2e, sqlx checksums, dev-sso, client-IP forwarding,
// Stripe test mode, the OCI verification runbook) live under the repo `docs/`
// and `docs/dev-docs/`, NOT here - do not surface them at /docs. The markdown
// is embedded from `bunyip-web/src/skin/docs/*.md`. Temporary home until the
// dedicated docs app matures (then repoint /docs there, or 301); this whole
// module retires with that cutover.

// SPEC-11.34.1: user-facing guides only
/// (slug, title, markdown) for each doc surfaced under /docs.
const DOCS: &[(&str, &str, &str)] = &[
    (
        "getting-started",
        "Getting Started",
        include_str!("docs/getting-started.md"),
    ),
    (
        "downloading-apps",
        "Downloading Apps",
        include_str!("docs/downloading-apps.md"),
    ),
    (
        "membership",
        "Membership & Access",
        include_str!("docs/membership.md"),
    ),
];

// SPEC-11.34.10
/// Minimal styling for the rendered markdown (bunyip-web has no Tailwind
/// typography plugin), scoped to `.docs-article`.
const DOCS_CSS: &str = "\
.docs-article{line-height:1.65;color:hsl(var(--foreground));}\
.docs-fill{background:hsl(var(--primary)/.15);color:hsl(var(--foreground));font-weight:600;padding:.05em .25em;border-radius:.2rem;}\
.docs-article h1,.docs-article h2,.docs-article h3{font-weight:600;line-height:1.25;margin:1.6em 0 .6em;}\
.docs-article h1{font-size:1.9rem;}.docs-article h2{font-size:1.45rem;}.docs-article h3{font-size:1.2rem;}\
.docs-article p,.docs-article ul,.docs-article ol{margin:.75em 0;}\
.docs-article ul,.docs-article ol{padding-left:1.5em;}.docs-article li{margin:.25em 0;}\
.docs-article a{color:hsl(var(--primary));text-decoration:underline;}\
.docs-article code{background:hsl(var(--muted));padding:.15em .35em;border-radius:.25rem;font-size:.9em;}\
.docs-article pre{background:hsl(var(--muted));padding:1em;border-radius:.5rem;overflow-x:auto;}\
.docs-article pre code{background:none;padding:0;}\
.docs-article table{border-collapse:collapse;margin:1em 0;display:block;overflow-x:auto;}\
.docs-article th,.docs-article td{border:1px solid hsl(var(--border));padding:.5em .75em;text-align:left;}\
.docs-article blockquote{border-left:3px solid hsl(var(--border));padding-left:1em;color:hsl(var(--muted-foreground));margin:1em 0;}\
";

// SPEC-11.34.2: raw HTML events dropped; output is spliced unescaped
fn render_markdown(md: &str) -> String {
    use pulldown_cmark::{html, Event, Options, Parser};
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_FOOTNOTES);
    opts.insert(Options::ENABLE_TASKLISTS);
    // Defense-in-depth: pulldown-cmark passes raw HTML in the
    // markdown through verbatim, and we splice the result with PreEscaped, so a
    // doc could otherwise inject live HTML into this public page. Drop the raw
    // Html / InlineHtml events; only markdown-derived HTML (which push_html
    // escapes correctly) is emitted. The embedded docs contain no raw HTML, so
    // this is lossless today.
    let events =
        Parser::new_ext(md, opts).filter(|ev| !matches!(ev, Event::Html(_) | Event::InlineHtml(_)));
    let mut out = String::new();
    html::push_html(&mut out, events);
    out
}

// SPEC-11.34.11
/// Toggle for the personalized docs view. `?raw=1` forces the generic
/// (placeholder) rendering even when signed in.
#[derive(Debug, Default, Deserialize)]
pub struct DocQuery {
    #[serde(default, deserialize_with = "deserialize_truthy")]
    raw: bool,
}

// Accept the truthy query-string spellings people and specs write
// (`?raw=1`, `?raw=true`, `?raw=yes`), not only serde_urlencoded's `true`/`false`.
// The spec cites `?raw=1`; the strict default would drop that request on the floor.
fn deserialize_truthy<'de, D>(d: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(d)?;
    Ok(matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    ))
}

// SPEC-11.34.11
/// The escaped placeholder token, as it appears in `render_markdown` output
/// once pulldown-cmark has HTML-escaped the fenced `<username>` literal.
const USERNAME_TOKEN: &str = "&lt;username&gt;";

// SPEC-11.34.11: username is escaped through maud before substitution
/// Replace the escaped `<username>` placeholder in already-rendered docs HTML
/// with the signed-in reader's own username (their account email, which is the
/// `docker login --username` value), highlighted. The email is HTML-escaped via
/// Maud before substitution so a crafted username cannot inject markup.
fn personalize_docs(html: &str, username: &str) -> String {
    let highlighted = maud::html! { span class="docs-fill" { (username) } }.into_string();
    html.replace(USERNAME_TOKEN, &highlighted)
}

// --- the docs section menu ------------------------------------------------
//
// The menu lists only sections that HAVE content: the embedded pages above, and
// the applications the API reports as carrying published documentation. The
// standup that asked for this named two more sections, "the front end" and "the
// server", which nothing in this repo has any user-facing content for; they are
// deliberately absent rather than shipped as dead entries. Writing them (or
// deciding against them) is a separate follow-up.

// SPEC-11.34.8
/// One entry of the section menu: link target, label, and whether it is the
/// page being read.
fn docs_menu_link(href: &str, label: &str, active: &str) -> Markup {
    let classes = if href == active {
        "block rounded-md px-3 py-2 text-sm font-medium bg-accent text-accent-foreground"
    } else {
        "block rounded-md px-3 py-2 text-sm text-muted-foreground hover:bg-accent hover:text-accent-foreground transition-colors"
    };
    html! { a class=(classes) href=(href) aria-current=[(href == active).then_some("page")] { (label) } }
}

// SPEC-11.34.7, SPEC-11.34.8: unreadable list is a named failure, not an empty menu
/// The left-hand section menu shared by every `/docs` surface.
///
/// Rendered above the article below `md` and beside it from `md` up, so it is
/// reachable on a phone: a menu that only exists in a desktop column is not a
/// menu for half the readers.
///
/// `documented` is `None` when the application list could not be read at all.
/// The application section is then a named failure, never an empty menu that
/// reads as "no application has documentation".
fn docs_menu(documented: Option<&[DocumentedApp]>, active: &str) -> Markup {
    html! {
        nav class="w-full shrink-0 md:w-56" aria-label="Documentation sections" {
            (docs_menu_link("/docs", "Docs home", active))
            p class="px-3 pb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground" { "Guides" }
            @for &(slug, title, _) in DOCS.iter() {
                (docs_menu_link(&format!("/docs/{slug}"), title, active))
            }
            @match documented {
                None => {
                    p class="mt-6 px-3 text-sm text-muted-foreground" { "Could not load application documentation." }
                }
                Some([]) => {}
                Some(list) => {
                    p class="mt-6 px-3 pb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground" { "Applications" }
                    @for a in list {
                        (docs_menu_link(&format!("/apps/{}/docs", a.slug), &app_docs_label(a), active))
                    }
                }
            }
        }
    }
}

// SPEC-11.34.5
/// An application's menu label: its display name, falling back to the slug when
/// the API answered without one (`display_name` defaults per the wire-compat rule).
fn app_docs_label(app: &DocumentedApp) -> String {
    if app.display_name.is_empty() {
        app.slug.clone()
    } else {
        app.display_name.clone()
    }
}

// SPEC-11.35.1
/// The name to show for an application's docs pages. The documented-app list is
/// consulted FIRST: the public catalog (`apps`) only carries hosted
/// applications, so an app whose docs are published but which is not hosted has
/// no entry there and used to be titled by its raw slug.
fn app_display_name(
    slug: &str,
    apps: &[Application],
    documented: Option<&[DocumentedApp]>,
) -> String {
    documented
        .unwrap_or_default()
        .iter()
        .find(|a| a.slug == slug && !a.display_name.is_empty())
        .map(|a| a.display_name.clone())
        .or_else(|| {
            apps.iter()
                .find(|a| a.slug == slug)
                .map(|a| a.display_name.clone())
        })
        .unwrap_or_else(|| slug.to_string())
}

// SPEC-11.34.6
/// Wrap a docs page body in the shared two-column shell.
fn docs_layout(documented: Option<&[DocumentedApp]>, active: &str, body: Markup) -> Markup {
    html! {
        div class="container py-12" {
            div class="flex flex-col gap-8 md:flex-row md:gap-12" {
                (docs_menu(documented, active))
                div class="min-w-0 max-w-4xl flex-1" { (body) }
            }
        }
    }
}

// SPEC-11.34.5: unreadable, empty and populated are three distinct states
/// The `/docs` hub body: the embedded pages, then the applications that publish
/// their own documentation.
///
/// Three states for the application list, in the named-failure order: an
/// unreadable list says so, an empty one omits the heading entirely (there is
/// nothing to announce and the failure has its own visible state), and a
/// populated one links each app's docs index.
fn docs_index_body(documented: Result<&[DocumentedApp], &ApiError>) -> Markup {
    html! {
        h1 class="text-4xl font-bold mb-4" { "Documentation" }
        p class="text-muted-foreground mb-8" { (docs_index_note(&crate::views::layout::brand_name())) }
        ul class="space-y-3" {
            @for &(slug, title, _) in DOCS.iter() {
                li {
                    a class="text-lg text-primary-text hover:underline" href=(format!("/docs/{slug}")) { (title) }
                }
            }
        }
        @match documented {
            Err(e) => {
                div class="mt-10" {
                    h2 class="text-2xl font-semibold mb-4" { "Application documentation" }
                    (error_box_for("Could not reach the API to load application documentation.", e))
                }
            }
            Ok([]) => {}
            Ok(list) => {
                div class="mt-10" {
                    h2 class="text-2xl font-semibold mb-4" { "Application documentation" }
                    ul class="space-y-3" {
                        @for a in list {
                            li {
                                a class="text-lg text-primary-text hover:underline" href=(format!("/apps/{}/docs", a.slug)) { (app_docs_label(a)) }
                            }
                        }
                    }
                }
            }
        }
    }
}

// SPEC-11.34.4
/// `GET /docs` - index of the embedded docs. Public, extended with
/// the application documentation section.
pub async fn docs_index(State(st): State<AppState>, headers: HeaderMap) -> Response {
    // `join!`, not `try_join!`: the hub still renders when the documented-app
    // list is the thing that failed.
    let ((c, pricing, app_links_allowed), documented) =
        tokio::join!(public_ctx(&st, &headers), st.documented_apps());
    let documented = documented.as_ref().map(|v| v.as_slice());
    let content = docs_layout(documented.ok(), "/docs", docs_index_body(documented));
    public_response(&st, &c, &pricing, app_links_allowed, "Docs", true, content)
}

// SPEC-11.34.9, SPEC-11.34.10, SPEC-11.34.11, SPEC-11.34.12
/// `GET /docs/{slug}` - render one embedded doc. Public.
pub async fn docs_page(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Query(q): Query<DocQuery>,
) -> Response {
    let ((c, pricing, app_links_allowed), documented) =
        tokio::join!(public_ctx(&st, &headers), st.documented_apps());
    let documented = documented.ok();
    let active = format!("/docs/{slug}");
    let Some(&(_, title, md)) = DOCS.iter().find(|&&(s, _, _)| s == slug.as_str()) else {
        let body = html! {
            h1 class="text-4xl font-bold mb-4" { "Document not found" }
            p class="text-muted-foreground" { "No such doc." }
            div class="mt-4" { (back_link("/docs", "Back to documentation")) }
        };
        let content = docs_layout(documented.as_deref().map(|v| &**v), &active, body);
        let mut resp = public_response(&st, &c, &pricing, app_links_allowed, "Docs", true, content);
        *resp.status_mut() = axum::http::StatusCode::NOT_FOUND;
        return resp;
    };
    let rendered = render_markdown(md);
    // Personalize only for a signed-in reader who has not opted into the raw
    // (generic) view, and only when the doc actually carries the placeholder.
    let username = c.user.as_ref().map(|u| u.email.as_str());
    let has_token = rendered.contains(USERNAME_TOKEN);
    let personalized = !q.raw && has_token && username.is_some();
    let body_html = if personalized {
        personalize_docs(&rendered, username.unwrap())
    } else {
        rendered
    };
    let body = html! {
        @if has_token && username.is_some() {
            @if personalized {
                p class="text-sm text-muted-foreground mb-6" {
                    (personalized_note(&crate::views::layout::brand_name()))
                    a class="text-primary-text hover:underline" href=(format!("/docs/{slug}?raw=1")) { "Show the generic version" }
                }
            } @else {
                p class="text-sm text-muted-foreground mb-6" {
                    "Showing the generic version. "
                    a class="text-primary-text hover:underline" href=(format!("/docs/{slug}")) { "Personalize with your username" }
                }
            }
        }
        article class="docs-article" { (PreEscaped(body_html)) }
    };
    let content = html! {
        style { (PreEscaped(DOCS_CSS)) }
        (docs_layout(documented.as_deref().map(|v| &**v), &active, body))
    };
    public_response(
        &st,
        &c,
        &pricing,
        app_links_allowed,
        &format!("{title} · Docs"),
        true,
        content,
    )
}

// SPEC-11.35.2, SPEC-11.35.3, SPEC-11.35.4
/// `GET /apps/{slug}/docs` - an application's public documentation index
/// Pages come from the API; an app with none shows an empty state.
pub async fn app_docs_index(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(slug): Path<String>,
) -> Response {
    // The section menu rides along, so the reader can move between
    // documentation sections without going back to the hub first.
    // the public application list is not in `public_ctx` any
    // more, but this page still needs it as the fallback for
    // `app_display_name` (an app with a hosted slug but no documentation
    // entry). Ride it beside the two `public_ctx` fetches so the miss
    // cost stays the slower of the three.
    let ((c, pricing, app_links_allowed), apps, documented) = tokio::join!(
        public_ctx(&st, &headers),
        st.public_applications(),
        st.documented_apps(),
    );
    let documented = documented.ok();
    let app_name = app_display_name(&slug, &apps, documented.as_deref().map(|v| &**v));
    // SPEC-11.35.4
    // The earlier version logged the failure because the reader could not see it.
    // The reader now sees it too, so an unreadable docs list no
    // longer reads as an app that has published nothing. Still not a 500: the
    // rest of the page is worth rendering.
    let docs_data = calls::app_docs(&st.api, &slug).await;
    let docs_error = docs_data.as_ref().err().cloned();
    let docs = docs_data.unwrap_or_else(|e| {
        tracing::error!(
            endpoint = "/v1/applications/{slug}/docs",
            slug = %slug,
            error = %e.message,
            code = %e.code,
            "docs index falling back to an empty list"
        );
        Vec::new()
    });
    let body = html! {
        h1 class="text-4xl font-bold mb-4" { (app_name) " documentation" }
        @if let Some(e) = &docs_error {
            (error_box_for("Could not reach the API to load documentation.", e))
        } @else if docs.is_empty() {
            (empty_state("file-text", "No documentation for this app yet.", None))
        } @else {
            ul class="space-y-3" {
                @for d in &docs {
                    li {
                        a class="text-lg text-primary-text hover:underline" href=(format!("/apps/{slug}/docs/{}", d.slug)) { (d.title) }
                    }
                }
            }
        }
    };
    let content = docs_layout(
        documented.as_deref().map(|v| &**v),
        &format!("/apps/{slug}/docs"),
        body,
    );
    public_response(
        &st,
        &c,
        &pricing,
        app_links_allowed,
        &format!("{app_name} docs"),
        true,
        content,
    )
}

// SPEC-11.35.2, SPEC-11.35.5, SPEC-11.35.6
/// `GET /apps/{slug}/docs/{doc_slug}` - render one app doc page. Public.
pub async fn app_docs_page(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((slug, doc_slug)): Path<(String, String)>,
) -> Response {
    // same rationale as `app_docs_index` - keep the fallback
    // for `app_display_name` by fetching the public applications list
    // beside the two `public_ctx` fetches.
    let ((c, pricing, app_links_allowed), apps, documented) = tokio::join!(
        public_ctx(&st, &headers),
        st.public_applications(),
        st.documented_apps(),
    );
    let documented = documented.ok();
    let app_name = app_display_name(&slug, &apps, documented.as_deref().map(|v| &**v));
    let doc = match calls::app_doc(&st.api, &slug, &doc_slug).await {
        Ok(d) => d,
        Err(e) => {
            // SPEC-11.35.6
            // A missing page and an unreachable API both render the
            // same 404 to the reader, so the cause is named in the log.
            tracing::warn!(
                endpoint = "/v1/applications/{slug}/docs/{doc_slug}",
                slug = %slug,
                doc_slug = %doc_slug,
                error = %e.message,
                code = %e.code,
                "rendering the docs not-found page"
            );
            let body = html! {
                h1 class="text-4xl font-bold mb-4" { "Document not found" }
                p class="text-muted-foreground" { "No such page." }
                div class="mt-4" {
                    (back_link(&format!("/apps/{slug}/docs"), &format!("Back to {app_name} docs")))
                }
            };
            let content = docs_layout(
                documented.as_deref().map(|v| &**v),
                &format!("/apps/{slug}/docs"),
                body,
            );
            let mut resp =
                public_response(&st, &c, &pricing, app_links_allowed, "Docs", true, content);
            *resp.status_mut() = axum::http::StatusCode::NOT_FOUND;
            return resp;
        }
    };
    let body = html! {
        div class="mb-6" {
            (back_link(&format!("/apps/{slug}/docs"), &format!("{app_name} documentation")))
        }
        article class="docs-article" { (PreEscaped(render_markdown(&doc.body))) }
    };
    let content = html! {
        style { (PreEscaped(DOCS_CSS)) }
        (docs_layout(documented.as_deref().map(|v| &**v), &format!("/apps/{slug}/docs"), body))
    };
    public_response(
        &st,
        &c,
        &pricing,
        app_links_allowed,
        &format!("{} · {app_name} docs", doc.title),
        true,
        content,
    )
}

#[cfg(test)]
mod docs_hub_tests {
    use super::{docs_index_body, docs_layout, docs_menu, DocumentedApp, DOCS};

    fn documented(slugs: &[(&str, &str)]) -> Vec<DocumentedApp> {
        slugs
            .iter()
            .map(|(slug, name)| DocumentedApp {
                slug: (*slug).into(),
                display_name: (*name).into(),
            })
            .collect()
    }

    /// AC: the hub lists the static pages AND every application that
    /// has published documentation.
    #[test]
    fn the_hub_lists_the_static_pages_and_every_documented_application() {
        let apps = documented(&[("mokosh", "Mokosh"), ("mokosh-apps", "Mokosh Apps")]);
        let html = docs_index_body(Ok(&apps)).into_string();

        for &(slug, title, _) in DOCS.iter() {
            // Maud escapes the title, so compare against what it emits.
            let label = title.replace('&', "&amp;");
            assert!(
                html.contains(&format!("href=\"/docs/{slug}\"")) && html.contains(&label),
                "the hub must still list the embedded page {slug}"
            );
        }
        assert!(html.contains("Application documentation"));
        assert!(html.contains("href=\"/apps/mokosh/docs\"") && html.contains("Mokosh"));
        assert!(html.contains("href=\"/apps/mokosh-apps/docs\""));
    }

    /// AC: with no application publishing documentation, the heading
    /// is omitted entirely rather than announcing an empty section.
    #[test]
    fn an_empty_application_list_omits_the_heading() {
        let html = docs_index_body(Ok(&[])).into_string();
        assert!(!html.contains("Application documentation"));
        assert!(!html.contains("/apps/"));
        // The static half is unaffected: an app catalog with no docs never
        // costs the reader the guides.
        assert!(html.contains("href=\"/docs/getting-started\""));
    }

    /// An unreadable list is a NAMED failure. It must
    /// not render as "no application has documentation", which is what an
    /// `unwrap_or_default()` here would have said.
    #[test]
    fn an_unreadable_application_list_says_so_instead_of_reading_as_empty() {
        let err = crate::api::ApiError {
            status: 500,
            code: "INTERNAL_ERROR".into(),
            message: "boom".into(),
            retry_after: None,
            request_id: Some("req_abc123".into()),
            bucket: None,
        };
        let html = docs_index_body(Err(&err)).into_string();
        assert!(html.contains("Could not reach the API to load application documentation."));
        assert!(!html.contains("href=\"/apps/"), "no dead application links");
        assert!(html.contains("href=\"/docs/getting-started\""));
    }

    /// AC: every section the menu lists has content. The menu is
    /// built from the embedded pages (each an `include_str!` of a real file) and
    /// from applications the API reports as HAVING published pages, so there is
    /// no third source a dead entry could come from.
    #[test]
    fn every_section_the_menu_lists_has_content() {
        let apps = documented(&[("mokosh", "Mokosh")]);
        let menu = docs_menu(Some(&apps), "/docs/getting-started").into_string();

        let mut allowed: Vec<String> = DOCS
            .iter()
            .map(|&(slug, _, _)| format!("/docs/{slug}"))
            .collect();
        allowed.push("/docs".to_string());
        allowed.push("/apps/mokosh/docs".to_string());

        for link in menu.split("href=\"").skip(1) {
            let href = link.split('"').next().expect("href is quoted");
            assert!(
                allowed.iter().any(|a| a == href),
                "the section menu links {href}, which is not a section with content"
            );
        }
        for &(_, _, body) in DOCS.iter() {
            assert!(
                !body.trim().is_empty(),
                "an embedded page must have content"
            );
        }
        assert!(menu.contains("/apps/mokosh/docs"));
    }

    /// With the application list unreadable, the menu names the
    /// failure and lists no application, but every guide stays reachable.
    #[test]
    fn the_menu_degrades_to_the_guides_when_the_application_list_fails() {
        let menu = docs_menu(None, "/docs").into_string();
        assert!(menu.contains("Could not load application documentation."));
        assert!(!menu.contains("/apps/"));
        for &(slug, _, _) in DOCS.iter() {
            assert!(menu.contains(&format!("/docs/{slug}")));
        }
    }

    /// The `/docs` hub highlights its own "Docs home" entry in
    /// its section menu, and that entry stays unhighlighted on every other
    /// docs surface.
    #[test]
    fn the_hub_entry_is_highlighted_only_on_the_hub() {
        let hub_menu = docs_menu(Some(&[]), "/docs").into_string();
        assert!(hub_menu.contains("href=\"/docs\""));
        let hub_entry = hub_menu
            .split("<a ")
            .find(|a| a.contains("href=\"/docs\""))
            .expect("the hub entry is rendered");
        assert!(
            hub_entry.contains("bg-accent text-accent-foreground"),
            "the hub entry is active"
        );

        let guide_menu = docs_menu(Some(&[]), "/docs/getting-started").into_string();
        let hub_entry = guide_menu
            .split("<a ")
            .find(|a| a.contains("href=\"/docs\""))
            .expect("the hub entry is rendered");
        assert!(
            !hub_entry.contains("bg-accent text-accent-foreground"),
            "the hub entry must not be highlighted while reading a guide"
        );
    }

    /// A nonexistent `/docs/{slug}` still renders the shared
    /// two-column layout with its section menu, not a bare not-found div.
    #[test]
    fn a_docs_not_found_body_still_carries_the_section_menu() {
        let body = maud::html! { h1 { "Document not found" } };
        let wrapped = docs_layout(Some(&[]), "/docs/some-missing-slug", body).into_string();
        assert!(wrapped.contains("Documentation sections"));
        for &(slug, _, _) in DOCS.iter() {
            assert!(wrapped.contains(&format!("/docs/{slug}")));
        }
    }

    /// AC: no embedded doc hardcodes a site-root-relative path. A
    /// `/docs/...` link is correct only while the docs live under this origin's
    /// `/docs` prefix; a relative one survives the move to a docs subdomain.
    #[test]
    fn no_embedded_doc_hardcodes_an_absolute_path() {
        for &(slug, _, body) in DOCS.iter() {
            assert!(
                !body.contains("](/"),
                "{slug} links an absolute path; use a relative link so it survives a move to a docs subdomain"
            );
        }
    }
}

#[cfg(test)]
mod doc_query_tests {
    use super::deserialize_truthy;
    use serde::de::value::{Error, StrDeserializer};
    use serde::de::IntoDeserializer;

    fn parse(value: &str) -> bool {
        let d: StrDeserializer<'_, Error> = value.into_deserializer();
        deserialize_truthy(d).expect("deserializer never errors on a string")
    }

    #[test]
    fn raw_1_toggles_generic() {
        assert!(parse("1"));
    }

    #[test]
    fn raw_true_and_friends_also_work() {
        assert!(parse("true"));
        assert!(parse("yes"));
        assert!(parse("on"));
        assert!(parse("TRUE"));
        assert!(parse(" 1 "));
    }

    #[test]
    fn falsy_or_unexpected_keeps_personalized() {
        assert!(!parse("0"));
        assert!(!parse("false"));
        assert!(!parse(""));
        assert!(!parse("unexpected"));
    }
}

#[cfg(test)]
mod feedback_tests {
    use super::{
        feedback_form, feedback_thanks, read_feedback_multipart, sanitize_page_path, FeedbackDraft,
        FeedbackInput,
    };
    use crate::api::types::{MembershipStatus, MembershipTier, User, UserRole};
    use axum::body::Body;
    use axum::extract::{FromRequest, Multipart};
    use axum::http::Request;

    const BOUNDARY: &str = "bunyip370boundary";

    /// Build a multipart body the way the browser posts the feedback form.
    fn multipart_body(fields: &[(&str, &str)]) -> String {
        let mut out = String::new();
        for (name, value) in fields {
            out.push_str(&format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            ));
        }
        out.push_str(&format!("--{BOUNDARY}--\r\n"));
        out
    }

    async fn parse(fields: &[(&str, &str)]) -> super::FeedbackInput {
        let req = Request::builder()
            .method("POST")
            .uri("/feedback")
            .header(
                "content-type",
                format!("multipart/form-data; boundary={BOUNDARY}"),
            )
            .body(Body::from(multipart_body(fields)))
            .expect("request builds");
        let mut multipart = Multipart::from_request(req, &())
            .await
            .expect("multipart extractor");
        read_feedback_multipart(&mut multipart)
            .await
            .expect("form parses")
    }

    /// Feedback opened from an admin screen submits through the
    /// same `/feedback` form and carries the admin path it came from, so an
    /// admin-originated report is captured through the existing path with its
    /// context intact.
    #[tokio::test]
    async fn admin_panel_submission_goes_through_the_existing_feedback_path() {
        let input = parse(&[
            ("name", "Ada"),
            ("email", "ada@example.com"),
            ("subject", "Users table"),
            ("message", "The tier filter drops the search term."),
            ("tags", "Bug"),
            ("page_path", "/admin/users"),
            ("website", ""),
        ])
        .await;

        assert_eq!(input.page_path, "/admin/users");
        assert_eq!(input.message, "The tier filter drops the search term.");
        assert_eq!(input.tags, vec!["Bug".to_string()]);
        assert_eq!(input.email, "ada@example.com");
    }

    /// The launcher's `?from=` value for an admin screen survives sanitization
    /// and round-trips into the hidden `page_path` input the POST reads back.
    #[test]
    fn admin_paths_round_trip_through_the_form() {
        for path in ["/admin", "/admin/users", "/admin/feedback?from=spam"] {
            let sanitized = sanitize_page_path(path).expect("admin path is accepted");
            assert_eq!(sanitized, path);
            let html = feedback_form(None, None, Some(&sanitized), &FeedbackDraft::default())
                .into_string();
            assert!(
                html.contains(&format!(r#"name="page_path" value="{path}""#)),
                "the hidden page_path input carries {path}"
            );
            assert!(
                html.contains(r#"action="/feedback""#),
                "the admin-originated form posts to the existing endpoint"
            );
        }
    }

    /// Minimal `User` for prefill tests; only the name / email fields matter.
    fn user(first: Option<&str>, last: Option<&str>, email: &str) -> User {
        User {
            id: "u1".into(),
            email: email.into(),
            role: UserRole::Subscriber,
            email_verified: false,
            two_factor_enabled: false,
            membership_status: MembershipStatus::None,
            price_locked: false,
            locked_price_amount: None,
            created_at: String::new(),
            membership_tier: MembershipTier::Free,
            trial_ends_at: None,
            lifetime_member: false,
            first_name: first.map(str::to_string),
            last_name: last.map(str::to_string),
            phone: None,
            avatar_updated_at: None,
            is_super_admin: false,
        }
    }

    /// A signed-in visitor gets Name (first + last) and Email
    /// pre-filled; an anonymous visitor gets empty fields.
    #[test]
    fn prefill_from_signed_in_user() {
        let d = FeedbackDraft::from_user(Some(&user(Some("Ada"), Some("Lovelace"), "ada@x.io")));
        assert_eq!(d.name, "Ada Lovelace");
        assert_eq!(d.email, "ada@x.io");

        let html = feedback_form(None, None, None, &d).into_string();
        assert!(html.contains(
            r#"id="name" name="name" maxlength="100" placeholder="Optional" value="Ada Lovelace""#
        ));
        assert!(html.contains(r#"value="ada@x.io""#));

        // Only one name half present -> no stray whitespace.
        let one = FeedbackDraft::from_user(Some(&user(Some("Ada"), None, "ada@x.io")));
        assert_eq!(one.name, "Ada");

        // Anonymous -> nothing pre-filled.
        let anon = FeedbackDraft::from_user(None);
        assert!(anon.name.is_empty() && anon.email.is_empty());
    }

    /// A validation error redraw carries the visitor's own input
    /// back into the form (fields and selected tags) instead of wiping it.
    #[test]
    fn draft_round_trips_on_error_redraw() {
        let input = FeedbackInput {
            name: "Grace".into(),
            email: "grace@x.io".into(),
            subject: "Slow page".into(),
            message: "The list takes ages to load.".into(),
            tags: vec!["Bug".into(), "Flow".into()],
            page_path: super::FEEDBACK_DEFAULT_PATH.into(),
            website: String::new(),
            attachments: Vec::new(),
        };
        let html = feedback_form(
            Some(("message", "Please enter a message.")),
            None,
            None,
            &FeedbackDraft::from_input(&input),
        )
        .into_string();
        assert!(html.contains(r#"value="Grace""#), "name is preserved");
        assert!(html.contains(r#"value="grace@x.io""#), "email is preserved");
        assert!(
            html.contains(r#"value="Slow page""#),
            "subject is preserved"
        );
        assert!(
            html.contains("The list takes ages to load."),
            "message is preserved"
        );
        // The chosen tags come back checked; an unchosen one does not.
        assert!(
            html.contains(r#"value="Bug" checked"#),
            "the Bug tag stays selected"
        );
        assert!(
            html.contains(r#"value="Flow" checked"#),
            "the Flow tag stays selected"
        );
        assert!(
            html.contains(r#"value="Idea" class="sr-only""#),
            "an unchosen tag is not checked"
        );
        assert!(html.contains("Please enter a message."), "the error shows");
    }

    /// A field validation error renders in that field's own inline
    /// slot (not a top banner), the input is marked `aria-invalid="true"` and
    /// points at the slot via `aria-describedby`, and the other fields' slots
    /// stay hidden and valid.
    #[test]
    fn field_error_renders_inline_under_its_field() {
        let html = feedback_form(
            Some(("email", "Email domain must contain a dot")),
            None,
            None,
            &FeedbackDraft::default(),
        )
        .into_string();
        // The email input is marked invalid and wired to its slot.
        assert!(
            html.contains(r#"aria-describedby="email-error" aria-invalid="true""#),
            "the email input is marked invalid and described by its slot"
        );
        // The message lands in the email slot, visible (not hidden).
        assert!(
            html.contains(r#"id="email-error" data-field-error="email" role="alert" class="mt-1 text-sm text-destructive-text">Email domain must contain a dot"#),
            "the message renders inside the email slot"
        );
        // A sibling field is neither invalid nor showing a message.
        assert!(
            html.contains(r#"aria-describedby="message-error" aria-invalid="false""#),
            "the message field is not marked invalid"
        );
        assert!(
            html.contains(r#"data-field-error="message" role="alert" class="mt-1 text-sm text-destructive-text hidden""#),
            "the message slot stays hidden"
        );
    }

    /// A non-field error (multipart read / API failure) stays a
    /// top-of-form banner, and no field is marked invalid.
    #[test]
    fn form_error_stays_a_banner() {
        let html = feedback_form(
            None,
            Some("Could not read form: boom"),
            None,
            &FeedbackDraft::default(),
        )
        .into_string();
        assert!(
            html.contains("Could not read form: boom"),
            "the banner shows"
        );
        assert!(
            !html.contains(r#"aria-invalid="true""#),
            "no field is marked invalid for a form-level error"
        );
    }

    /// The success state replaces the form with a thank-you panel
    /// (no `<form>`), and offers a way to send more.
    #[test]
    fn thanks_state_replaces_the_form() {
        let html = feedback_thanks(None).into_string();
        assert!(!html.contains("<form"), "the form is gone on success");
        assert!(html.contains("Thanks. We read everything."));
        assert!(
            html.contains(r#"href="/feedback""#),
            "there is a send-more link"
        );
    }
}

#[cfg(test)]
mod pricing_tests {
    use super::{card_value_line, pricing_content, scarcity_line, trial_phrase, PERSONAL};
    use crate::api::types::{MembershipTier, PricingResponse, PricingTier};

    fn standard(amount: i64, trial_days: i64) -> PricingResponse {
        PricingResponse {
            enabled: true,
            trial_days,
            tiers: vec![PricingTier {
                tier: MembershipTier::Standard,
                amount,
                currency: "usd".into(),
                interval: Some("month".into()),
                trial_days,
                available: true,
                slots_remaining: None,
            }],
        }
    }

    /// The advertised amount is whatever the mapped Stripe price
    /// says, so changing the mapping changes the page with no redeploy.
    #[test]
    fn amount_comes_from_the_resolved_stripe_price() {
        let html = pricing_content(&standard(300, 30), true, false).into_string();
        assert!(html.contains("$3.00"), "amount rendered from the price");
        assert!(!html.contains("$15"), "the hardcoded Business card is gone");

        let html = pricing_content(&standard(1250, 30), true, false).into_string();
        assert!(
            html.contains("$12.50"),
            "a different mapped price renders a different amount"
        );
    }

    /// A tier mapped to a yearly Stripe price renders "/year", not
    /// the previously hardcoded "/month" - an order-of-magnitude misstatement
    /// of the actual cost.
    #[test]
    fn a_yearly_priced_tier_states_its_real_period() {
        let yearly = PricingResponse {
            enabled: true,
            trial_days: 30,
            tiers: vec![PricingTier {
                tier: MembershipTier::Standard,
                amount: 9_900,
                currency: "usd".into(),
                interval: Some("year".into()),
                trial_days: 30,
                available: true,
                slots_remaining: None,
            }],
        };
        let html = pricing_content(&yearly, true, false).into_string();
        assert!(html.contains("$99.00"), "{html}");
        assert!(html.contains("/year"), "{html}");
        assert!(!html.contains("/month"), "{html}");
    }

    /// Every tier the API publishes gets its own card. The page
    /// used to be able to show only Standard, because that was the only tier
    /// the API would ever resolve.
    #[test]
    fn every_published_tier_gets_a_card() {
        let tier = |t: MembershipTier, amount: i64| PricingTier {
            tier: t,
            amount,
            currency: "usd".into(),
            interval: Some("month".into()),
            trial_days: 30,
            available: true,
            slots_remaining: None,
        };
        let payload = PricingResponse {
            enabled: true,
            trial_days: 30,
            tiers: vec![
                tier(MembershipTier::Lifetime, 0),
                tier(MembershipTier::EarlyAdopter, 200),
                tier(MembershipTier::Standard, 300),
            ],
        };
        let html = pricing_content(&payload, true, false).into_string();
        for name in ["Lifetime", "Early Adopter", "Standard"] {
            assert!(html.contains(name), "{name} card rendered");
        }
        for amount in ["$0.00", "$2.00", "$3.00"] {
            assert!(html.contains(amount), "{amount} rendered");
        }
        assert!(
            html.contains("md:grid-cols-3"),
            "three cards get a three-column grid, not a wrapped two-column one"
        );
    }

    /// Each card advertises its OWN trial length, and the subhead no
    /// longer prints one tier's number as if it were global.
    #[test]
    fn each_card_shows_its_own_trial_and_the_subhead_is_generic() {
        let html = pricing_content(&standard(300, 75), true, false).into_string();
        assert!(
            html.contains("Free 75-day trial"),
            "the card states this tier's own trial length"
        );
        assert!(
            !html.contains("Start free for 75 days"),
            "the subhead no longer advertises a single tier's trial as global"
        );
        assert!(
            html.contains("No credit card required"),
            "the subhead keeps the honest, tier-agnostic promise"
        );
        let html = pricing_content(&standard(300, 7), true, false).into_string();
        assert!(
            html.contains("Free 7-day trial"),
            "a different trial length renders"
        );
        // The homepage helper is unchanged and still used there.
        assert_eq!(trial_phrase(0), "free");
    }

    /// Lifetime is a price-locked membership, not a trial. Its card
    /// never says "trial"; a paid tier states its own; a paid tier with no trial
    /// falls back to the price-lock line.
    #[test]
    fn card_value_line_is_per_tier_and_lifetime_has_no_trial() {
        assert_eq!(
            card_value_line(true, 0),
            "Price locked for life when you join"
        );
        assert!(
            !card_value_line(true, 0).contains("trial"),
            "Lifetime never advertises a trial"
        );
        assert_eq!(
            card_value_line(false, 90),
            "Free 90-day trial, then price locked for life"
        );
        assert_eq!(
            card_value_line(false, 0),
            "Price locked for life when you join",
            "a paid tier with no trial does not invent one"
        );
    }

    /// A sold-out limited tier renders a disabled Sold out CTA, not a
    /// sign-up link; an available tier with slots left shows an honest count.
    #[test]
    fn sold_out_and_scarcity_render_from_availability() {
        assert_eq!(scarcity_line(None, true), "", "unlimited shows no count");
        assert_eq!(scarcity_line(Some(0), false), "", "sold out shows no count");
        assert_eq!(scarcity_line(Some(1), true), "Only 1 spot left");
        assert_eq!(scarcity_line(Some(3), true), "Only 3 spots left");

        let mut sold_out = standard(300, 30);
        sold_out.tiers[0].available = false;
        sold_out.tiers[0].slots_remaining = Some(0);
        let html = pricing_content(&sold_out, true, false).into_string();
        assert!(
            html.contains("Sold out"),
            "a sold-out tier shows a Sold out CTA"
        );
        assert!(
            !html.contains(r#"href="/register""#),
            "a sold-out tier offers no sign-up link"
        );

        let mut scarce = standard(300, 30);
        scarce.tiers[0].slots_remaining = Some(2);
        let html = pricing_content(&scarce, true, false).into_string();
        assert!(
            html.contains("Only 2 spots left"),
            "an available tier shows its remaining count"
        );
    }

    /// A pricing page that renders is a page with something to show: exactly
    /// the condition `published()` gates the route and every link on.
    #[test]
    fn unpublished_payloads_are_never_publishable() {
        let mut off = standard(300, 30);
        off.enabled = false;
        assert!(!off.published(), "switch off is not publishable");

        let mut empty = standard(300, 30);
        empty.tiers.clear();
        assert!(
            !empty.published(),
            "enabled with no resolvable price is not publishable"
        );
        assert!(standard(300, 30).published());
        assert!(!PricingResponse::default().published());
    }

    /// The page must not advertise organizations.
    #[test]
    fn no_org_claims_in_the_rendered_page() {
        // Whole words, not substrings: class names and product names contain
        // "org" as a fragment.
        const BANNED_WORDS: &[&str] = &[
            "org",
            "orgs",
            "organisation",
            "organisations",
            "organization",
            "organizations",
            "teammate",
            "teammates",
        ];
        let html = pricing_content(&standard(300, 30), true, false)
            .into_string()
            .to_lowercase();
        for word in html.split(|c: char| !c.is_ascii_alphanumeric()) {
            assert!(
                !BANNED_WORDS.contains(&word),
                "the pricing page must not advertise {word:?}: it does not exist"
            );
        }
        assert!(
            !PERSONAL.iter().any(|f| f.to_lowercase().contains("org")),
            "feature bullets carry no org claim"
        );
    }
}

#[cfg(test)]
mod docs_tests {
    use super::{personalize_docs, render_markdown, DOCS, USERNAME_TOKEN};
    use std::collections::HashSet;

    #[test]
    fn docs_registry_is_sound() {
        assert!(!DOCS.is_empty());
        let mut seen = HashSet::new();
        for (slug, title, md) in DOCS {
            assert!(seen.insert(*slug), "duplicate doc slug: {slug}");
            assert!(!slug.is_empty() && !title.is_empty());
            assert!(md.len() > 20, "embedded doc {slug} looks empty");
        }
    }

    #[test]
    fn render_markdown_emits_html() {
        let html = render_markdown("# Title\n\nSome **bold** text.\n");
        assert!(html.contains("<h1>"), "heading not rendered");
        assert!(html.contains("<strong>bold</strong>"), "bold not rendered");
    }

    #[test]
    fn render_markdown_strips_raw_html() {
        // Block-level and inline raw HTML must be dropped, not emitted live.
        let html = render_markdown(
            "<script>alert(1)</script>\n\nHi <img src=x onerror=alert(1)> there.\n",
        );
        assert!(!html.contains("<script>"), "block raw HTML leaked");
        assert!(!html.contains("<img"), "inline raw HTML leaked");
        assert!(html.contains("Hi"), "surrounding text should survive");
    }

    #[test]
    fn downloading_apps_carries_username_placeholder() {
        // The personalization target: the rendered image-pull doc must contain
        // the escaped `<username>` token, or the substitution silently no-ops.
        let (_, _, md) = DOCS
            .iter()
            .find(|&&(s, _, _)| s == "downloading-apps")
            .expect("downloading-apps doc present");
        let html = render_markdown(md);
        assert!(
            html.contains(USERNAME_TOKEN),
            "rendered doc must contain the escaped <username> placeholder"
        );
    }

    #[test]
    fn personalize_docs_substitutes_and_highlights() {
        let html =
            render_markdown("```\ndocker login registry.example --username <username>\n```\n");
        assert!(html.contains(USERNAME_TOKEN));
        let out = personalize_docs(&html, "member@example.com");
        assert!(!out.contains(USERNAME_TOKEN), "placeholder should be gone");
        assert!(
            out.contains("<span class=\"docs-fill\">member@example.com</span>"),
            "username should be highlighted"
        );
    }

    #[test]
    fn personalize_docs_escapes_crafted_username() {
        // A crafted username must not inject markup into the public page.
        let html = render_markdown("```\ndocker login r --username <username>\n```\n");
        let out = personalize_docs(&html, "<script>alert(1)</script>");
        assert!(!out.contains("<script>"), "raw script tag injected");
        assert!(
            out.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
            "crafted username should be HTML-escaped"
        );
    }
}
