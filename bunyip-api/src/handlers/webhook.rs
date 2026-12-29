//! Webhook handlers
//!
//! This module contains HTTP handlers for external webhooks (Stripe, etc.)

use actix_web::{web, HttpRequest, HttpResponse};
use chrono::{Duration, Utc};
use sqlx::PgPool;
use std::sync::Arc;

use crate::config::TierConfig;
use crate::errors::AppError;
use crate::models::entitlement::entitlement_source;
use crate::models::{AuditAction, AuditSeverity, CreateAuditLog, MembershipStatus, MembershipTier};
use crate::repositories::{AuditLogRepository, EntitlementRepository, UserRepository};
use crate::services::{stripe_err, EmailService, StripeService};

/// Re-sync a user's Stripe-sourced product entitlements to match the prices on
/// their current subscription. Revokes every prior Stripe-sourced
/// grant first, then grants the products mapped to the subscription's current
/// prices, so removing a product from a plan (downgrade) also removes access.
/// Admin-granted entitlements (source 'admin') are never touched.
///
/// Errors are PROPAGATED (not swallowed): the caller returns them from the
/// webhook so Stripe retries the delivery. Because the whole operation is
/// revoke-all-then-grant-current, a retry is idempotent and converges, so a
/// transient mid-sync failure self-heals on the next delivery rather than
/// silently leaving a paying member under-granted.
// SPEC-10.31.16, SPEC-10.31.17: revoke-all-then-grant converges on retry
async fn sync_stripe_entitlements(
    pool: &PgPool,
    user_id: uuid::Uuid,
    subscription: &serde_json::Value,
) -> Result<(), AppError> {
    // Collect every price id across all subscription items.
    let price_ids: Vec<String> = subscription["items"]["data"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|i| i["price"]["id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    // Resolve the full target product set first, so the revoke+grant window is
    // as small as possible.
    let mut target_app_ids: Vec<uuid::Uuid> = Vec::new();
    for price_id in &price_ids {
        target_app_ids.extend(EntitlementRepository::applications_for_price(pool, price_id).await?);
    }
    target_app_ids.sort();
    target_app_ids.dedup();

    EntitlementRepository::revoke_all_for_user_by_source(pool, user_id, entitlement_source::STRIPE)
        .await?;
    for app_id in target_app_ids {
        EntitlementRepository::grant(pool, user_id, app_id, None, entitlement_source::STRIPE)
            .await?;
    }
    Ok(())
}

/// Revoke all of a user's Stripe-sourced entitlements (subscription canceled /
/// deleted or moved to a non-active status). Admin grants are preserved. Errors
/// propagate so Stripe retries.
// SPEC-10.31.16: admin grants are preserved
async fn revoke_stripe_entitlements(pool: &PgPool, user_id: uuid::Uuid) -> Result<(), AppError> {
    EntitlementRepository::revoke_all_for_user_by_source(pool, user_id, entitlement_source::STRIPE)
        .await?;
    Ok(())
}

/// Outcome of trying to claim a Stripe webhook event for processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventClaim {
    /// This delivery won the claim and must run the handler.
    Owned,
    /// A prior delivery already ran the handler to completion; skip it.
    AlreadyDone,
    /// Another delivery currently holds a fresh `processing` claim; let Stripe
    /// retry later rather than run the handler a second time concurrently.
    InFlight,
}

/// Pure decision for the idempotency fence: map the claim-insert
/// outcome and the current persisted status onto an [`EventClaim`].
///
/// This is the regression-critical invariant the original fence got wrong:
/// ONLY a row that is already `done` may short-circuit a redelivery. Anything
/// else - a winning claim, a stale/in-flight `processing` row, or a row that a
/// failed handler released between the upsert and the status read - must NOT be
/// treated as already processed, so Stripe's retry re-runs the handler instead
/// of being swallowed with a bare `200`. Factored out of `claim_webhook_event`
/// so it can be unit-tested without a live database (CI runs `--lib` tests with
/// no Postgres).
// SPEC-10.31.4: only a done row may short-circuit a redelivery
fn classify_claim(won_claim: bool, existing_status: Option<&str>) -> EventClaim {
    if won_claim {
        return EventClaim::Owned;
    }
    match existing_status {
        // Finished by a prior delivery: safe to skip.
        Some("done") => EventClaim::AlreadyDone,
        // Fresh `processing` claim held by another delivery, a row released by a
        // concurrent failure, or any non-terminal status: ask Stripe to retry
        // rather than declare the event processed. Never swallow the retry.
        _ => EventClaim::InFlight,
    }
}

/// Atomically claim a Stripe webhook event for processing.
///
/// Inserts the event as `processing`, or reclaims an existing row only when it
/// is not `done` and its claim has gone stale (the previous owner presumably
/// crashed before releasing it). A `RETURNING` row means this delivery won the
/// claim; an empty result means the row exists and is either `done` or a fresh
/// in-flight claim, which a follow-up status read disambiguates.
///
/// This replaces the old insert-then-process fence, which marked an event
/// processed up front and so silently dropped the side effect whenever the
/// handler failed (Stripe's retry saw the row and returned 200 without re-running).
// SPEC-10.31.3: 15-minute lease on a stale claim
async fn claim_webhook_event(
    pool: &PgPool,
    event_id: &str,
    event_type: &str,
) -> Result<EventClaim, AppError> {
    let claimed: Option<(String,)> = sqlx::query_as(
        r#"
        INSERT INTO stripe_webhook_events (event_id, event_type, status, received_at)
        VALUES ($1, $2, 'processing', NOW())
        ON CONFLICT (event_id) DO UPDATE
            SET status = 'processing',
                received_at = NOW(),
                event_type = EXCLUDED.event_type
            WHERE stripe_webhook_events.status <> 'done'
              AND stripe_webhook_events.received_at < NOW() - INTERVAL '15 minutes'
        RETURNING event_id
        "#,
    )
    .bind(event_id)
    .bind(event_type)
    .fetch_optional(pool)
    .await
    .map_err(|e| AppError::internal(format!("DB error claiming webhook event: {e}")))?;

    if claimed.is_some() {
        return Ok(EventClaim::Owned);
    }

    // No claim won: the row exists and the upsert's WHERE excluded it. Read the
    // status to tell "already finished" apart from "another delivery in flight".
    let existing: Option<(String,)> =
        sqlx::query_as("SELECT status FROM stripe_webhook_events WHERE event_id = $1")
            .bind(event_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| AppError::internal(format!("DB error reading webhook event: {e}")))?;

    Ok(classify_claim(
        false,
        existing.as_ref().map(|(status,)| status.as_str()),
    ))
}

/// Promote a claimed webhook event to `done` after its handler succeeded
/// (the idempotency fence). Only now is the event safe to treat as already processed.
// SPEC-10.31.5: done only after the handler succeeded
async fn finalize_webhook_event(pool: &PgPool, event_id: &str) -> Result<(), AppError> {
    sqlx::query("UPDATE stripe_webhook_events SET status = 'done' WHERE event_id = $1")
        .bind(event_id)
        .execute(pool)
        .await
        .map_err(|e| AppError::internal(format!("DB error finalizing webhook event: {e}")))?;
    Ok(())
}

/// Release a claimed webhook event after its handler FAILED so Stripe's retry
/// reprocesses it. Best-effort: if the delete itself fails, the
/// lease in `claim_webhook_event` still lets a later delivery reclaim the row.
// SPEC-10.31.5: failed handler releases the claim
async fn release_webhook_event(pool: &PgPool, event_id: &str) {
    if let Err(e) = sqlx::query(
        "DELETE FROM stripe_webhook_events WHERE event_id = $1 AND status = 'processing'",
    )
    .bind(event_id)
    .execute(pool)
    .await
    {
        tracing::error!(error = %e, event_id = %event_id, "Failed to release webhook event claim; lease will reclaim it");
    }
}

/// POST /v1/webhooks/stripe
/// Handle Stripe webhook events
// SPEC-10.31.1, SPEC-10.31.2, SPEC-10.31.4, SPEC-10.31.5, SPEC-10.31.6, SPEC-10.31.7: fails closed without a secret
pub async fn stripe_webhook(
    req: HttpRequest,
    body: web::Bytes,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
    email: web::Data<Arc<EmailService>>,
    tier_config: web::Data<Arc<std::sync::RwLock<TierConfig>>>,
) -> Result<HttpResponse, AppError> {
    // Fail closed when no real webhook secret is configured.
    // An unconfigured deployment carries the public `whsec_placeholder`
    // literal; verifying a signature against that known constant would accept
    // forged events (membership activation, entitlement grants, tier upgrades).
    // Reject before verifying so an instance brought up without the secret
    // never trusts an event.
    if !stripe.webhook_secret_configured() {
        tracing::error!(
            "Rejecting Stripe webhook: no webhook signing secret configured (unset or \
             placeholder). Save a real webhook signing secret on the admin Stripe page to \
             enable webhooks."
        );
        return Err(AppError::internal("Stripe webhook secret not configured"));
    }

    // Get signature header
    let signature = req
        .headers()
        .get("Stripe-Signature")
        .and_then(|h| h.to_str().ok())
        .ok_or(AppError::Unauthorized)?;

    // Verify webhook signature
    stripe
        .verify_webhook_signature(&body, signature)
        .map_err(stripe_err)?;

    // Parse the event
    let payload = String::from_utf8(body.to_vec())
        .map_err(|_| AppError::validation("body", "Invalid UTF-8"))?;

    let event: serde_json::Value =
        serde_json::from_str(&payload).map_err(|_| AppError::validation("body", "Invalid JSON"))?;

    let event_type = event["type"]
        .as_str()
        .ok_or(AppError::validation("type", "Missing event type"))?;

    // Idempotency on event.id. Stripe delivers
    // at-least-once, so without a fence every retry re-fires emails, audit-log
    // rows, and entitlement syncs. CLAIM the event before running the handler
    // and only mark it `done` AFTER the handler succeeds (see the match at the
    // end). A failed handler RELEASES the claim so the retry reprocesses,
    // instead of the original fence's behaviour of recording the event up front
    // and swallowing the side effect on any handler error.
    let event_id = event["id"]
        .as_str()
        .ok_or(AppError::validation("id", "Missing event id"))?;
    // Runtime sqlx (the rest of bunyip-api uses runtime queries; the
    // compile-time `sqlx::query!` macro lives in bunyip-oidc per
    // `.sqlx/` offline cache convention).
    match claim_webhook_event(pool.get_ref(), event_id, event_type).await? {
        EventClaim::Owned => {}
        EventClaim::AlreadyDone => {
            tracing::debug!(
                event_id = %event_id,
                event_type = %event_type,
                "Stripe event already processed; skipping handlers"
            );
            return Ok(HttpResponse::Ok().finish());
        }
        EventClaim::InFlight => {
            tracing::warn!(
                event_id = %event_id,
                event_type = %event_type,
                "Stripe event is being processed by a concurrent delivery; asking Stripe to retry"
            );
            // Non-2xx so Stripe retries after backoff rather than treating the
            // event as delivered while the other claim might still fail.
            return Ok(HttpResponse::Conflict().finish());
        }
    }

    tracing::info!(event_type = %event_type, event_id = %event_id, "Processing Stripe webhook");

    // RwLock::read() returns Err only when the lock is poisoned (a writer
    // panicked while holding it). Poisoning is just a marker: the inner
    // data is structurally intact, so recovering through `PoisonError::into_inner`
    // is safe here because this path only reads. Logging once gives ops a
    // signal that the tier-settings write path panicked, without taking
    // down every subsequent webhook delivery.
    let tc = match tier_config.read() {
        Ok(guard) => guard.clone(),
        Err(poison) => {
            tracing::error!(
                "TierConfig read lock was poisoned by a previous panic; recovering through poison"
            );
            poison.into_inner().clone()
        }
    };

    // Route to appropriate handler. Capture the result so the idempotency claim
    // is finalized on success or released on failure.
    let outcome = match event_type {
        "checkout.session.completed" => {
            handle_checkout_completed(&event, &pool, &email, &stripe).await
        }
        "customer.subscription.created" => handle_subscription_created(&event, &pool, &tc).await,
        "customer.subscription.updated" => handle_subscription_updated(&event, &pool, &tc).await,
        "customer.subscription.deleted" => {
            handle_subscription_deleted(&event, &pool, &email, &stripe).await
        }
        "invoice.payment_succeeded" => handle_payment_succeeded(&event, &pool, &email).await,
        "invoice.payment_failed" => handle_payment_failed(&event, &pool, &email).await,
        _ => {
            tracing::debug!(event_type = %event_type, "Unhandled Stripe event type");
            Ok(())
        }
    };

    match outcome {
        Ok(()) => {
            // Handler succeeded: now it is safe to record the event as processed.
            finalize_webhook_event(pool.get_ref(), event_id).await?;
            Ok(HttpResponse::Ok().finish())
        }
        Err(e) => {
            // Release the claim so Stripe's retry reprocesses this event rather
            // than seeing a recorded row and skipping it.
            release_webhook_event(pool.get_ref(), event_id).await;
            Err(e)
        }
    }
}

// SPEC-10.31.10, SPEC-10.31.11, SPEC-10.31.12, SPEC-10.31.13: price comes from the Stripe API
async fn handle_checkout_completed(
    event: &serde_json::Value,
    pool: &PgPool,
    email: &EmailService,
    stripe: &StripeService,
) -> Result<(), AppError> {
    let session = &event["data"]["object"];

    // Get user ID from metadata. A checkout session without our `user_id`
    // metadata is not one we can act on (e.g. created outside this app); skip it
    // and return Ok so Stripe records a 2xx and stops retrying the delivery
    // forever instead of hammering this endpoint.
    let Some(user_id_str) = session["metadata"]["user_id"].as_str() else {
        tracing::warn!("checkout.session.completed missing user_id metadata; skipping");
        return Ok(());
    };

    let user_id: uuid::Uuid = user_id_str
        .parse()
        .map_err(|_| AppError::validation("user_id", "Invalid UUID"))?;

    let session_id = session["id"]
        .as_str()
        .ok_or(AppError::validation("id", "Missing checkout session id"))?;

    // Resolve the real purchased price from the Stripe API. Stripe
    // omits `line_items` from the `checkout.session.completed` payload, so the
    // price id and amount cannot be read off the event: the old code did that
    // and silently locked the placeholder `"price_default"` with a hardcoded
    // amount. A transient API failure propagates so Stripe retries the delivery
    // (the idempotency fence makes that safe).
    let price = stripe
        .get_checkout_session_price(session_id)
        .await
        .map_err(stripe_err)?;

    // Update user membership status and lock the real price for life.
    UserRepository::update_membership_status(pool, user_id, MembershipStatus::Active).await?;

    let amount = match price {
        Some(p) => {
            // Range-check before narrowing i64 cents to the i32 the
            // price columns use; never silently wrap a real price above ~$21.47M.
            match i32::try_from(p.amount) {
                Ok(amount) => {
                    UserRepository::lock_price(pool, user_id, &p.price_id, amount).await?;
                    amount
                }
                Err(_) => {
                    tracing::error!(
                        user_id = %user_id,
                        price_id = %p.price_id,
                        amount_cents = p.amount,
                        "Stripe checkout price amount exceeds i32 cents range; skipping price lock to avoid truncation"
                    );
                    0
                }
            }
        }
        None => {
            // Should not happen for a genuinely completed checkout. Do NOT lock
            // a placeholder; leave the price unlocked rather than persist junk,
            // and fall back to the session total only for the welcome email.
            tracing::error!(
                user_id = %user_id,
                session_id = %session_id,
                "Checkout session had no resolvable line-item price; skipping price lock"
            );
            // Range-check the fallback total too; use 0 rather than a
            // silently-wrapped amount if it somehow exceeds i32 cents.
            let amount_total_cents = session["amount_total"].as_i64().unwrap_or(0);
            i32::try_from(amount_total_cents).unwrap_or_else(|_| {
                tracing::error!(
                    user_id = %user_id,
                    session_id = %session_id,
                    amount_cents = amount_total_cents,
                    "Checkout session amount_total exceeds i32 cents range; using 0 for welcome email"
                );
                0
            })
        }
    };

    // If this session carried the signup trial (tagged with
    // `trial=true` metadata at creation time), burn the one-time trial now that
    // the checkout has finalized. Doing it here (not at session creation) means
    // an abandoned checkout never consumes the trial. Idempotent on replay.
    if session["metadata"]["trial"].as_str() == Some("true") {
        UserRepository::mark_trial_used(pool, user_id).await?;
        tracing::info!(user_id = %user_id, "Signup trial consumed via checkout");
    }

    tracing::info!(user_id = %user_id, "Checkout completed, membership activated");

    // Send welcome email and audit log.
    // The previous `if let Ok(Some(user)) = ...` collapsed
    // three distinct cases (DB error, absent user, present user) into
    // "silently skip". A lookup error now logs; an absent user also logs
    // since reaching checkout without the row the handler owns is
    // inconsistent.
    match UserRepository::find_by_id(pool, user_id).await {
        Ok(Some(user)) => {
            // dunite's `get_checkout_session_price` does not expose
            // `recurring.interval`, so the welcome mail omits the price
            // sentence rather than render "/month" at a yearly subscriber.
            // SPEC-8.19.6 "unknown price leaves the sentence out".
            if let Err(e) = email.send_welcome(&user.email, amount, None).await {
                tracing::error!(error = %e, user_id = %user_id, "Failed to send welcome email");
            }

            let audit_log = CreateAuditLog::new(AuditAction::MembershipCreated)
                .with_actor(user.id, &user.email, &user.role)
                .with_resource("user", user.id)
                .with_metadata(serde_json::json!({
                    "source": "stripe_checkout",
                    "amount": amount,
                }));
            if let Err(e) = AuditLogRepository::create(pool, audit_log).await {
                tracing::error!(error = %e, user_id = %user_id, "Failed to create audit log for checkout");
            }
        }
        Ok(None) => {
            tracing::warn!(
                user_id = %user_id,
                "Checkout completed but user row is missing; welcome email and audit log skipped"
            );
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                user_id = %user_id,
                "Failed to load user after checkout; welcome email and audit log skipped"
            );
        }
    }

    Ok(())
}

// SPEC-10.31.14, SPEC-10.31.15, SPEC-10.31.16, SPEC-10.31.18: status gates access and tier
async fn handle_subscription_created(
    event: &serde_json::Value,
    pool: &PgPool,
    tc: &TierConfig,
) -> Result<(), AppError> {
    let subscription = &event["data"]["object"];

    let stripe_subscription_id = subscription["id"]
        .as_str()
        .ok_or(AppError::validation("id", "Missing subscription ID"))?;

    let customer_id = subscription["customer"]
        .as_str()
        .ok_or(AppError::validation("customer", "Missing customer ID"))?;

    // A subscription object exists as soon as checkout starts; it does not
    // mean the first payment succeeded (`incomplete` covers 3DS/SCA and
    // failed initial charges). Classify it through the same helper
    // `handle_subscription_updated` uses rather than
    // assuming Active, or an incomplete subscription would activate
    // membership and consume a tier slot before it ever paid.
    let status = subscription["status"].as_str().ok_or(AppError::validation(
        "status",
        "Missing subscription status",
    ))?;

    // Find user by customer ID
    let user = UserRepository::find_by_stripe_customer_id(pool, customer_id)
        .await?
        .ok_or(AppError::not_found("User"))?;

    // Parse the three optional fields as Option so a missing
    // value is written to the audit row as JSON null instead of a
    // fabricated literal (`"unknown"` / `300`). `resolve_tier_for_product`
    // still gets a string via `unwrap_or`, which is a sentinel that
    // matches no tier.
    let price_id_opt = subscription["items"]["data"][0]["price"]["id"].as_str();
    let product_id_opt = subscription["items"]["data"][0]["price"]["product"].as_str();
    let amount_opt: Option<i32> = subscription["items"]["data"][0]["price"]["unit_amount"]
        .as_i64()
        .map(|v| v as i32);

    let product_id = product_id_opt.unwrap_or("unknown");

    let user_status = membership_status_for(status);
    let grants_access = user_status.has_access();

    // Resolve tier from product ID mapping (None means no match - leave tier unchanged)
    let resolved_tier = resolve_tier_for_product(product_id, tc);

    let mut tx = pool.begin().await?;
    UserRepository::update_membership_status(&mut *tx, user.id, user_status).await?;
    if grants_access {
        if let Some(ref tier) = resolved_tier {
            UserRepository::upgrade_membership_tier(&mut *tx, user.id, tier).await?;
        }
    }
    tx.commit().await?;

    // Grant per-product entitlements only once the subscription actually
    // grants access. No `revoke_stripe_entitlements`
    // counterpart here: a created event has nothing prior to revoke, and
    // revoking could drop a grant a concurrent active subscription just made.
    if grants_access {
        sync_stripe_entitlements(pool, user.id, subscription).await?;
    }

    tracing::info!(
        user_id = %user.id,
        stripe_subscription_id = %stripe_subscription_id,
        resolved_tier = ?resolved_tier,
        "Subscription created"
    );

    // Missing fields serialize as JSON null, not as a
    // fabricated "unknown"/300.
    let audit_log = CreateAuditLog::new(AuditAction::MembershipCreated)
        .with_actor(user.id, &user.email, &user.role)
        .with_resource("user", user.id)
        .with_metadata(serde_json::json!({
            "stripe_subscription_id": stripe_subscription_id,
            "stripe_price_id": price_id_opt,
            "stripe_product_id": product_id_opt,
            "amount": amount_opt,
            "resolved_tier": resolved_tier.as_ref().map(|t| t.as_str()),
        }));
    if let Err(e) = AuditLogRepository::create(pool, audit_log).await {
        tracing::error!(error = %e, user_id = %user.id, "Failed to create audit log for subscription created");
    }

    Ok(())
}

// SPEC-10.31.15, SPEC-10.31.16, SPEC-10.31.18, SPEC-10.31.19: status gates access and tier
async fn handle_subscription_updated(
    event: &serde_json::Value,
    pool: &PgPool,
    tc: &TierConfig,
) -> Result<(), AppError> {
    let subscription = &event["data"]["object"];

    let stripe_subscription_id = subscription["id"]
        .as_str()
        .ok_or(AppError::validation("id", "Missing subscription ID"))?;

    let customer_id = subscription["customer"]
        .as_str()
        .ok_or(AppError::validation("customer", "Missing customer ID"))?;

    let status = subscription["status"].as_str().ok_or(AppError::validation(
        "status",
        "Missing subscription status",
    ))?;

    let cancel_at_period_end = subscription["cancel_at_period_end"]
        .as_bool()
        .unwrap_or(false);

    // Same Option extraction as handle_subscription_created,
    // so the audit row records a missing price/product as JSON null.
    let price_id_opt = subscription["items"]["data"][0]["price"]["id"].as_str();
    let product_id_opt = subscription["items"]["data"][0]["price"]["product"].as_str();
    let product_id = product_id_opt.unwrap_or("unknown");

    // Find user by customer ID
    if let Some(user) = UserRepository::find_by_stripe_customer_id(pool, customer_id).await? {
        let user_status = membership_status_for(status);
        // Entitlements follow the same classification as membership_status
        // a non-paying status (unpaid,
        // incomplete_expired, paused, ...) revokes the Stripe-sourced grants
        // rather than re-granting product access, and an unrecognised status
        // is never treated as access-granting.
        let grants_access = user_status.has_access();

        let resolved_tier = resolve_tier_for_product(product_id, tc);

        let mut tx = pool.begin().await?;
        UserRepository::update_membership_status(&mut *tx, user.id, user_status).await?;
        if grants_access {
            if let Some(ref tier) = resolved_tier {
                UserRepository::upgrade_membership_tier(&mut *tx, user.id, tier).await?;
            }
        }
        tx.commit().await?;

        // Re-sync the Stripe-sourced grants to the current price set (handles
        // plan add/remove) when the subscription grants access; otherwise drop
        // them. Admin grants are untouched either way.
        if grants_access {
            sync_stripe_entitlements(pool, user.id, subscription).await?;
        } else {
            revoke_stripe_entitlements(pool, user.id).await?;
        }

        tracing::info!(
            stripe_subscription_id = %stripe_subscription_id,
            status = %status,
            "Subscription updated"
        );

        // Classify through `grants_access`, not a literal
        // `status == "active"` check (see `subscription_updated_audit_action`).
        let action = subscription_updated_audit_action(cancel_at_period_end, grants_access);

        // Missing fields serialize as JSON null.
        let audit_log = CreateAuditLog::new(action)
            .with_actor(user.id, &user.email, &user.role)
            .with_resource("user", user.id)
            .with_metadata(serde_json::json!({
                "stripe_subscription_id": stripe_subscription_id,
                "status": status,
                "cancel_at_period_end": cancel_at_period_end,
                "stripe_price_id": price_id_opt,
                "stripe_product_id": product_id_opt,
                "resolved_tier": resolved_tier.as_ref().map(|t| t.as_str()),
            }));
        if let Err(e) = AuditLogRepository::create(pool, audit_log).await {
            tracing::error!(error = %e, "Failed to create audit log for subscription update");
        }
    }

    Ok(())
}

// SPEC-10.31.20, SPEC-10.31.21, SPEC-10.31.22: a sibling subscription keeps access
async fn handle_subscription_deleted(
    event: &serde_json::Value,
    pool: &PgPool,
    email: &EmailService,
    stripe: &StripeService,
) -> Result<(), AppError> {
    let subscription = &event["data"]["object"];

    let stripe_subscription_id = subscription["id"]
        .as_str()
        .ok_or(AppError::validation("id", "Missing subscription ID"))?;

    let customer_id = subscription["customer"]
        .as_str()
        .ok_or(AppError::validation("customer", "Missing customer ID"))?;

    // Find user by customer ID
    if let Some(user) = UserRepository::find_by_stripe_customer_id(pool, customer_id).await? {
        if user.lifetime_member {
            tracing::info!(
                user_id = %user.id,
                stripe_subscription_id = %stripe_subscription_id,
                "Subscription deleted for lifetime member - skipping tier reset"
            );
            return Ok(());
        }

        // A user can hold multiple Stripe subscriptions on the
        // same customer (cancel-with-period-end + new re-sub; or the
        // multi-subscription edge case where 3 trial subs were created
        // while webhook deliveries were 401ing). Without this check, the
        // OLD subscription's deferred deletion (when period_end finally
        // hits) flips an actively-subscribed user back to Canceled even
        // though their newer subscription is healthy. Query Stripe for
        // any OTHER currently-active or trialing subscription on the same
        // customer; if one exists, keep status Active and only log the
        // cleanup.
        match stripe
            .has_other_active_subscription(customer_id, stripe_subscription_id)
            .await
        {
            Ok(true) => {
                tracing::info!(
                    user_id = %user.id,
                    stripe_subscription_id = %stripe_subscription_id,
                    "Subscription deleted but at least one sibling sub remains active; keeping membership Active"
                );
                return Ok(());
            }
            Ok(false) => {}
            Err(e) => {
                // A Stripe API failure here MUST NOT flip the user to
                // Canceled on partial data: that is the exact regression
                // this fix closes. Return Err so the webhook claim is
                // released and Stripe re-delivers; the next attempt re-
                // queries cleanly. The user keeps their prior state until
                // we have authoritative sibling info.
                tracing::error!(
                    error = %e,
                    user_id = %user.id,
                    customer_id = %customer_id,
                    stripe_subscription_id = %stripe_subscription_id,
                    "Failed to query sibling subscriptions; aborting cancel-flip so Stripe retries"
                );
                return Err(stripe_err(e));
            }
        }

        let mut tx = pool.begin().await?;
        UserRepository::update_membership_status(&mut *tx, user.id, MembershipStatus::Canceled)
            .await?;
        UserRepository::reset_membership_tier(&mut *tx, user.id).await?;
        UserRepository::clear_grace_period(&mut *tx, user.id).await?;
        tx.commit().await?;

        // Subscription gone: drop the Stripe-sourced entitlements.
        revoke_stripe_entitlements(pool, user.id).await?;

        tracing::info!(
            user_id = %user.id,
            stripe_subscription_id = %stripe_subscription_id,
            "Subscription deleted"
        );

        // Send cancellation email and audit log
        if let Err(e) = email
            .send_membership_canceled(&user.email, Utc::now())
            .await
        {
            tracing::error!(error = %e, user_id = %user.id, "Failed to send membership canceled email");
        }

        let audit_log = CreateAuditLog::new(AuditAction::MembershipCanceled)
            .with_actor(user.id, &user.email, &user.role)
            .with_resource("user", user.id)
            .with_metadata(serde_json::json!({
                "source": "stripe_subscription_deleted",
                "stripe_subscription_id": stripe_subscription_id,
            }));
        if let Err(e) = AuditLogRepository::create(pool, audit_log).await {
            tracing::error!(error = %e, user_id = %user.id, "Failed to create audit log for subscription deleted");
        }
    }

    Ok(())
}

// SPEC-10.31.23, SPEC-10.31.24, SPEC-10.31.25: clears the grace period
async fn handle_payment_succeeded(
    event: &serde_json::Value,
    pool: &PgPool,
    email: &EmailService,
) -> Result<(), AppError> {
    let invoice = &event["data"]["object"];

    let customer_id = invoice["customer"]
        .as_str()
        .ok_or(AppError::validation("customer", "Missing customer ID"))?;

    // Find user by customer ID
    let user = match UserRepository::find_by_stripe_customer_id(pool, customer_id).await? {
        Some(u) => u,
        None => {
            tracing::warn!(customer_id = %customer_id, "User not found for payment");
            return Ok(());
        }
    };

    // Range-check before narrowing i64 cents to i32 rather than
    // silently wrapping above ~$21.47M.
    let amount_paid_cents = invoice["amount_paid"].as_i64().unwrap_or(0);
    let amount = i32::try_from(amount_paid_cents).unwrap_or_else(|_| {
        tracing::error!(
            user_id = %user.id,
            amount_cents = amount_paid_cents,
            "Stripe amount_paid exceeds i32 cents range; recording 0 to avoid truncation"
        );
        0
    });

    // Clear any grace period if exists
    let had_grace_period = user.grace_period_start.is_some();
    if had_grace_period {
        let mut tx = pool.begin().await?;
        UserRepository::clear_grace_period(&mut *tx, user.id).await?;
        UserRepository::update_membership_status(&mut *tx, user.id, MembershipStatus::Active)
            .await?;
        tx.commit().await?;
    }

    tracing::info!(
        user_id = %user.id,
        amount = amount,
        "Payment succeeded"
    );

    // Audit log for payment. Currency is whatever Stripe actually charged
    // in, read from the invoice rather than assumed USD.
    let audit_log = CreateAuditLog::new(AuditAction::PaymentSucceeded)
        .with_actor(user.id, &user.email, &user.role)
        .with_resource("user", user.id)
        .with_metadata(serde_json::json!({
            "amount": amount,
            "currency": invoice["currency"].as_str().unwrap_or("usd"),
        }));
    if let Err(e) = AuditLogRepository::create(pool, audit_log).await {
        tracing::error!(error = %e, user_id = %user.id, "Failed to create audit log for payment succeeded");
    }

    // Audit log for grace period ended
    if had_grace_period {
        let audit_log = CreateAuditLog::new(AuditAction::GracePeriodEnded)
            .with_actor(user.id, &user.email, &user.role)
            .with_resource("user", user.id);
        if let Err(e) = AuditLogRepository::create(pool, audit_log).await {
            tracing::error!(error = %e, user_id = %user.id, "Failed to create audit log for grace period ended");
        }
    }

    // Send payment receipt email. The Stripe invoice carries the currency
    // the charge actually ran in, which can differ from the deployment's
    // default (a customer whose account is set to EUR pays in EUR); the
    // receipt reads that back rather than hard-coding a dollar sign.
    let invoice_currency = invoice["currency"].as_str();
    if let Err(e) = email
        .send_payment_succeeded(&user.email, amount, invoice_currency)
        .await
    {
        tracing::error!(error = %e, user_id = %user.id, "Failed to send payment succeeded email");
    }

    Ok(())
}

// SPEC-10.31.23, SPEC-10.31.26, SPEC-10.31.27: starts a 30-day grace period once
async fn handle_payment_failed(
    event: &serde_json::Value,
    pool: &PgPool,
    email: &EmailService,
) -> Result<(), AppError> {
    let invoice = &event["data"]["object"];

    let customer_id = invoice["customer"]
        .as_str()
        .ok_or(AppError::validation("customer", "Missing customer ID"))?;

    // Find user by customer ID
    let user = match UserRepository::find_by_stripe_customer_id(pool, customer_id).await? {
        Some(u) => u,
        None => {
            tracing::warn!(customer_id = %customer_id, "User not found for failed payment");
            return Ok(());
        }
    };

    // Range-check before narrowing i64 cents to i32 rather than
    // silently wrapping above ~$21.47M.
    let amount_due_cents = invoice["amount_due"].as_i64().unwrap_or(0);
    let amount = i32::try_from(amount_due_cents).unwrap_or_else(|_| {
        tracing::error!(
            user_id = %user.id,
            amount_cents = amount_due_cents,
            "Stripe amount_due exceeds i32 cents range; recording 0 to avoid truncation"
        );
        0
    });

    // Audit log for payment failure
    let audit_log = CreateAuditLog::new(AuditAction::PaymentFailed)
        .with_actor(user.id, &user.email, &user.role)
        .with_resource("user", user.id)
        .with_severity(AuditSeverity::Warning)
        .with_metadata(serde_json::json!({
            "amount": amount,
            "currency": "usd",
        }));
    if let Err(e) = AuditLogRepository::create(pool, audit_log).await {
        tracing::error!(error = %e, user_id = %user.id, "Failed to create audit log for payment failed");
    }

    // Start grace period if not already started
    if user.grace_period_start.is_none() {
        let now = Utc::now();
        let grace_end = now + Duration::days(30);

        let mut tx = pool.begin().await?;
        UserRepository::set_grace_period(&mut *tx, user.id, now, grace_end).await?;
        UserRepository::update_membership_status(&mut *tx, user.id, MembershipStatus::GracePeriod)
            .await?;
        tx.commit().await?;

        tracing::info!(
            user_id = %user.id,
            grace_period_end = %grace_end,
            "Payment failed, grace period started"
        );

        // Audit log for grace period started
        let audit_log = CreateAuditLog::new(AuditAction::GracePeriodStarted)
            .with_actor(user.id, &user.email, &user.role)
            .with_resource("user", user.id)
            .with_severity(AuditSeverity::Warning)
            .with_metadata(serde_json::json!({
                "grace_period_end": grace_end.to_rfc3339(),
            }));
        if let Err(e) = AuditLogRepository::create(pool, audit_log).await {
            tracing::error!(error = %e, user_id = %user.id, "Failed to create audit log for grace period started");
        }
    }

    // Send payment failed email
    if let Err(e) = email.send_payment_failed(&user.email, 30).await {
        tracing::error!(error = %e, user_id = %user.id, "Failed to send payment failed email");
    }

    Ok(())
}

/// Maps a raw Stripe subscription status to the `MembershipStatus` it should
/// produce. This is the ONE classification of Stripe's status vocabulary in
/// this module: `grants_access` is derived from it rather than
/// kept as a second, independently-maintained allowlist, so the two cannot
/// drift apart again. A status that does not pay never maps to an
/// access-granting variant, and an unrecognised status is treated as
/// non-paying rather than defaulting to `Active`.
// SPEC-10.31.8: unknown status is non-paying, never Active
fn membership_status_for(stripe_status: &str) -> MembershipStatus {
    match stripe_status {
        "active" | "trialing" => MembershipStatus::Active,
        "past_due" => MembershipStatus::PastDue,
        "canceled" | "unpaid" | "incomplete" | "incomplete_expired" | "paused" => {
            MembershipStatus::Canceled
        }
        other => {
            tracing::error!(
                status = other,
                "unrecognised Stripe subscription status; treating as non-paying"
            );
            MembershipStatus::Canceled
        }
    }
}

/// Map a Stripe product ID to its corresponding `MembershipTier` using the current tier config.
/// Returns `None` if the product ID does not match any configured mapping, meaning tier is left
/// unchanged and only `membership_status` is updated by the caller.
// SPEC-10.31.9: no match leaves the tier unchanged
fn resolve_tier_for_product(product_id: &str, tc: &TierConfig) -> Option<MembershipTier> {
    if tc.lifetime_product_id.as_deref() == Some(product_id) {
        return Some(MembershipTier::Lifetime);
    }
    if tc.early_adopter_product_id.as_deref() == Some(product_id) {
        return Some(MembershipTier::EarlyAdopter);
    }
    if tc.standard_product_id.as_deref() == Some(product_id) {
        return Some(MembershipTier::Standard);
    }
    None
}

/// Audit-action classification for a Stripe
/// `customer.subscription.updated` event. The handler's prior branch used
/// `status == "active"` as the only "stayed accessible" case, which routed
/// every other access-granting status (notably `trialing`) to
/// `MembershipCanceled` even when nothing was canceled and the user still
/// had access. `grants_access` is already computed from
/// `membership_status_for(status).has_access()` for the row-write path, so
/// reusing it keeps one source of truth for "did this event preserve
/// access" instead of two.
// SPEC-10.31.18: access-based, not a literal active check
fn subscription_updated_audit_action(
    cancel_at_period_end: bool,
    grants_access: bool,
) -> AuditAction {
    if cancel_at_period_end {
        AuditAction::MembershipCanceled
    } else if grants_access {
        AuditAction::MembershipReactivated
    } else {
        AuditAction::MembershipCanceled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Regression tests for the idempotency-fence ordering bug.
    //
    // The original fence recorded `event.id` as processed BEFORE running the
    // handler, so a handler error on first delivery left a row that made
    // Stripe's retry short-circuit to `200` without ever re-running the handler.
    // The side effect (membership activation / entitlement grant) was lost
    // permanently. The fix claims the event as `processing`, only promotes it to
    // `done` after the handler succeeds, and releases the claim on failure.
    //
    // CI has no Postgres (tests run `--lib` with SQLX_OFFLINE), so the DB SQL is
    // not exercised here. What IS exercised is the pure decision that governs
    // whether a redelivery is allowed to re-run: only a `done` row may be
    // skipped; every other state must re-process. That is exactly the invariant
    // the old fence violated.

    /// Core regression: a row that is NOT `done` must never be treated as
    /// already processed. This is the state a failed-handler delivery leaves
    /// behind (claim released back to absent, or a stale `processing` row), and
    /// it must route to a reprocess (`Owned`) or a retry (`InFlight`), never to
    /// `AlreadyDone` which would swallow the retry.
    #[test]
    fn non_done_states_never_swallow_the_retry() {
        // No row at all: a released claim from a failed handler. Per the upsert
        // contract the next delivery wins the claim, but even if classification
        // is reached it must not be AlreadyDone.
        assert_ne!(classify_claim(false, None), EventClaim::AlreadyDone);
        // A lingering in-flight / stale claim from a crashed or failed delivery.
        assert_eq!(
            classify_claim(false, Some("processing")),
            EventClaim::InFlight
        );
        // Any unexpected non-terminal status is still re-processable, never
        // silently skipped.
        assert_eq!(classify_claim(false, Some("queued")), EventClaim::InFlight);
    }

    /// Only a fully-finished (`done`) prior delivery is allowed to short-circuit
    /// a redelivery. This is the legitimate idempotency case.
    #[test]
    fn done_row_short_circuits_redelivery() {
        assert_eq!(classify_claim(false, Some("done")), EventClaim::AlreadyDone);
    }

    /// Winning the insert/upsert claim always means this delivery owns the work,
    /// regardless of any prior status the read would have seen.
    #[test]
    fn winning_the_claim_owns_the_work() {
        assert_eq!(classify_claim(true, None), EventClaim::Owned);
        assert_eq!(classify_claim(true, Some("processing")), EventClaim::Owned);
        // Defensive: even a stale `done` cannot override a won claim (the upsert
        // WHERE never reclaims a `done` row, so this branch is unreachable in
        // practice, but the decision must still favour Owned).
        assert_eq!(classify_claim(true, Some("done")), EventClaim::Owned);
    }

    /// The webhook tier classification is a pure database read over
    /// the stored `*_product_id` columns, unchanged by deriving those columns
    /// from the mapped price on save. A product id matches exactly one tier, and
    /// an unmapped product resolves to no tier.
    #[test]
    fn resolve_tier_for_product_matches_the_stored_product_ids() {
        let mut tc = TierConfig::from_env();
        tc.lifetime_product_id = Some("prod_life".into());
        tc.early_adopter_product_id = Some("prod_ea".into());
        tc.standard_product_id = Some("prod_std".into());

        assert_eq!(
            resolve_tier_for_product("prod_life", &tc),
            Some(MembershipTier::Lifetime)
        );
        assert_eq!(
            resolve_tier_for_product("prod_ea", &tc),
            Some(MembershipTier::EarlyAdopter)
        );
        assert_eq!(
            resolve_tier_for_product("prod_std", &tc),
            Some(MembershipTier::Standard)
        );
        assert_eq!(resolve_tier_for_product("prod_unmapped", &tc), None);
    }

    /// Every non-paying Stripe status (the ones this repo does not
    /// already have a named arm for, plus `canceled`) must map to a
    /// `MembershipStatus` whose `has_access()` is false. This is the
    /// regression the catch-all `_ => Active` created: an unhandled status
    /// silently re-granted access.
    #[test]
    fn non_paying_statuses_never_grant_access() {
        for status in ["unpaid", "incomplete", "incomplete_expired", "paused"] {
            let mapped = membership_status_for(status);
            assert!(
                !mapped.has_access(),
                "{status} mapped to {mapped:?}, which grants access"
            );
        }
    }

    /// The statuses this repo already classified correctly must keep their
    /// exact mapping, not just their `has_access()` verdict.
    #[test]
    fn known_statuses_keep_their_existing_mapping() {
        assert_eq!(membership_status_for("active"), MembershipStatus::Active);
        assert_eq!(membership_status_for("trialing"), MembershipStatus::Active);
        assert_eq!(membership_status_for("past_due"), MembershipStatus::PastDue);
    }

    /// A lightweight tracing layer that records whether an ERROR event fired,
    /// mirroring the pattern `AcquireTimeoutLayer` in `db_metrics.rs` uses to
    /// assert on log output from a pure function.
    struct ErrorEventLayer(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl<S: tracing::Subscriber> tracing_subscriber::layer::Layer<S> for ErrorEventLayer {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() == tracing::Level::ERROR {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    /// An unrecognised status must be treated as non-paying rather than
    /// silently granted access, and the surprise must be observable in logs
    /// (an ERROR event), since Stripe adding a new status is an operational
    /// event worth noticing.
    #[test]
    fn unrecognised_status_is_non_paying_and_logs_an_error() {
        use tracing_subscriber::layer::SubscriberExt;

        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let subscriber =
            tracing_subscriber::Registry::default().with(ErrorEventLayer(fired.clone()));

        let mapped = tracing::subscriber::with_default(subscriber, || {
            membership_status_for("future_stripe_status")
        });

        assert!(
            !mapped.has_access(),
            "unrecognised status must not grant access"
        );
        assert!(
            fired.load(std::sync::atomic::Ordering::Relaxed),
            "unrecognised status must log at error"
        );
    }

    /// `handle_subscription_created` derives its membership-status
    /// write and its entitlement-sync/tier-upgrade gate from
    /// `membership_status_for(status).has_access()`, the exact expression at
    /// `:481-482`. A `customer.subscription.created` event carrying
    /// `status = "incomplete"` (payment not yet confirmed, e.g. pending 3DS)
    /// must write a non-access-granting `MembershipStatus` and must not gate
    /// entitlements or a tier upgrade open, or an unpaid subscription would
    /// activate membership and consume a lifetime/early-adopter slot.
    #[test]
    fn created_incomplete_status_grants_no_access() {
        let user_status = membership_status_for("incomplete");
        let grants_access = user_status.has_access();

        assert_eq!(user_status, MembershipStatus::Canceled);
        assert!(
            !grants_access,
            "an incomplete created subscription must not grant access"
        );
    }

    /// The same gate must reproduce today's behaviour unchanged
    /// for the common case, a `created` event that already carries
    /// `status = "active"` (e.g. an off-session renewal): the write is
    /// `Active` and the gate is open, so the tier upgrade and entitlement
    /// sync both run exactly as they did before this change.
    #[test]
    fn created_active_status_behaves_as_today() {
        let user_status = membership_status_for("active");
        let grants_access = user_status.has_access();

        assert_eq!(user_status, MembershipStatus::Active);
        assert!(
            grants_access,
            "an active created subscription must grant access, matching the prior behaviour"
        );
    }

    /// A `trialing`, non-`cancel_at_period_end` update grants
    /// access, so the audit action is `MembershipReactivated`, not
    /// `MembershipCanceled`. The classifier is driven by `grants_access`,
    /// which is `membership_status_for("trialing").has_access()`.
    #[test]
    fn trialing_update_without_cancel_logs_as_reactivated_not_canceled() {
        let user_status = membership_status_for("trialing");
        assert_eq!(user_status, MembershipStatus::Active);
        let grants_access = user_status.has_access();
        assert!(grants_access, "trialing must grant access");

        let action = subscription_updated_audit_action(false, grants_access);
        assert!(
            !matches!(action, AuditAction::MembershipCanceled),
            "a trialing, non-cancel_at_period_end update must not be audited \
             as MembershipCanceled, got {action:?}"
        );
        assert!(matches!(action, AuditAction::MembershipReactivated));
    }

    /// A `cancel_at_period_end = true` update is MembershipCanceled whether
    /// or not the current status still grants access. This is the invariant
    /// the handler already relied on; pinning it so the F5 classifier swap
    /// does not accidentally change it.
    #[test]
    fn cancel_at_period_end_wins_over_grants_access() {
        let action = subscription_updated_audit_action(true, true);
        assert!(matches!(action, AuditAction::MembershipCanceled));
    }

    /// A non-access-granting status (e.g. unpaid) with no explicit cancel
    /// flag is still MembershipCanceled.
    #[test]
    fn non_access_granting_status_without_cancel_is_canceled() {
        let user_status = membership_status_for("unpaid");
        assert!(
            !user_status.has_access(),
            "unpaid must not grant access, otherwise this test case is wrong"
        );
        let action = subscription_updated_audit_action(false, user_status.has_access());
        assert!(matches!(action, AuditAction::MembershipCanceled));
    }
}
