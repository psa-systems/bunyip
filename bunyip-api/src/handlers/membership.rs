//! Membership handlers
//!
//! This module contains HTTP handlers for membership management endpoints.

use actix_web::{web, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use serde_json;
use sqlx::PgPool;
use std::sync::{Arc, RwLock};

use crate::config::{Config, TierConfig};
use crate::errors::AppError;
use crate::handlers::user::self_user;
use crate::middleware::{AuthCookies, AuthenticatedUser};
use crate::models::{MembershipResponse, StripePriceResponse};
use crate::repositories::UserRepository;
use crate::responses::{get_request_id, success};
use crate::services::{stripe_err, JwtService, StripeService};

/// Request for creating a checkout session
#[derive(Debug, Deserialize)]
pub struct CheckoutRequest {
    /// The Stripe price ID to checkout with
    pub price_id: Option<String>,
}

/// Response for checkout session creation
#[derive(Debug, Serialize)]
pub struct CheckoutResponse {
    pub checkout_url: String,
    pub session_id: String,
}

/// Response for billing portal
#[derive(Debug, Serialize)]
pub struct PortalResponse {
    pub url: String,
}

/// Payment response from Stripe invoices
#[derive(Debug, Serialize)]
pub struct StripePaymentResponse {
    pub id: String,
    pub amount: i64,
    pub currency: String,
    pub status: Option<String>,
    pub created: i64,
    pub invoice_pdf: Option<String>,
}

/// GET /v1/memberships/me
/// Get current user's membership status
// SPEC-10.29.1, SPEC-10.29.2: Stripe failure is an error, not a default
pub async fn get_membership(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    // Fresh user data: the row this request already read, else a query.
    let db_user = self_user(&req, &pool, user.0.sub).await?;

    // If user has a Stripe customer, fetch live subscription data
    let (current_period_end, cancel_at_period_end) =
        if let Some(ref customer_id) = db_user.stripe_customer_id {
            match stripe
                .get_customer_subscription(customer_id)
                .await
                .map_err(stripe_err)?
            {
                Some(sub) => {
                    let period_end = chrono::DateTime::from_timestamp(sub.current_period_end, 0);
                    (period_end, sub.cancel_at_period_end)
                }
                None => (None, false),
            }
        } else {
            (None, false)
        };

    let response = MembershipResponse {
        status: db_user.membership_status.clone(),
        price_locked: db_user.price_locked,
        locked_price_amount: db_user.locked_price_amount,
        current_period_end,
        cancel_at_period_end,
        grace_period_end: db_user.grace_period_end,
    };

    Ok(success(response, request_id))
}

/// POST /v1/memberships/checkout
/// Create a Stripe checkout session
// SPEC-10.29.3, SPEC-10.29.4, SPEC-10.29.5, SPEC-10.29.6, SPEC-10.29.7: row lock prevents duplicate customers
pub async fn create_checkout(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
    tier_config: web::Data<Arc<RwLock<TierConfig>>>,
    body: web::Json<CheckoutRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    // Lock the user row to prevent concurrent Stripe customer creation
    let mut tx = pool.begin().await?;
    let db_user = sqlx::query_as::<_, crate::models::User>(
        "SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(user.0.sub)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::not_found("User"))?;

    // Check if user already has active membership
    if db_user.membership_status == "active" {
        return Err(AppError::conflict("You already have an active membership"));
    }

    // Use the provided price_id, or fall back to the standard tier's active
    // price. The pricing model allows free/lifetime, early-adopter
    // and standard prices to be simultaneously active on different products, so
    // the fallback must resolve the standard tier's product specifically rather
    // than take the first active price Stripe happens to list. A provided
    // price_id is validated against the tier config so the client cannot pass
    // the lifetime $0 price, the price of a hidden tier, or the price of a
    // sold-out tier (SPEC-10.29.5).
    let price_id = match &body.price_id {
        Some(id) => {
            let cfg = tier_config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let (lifetime_used, early_adopter_used) =
                UserRepository::count_tier_assignments(pool.get_ref()).await?;
            validate_checkout_price(&cfg, id, lifetime_used, early_adopter_used)?;
            id.clone()
        }
        None => {
            let cfg = tier_config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let prices = stripe.list_prices(None).await.map_err(stripe_err)?;
            standard_tier_fallback_price(&cfg, &prices)?
        }
    };

    // Decide trial eligibility before the customer
    // lookup partially moves `db_user`. Returning members (has_used_trial)
    // bill immediately with no second free trial.
    let eligible_for_trial = db_user.trial_eligible();

    // Get or create Stripe customer
    let customer_id = match db_user.stripe_customer_id {
        Some(id) => id,
        None => {
            let customer_id = stripe
                .create_customer(&db_user.email, db_user.id)
                .await
                .map_err(stripe_err)?;
            UserRepository::update_stripe_customer_id(&mut *tx, db_user.id, &customer_id).await?;
            customer_id
        }
    };
    tx.commit().await?;

    // Create checkout session with the price. `eligible_for_trial` was decided
    // above: the one-time signup free trial is granted only
    // when the user has never used it; returning users bill immediately.
    let (session_id, checkout_url) = stripe
        .create_checkout_session(&customer_id, db_user.id, &price_id, eligible_for_trial)
        .await
        .map_err(stripe_err)?;

    tracing::info!(
        user_id = %db_user.id,
        price_id = %price_id,
        "Created checkout session for user"
    );

    Ok(success(
        CheckoutResponse {
            checkout_url,
            session_id,
        },
        request_id,
    ))
}

/// Refuse a checkout price the client cannot legally buy:
///
/// - the lifetime (`free_price_id`) price, which is bunyip's `$0` sentinel
///   written by the Stripe-settings bootstrap; a lifetime membership is
///   granted by admin assignment, never by a self-service checkout.
/// - a price that does not belong to the three configured tiers.
/// - the price of a tier whose `*_visible` flag is off.
/// - the price of a tier whose slot count has been used up.
fn validate_checkout_price(
    tc: &TierConfig,
    price_id: &str,
    lifetime_used: i64,
    early_adopter_used: i64,
) -> Result<(), AppError> {
    let hit_free = tc.free_price_id.as_deref() == Some(price_id);
    let hit_early = tc.early_adopter_price_id.as_deref() == Some(price_id);
    let hit_standard = tc.standard_price_id.as_deref() == Some(price_id);

    if hit_free {
        return Err(AppError::validation(
            "price_id",
            "This price is not available for checkout.",
        ));
    }
    if hit_early {
        if !tc.early_adopter_visible {
            return Err(AppError::validation(
                "price_id",
                "The Early adopter tier is not on offer right now.",
            ));
        }
        if early_adopter_used >= tc.early_adopter_slots {
            return Err(AppError::validation(
                "price_id",
                "The Early adopter tier is sold out.",
            ));
        }
        return Ok(());
    }
    if hit_standard {
        if !tc.standard_visible {
            return Err(AppError::validation(
                "price_id",
                "The Standard tier is not on offer right now.",
            ));
        }
        return Ok(());
    }
    // Lifetime slots apply to the Lifetime tier, which is reached through the
    // free_price_id arm above and refused there; count is kept out of the
    // other arms so a sold-out lifetime cannot block Early adopter.
    let _ = lifetime_used;

    Err(AppError::validation(
        "price_id",
        "This price is not on offer right now.",
    ))
}

/// Resolve the no-`price_id` checkout fallback to the standard tier's active
/// price. `prices` is the full app-tagged, possibly multi-product list
/// `list_prices(None)` returns; this filters it to the one product
/// `resolve_tier_for_product` (`webhook.rs`) also treats as standard, instead
/// of taking the first active price regardless of product.
// SPEC-10.29.5: resolve the standard product's price, not the first active one
fn standard_tier_fallback_price(
    tc: &TierConfig,
    prices: &[StripePriceResponse],
) -> Result<String, AppError> {
    let standard_product_id = tc
        .standard_product_id
        .as_deref()
        .ok_or_else(|| AppError::validation("price_id", "No active price configured"))?;
    prices
        .iter()
        .find(|p| p.active && p.product_id == standard_product_id)
        .map(|p| p.id.clone())
        .ok_or_else(|| AppError::validation("price_id", "No active price configured"))
}

/// POST /v1/memberships/cancel
/// Cancel membership at end of current billing period
// SPEC-10.29.8, SPEC-10.29.9, SPEC-10.29.10: cancel at period end
pub async fn cancel_membership(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
    config: web::Data<Config>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    // Get jwt_service from app data
    let jwt_service = req
        .app_data::<Arc<JwtService>>()
        .ok_or_else(|| AppError::internal("JWT service not configured"))?;

    // Get current user to check status: the row this request already read, else
    // a query. This read precedes every write below, so the snapshot is valid.
    let db_user = self_user(&req, &pool, user.0.sub).await?;

    if db_user.membership_status == "canceled" || db_user.membership_status == "none" {
        return Err(AppError::conflict("No active membership to cancel"));
    }

    // Cancel in Stripe (at period end so user keeps access until billing cycle ends)
    if let Some(ref customer_id) = db_user.stripe_customer_id {
        if let Some(sub) = stripe
            .get_customer_subscription(customer_id)
            .await
            .map_err(stripe_err)?
        {
            stripe
                .cancel_subscription(&sub.id, true)
                .await
                .map_err(stripe_err)?;
        }
    } else {
        // No Stripe customer - just update status directly
        UserRepository::update_membership_status(
            pool.get_ref(),
            user.0.sub,
            crate::models::MembershipStatus::Canceled,
        )
        .await?;
        UserRepository::reset_membership_tier(pool.get_ref(), user.0.sub).await?;
    }

    // Fetch updated user. NOT served from the request-scoped row:
    // this read exists to observe the status/tier writes made above, and that
    // snapshot was taken before the handler ran, so it would be stale.
    let updated_user = UserRepository::find_by_id(&pool, user.0.sub)
        .await?
        .ok_or(AppError::not_found("User"))?;

    tracing::info!(
        user_id = %updated_user.id,
        "User canceled membership"
    );

    // Create new access token with updated claims
    let access_token = jwt_service.create_access_token(&updated_user)?;

    // Determine if we should use secure cookies
    let secure = config.cookies_secure(&req);
    let cookie_domain = config.shared_cookie_domain();

    Ok(HttpResponse::Ok()
        .cookie(AuthCookies::access_token(
            &access_token,
            secure,
            cookie_domain,
        ))
        .json(crate::responses::ApiResponse {
            success: true,
            data: Some(serde_json::json!({
                "message": "Membership will be canceled at end of billing period",
                "membership_status": updated_user.membership_status
            })),
            meta: crate::responses::ResponseMeta::new(request_id),
        }))
}

/// POST /v1/memberships/cancel-now
/// Cancel membership immediately (for testing/development)
// SPEC-10.29.11: immediate cancel
pub async fn cancel_membership_immediate(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
    config: web::Data<Config>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    let jwt_service = req
        .app_data::<Arc<JwtService>>()
        .ok_or_else(|| AppError::internal("JWT service not configured"))?;

    // The row this request already read, else a query. This read precedes every
    // write below, so the snapshot is valid.
    let db_user = self_user(&req, &pool, user.0.sub).await?;

    if db_user.membership_status == "canceled" || db_user.membership_status == "none" {
        return Err(AppError::conflict("No active membership to cancel"));
    }

    // Cancel immediately in Stripe
    if let Some(ref customer_id) = db_user.stripe_customer_id {
        if let Some(sub) = stripe
            .get_customer_subscription(customer_id)
            .await
            .map_err(stripe_err)?
        {
            stripe
                .cancel_subscription(&sub.id, false)
                .await
                .map_err(stripe_err)?;
        }
    }

    // Update user status immediately
    UserRepository::update_membership_status(
        pool.get_ref(),
        user.0.sub,
        crate::models::MembershipStatus::Canceled,
    )
    .await?;
    UserRepository::reset_membership_tier(pool.get_ref(), user.0.sub).await?;

    // NOT served from the request-scoped row: this read exists to
    // observe the status/tier writes made above, and that snapshot was taken
    // before the handler ran, so it would be stale.
    let updated_user = UserRepository::find_by_id(&pool, user.0.sub)
        .await?
        .ok_or(AppError::not_found("User"))?;

    tracing::info!(user_id = %updated_user.id, "User canceled membership immediately");

    let access_token = jwt_service.create_access_token(&updated_user)?;
    let secure = config.cookies_secure(&req);
    let cookie_domain = config.shared_cookie_domain();

    Ok(HttpResponse::Ok()
        .cookie(AuthCookies::access_token(
            &access_token,
            secure,
            cookie_domain,
        ))
        .json(crate::responses::ApiResponse {
            success: true,
            data: Some(serde_json::json!({
                "message": "Membership canceled immediately",
                "membership_status": "canceled"
            })),
            meta: crate::responses::ResponseMeta::new(request_id),
        }))
}

/// POST /v1/memberships/reactivate
/// Reactivate a membership that's scheduled for cancellation
// SPEC-10.29.12: only a scheduled cancellation can be reversed
pub async fn reactivate_membership(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    // Get user to find Stripe customer: the row this request already read, else
    // a query.
    let db_user = self_user(&req, &pool, user.0.sub).await?;

    let customer_id = db_user
        .stripe_customer_id
        .ok_or(AppError::not_found("No billing account found"))?;

    // Get subscription from Stripe
    let sub = stripe
        .get_customer_subscription(&customer_id)
        .await
        .map_err(stripe_err)?
        .ok_or(AppError::not_found("Subscription"))?;

    if !sub.cancel_at_period_end {
        return Err(AppError::conflict(
            "Membership is not scheduled for cancellation",
        ));
    }

    // Reactivate in Stripe
    stripe
        .reactivate_subscription(&sub.id)
        .await
        .map_err(stripe_err)?;

    Ok(crate::responses::success_no_data(request_id))
}

/// POST /v1/memberships/billing-portal
/// Get a link to the Stripe billing portal
// SPEC-10.29.13: portal link
pub async fn billing_portal(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    // The row this request already read, else a query.
    let db_user = self_user(&req, &pool, user.0.sub).await?;

    let customer_id = db_user
        .stripe_customer_id
        .ok_or(AppError::not_found("No billing account found"))?;

    let url = stripe
        .create_billing_portal_session(&customer_id)
        .await
        .map_err(stripe_err)?;

    Ok(success(PortalResponse { url }, request_id))
}

/// GET /v1/memberships/payments
/// Get payment history from Stripe
// SPEC-10.29.14: invoice list limit
pub async fn get_payment_history(
    req: HttpRequest,
    user: AuthenticatedUser,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
    query: web::Query<PaginationQuery>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    // The row this request already read, else a query.
    let db_user = self_user(&req, &pool, user.0.sub).await?;

    let payments = if let Some(ref customer_id) = db_user.stripe_customer_id {
        let limit = query.per_page.map(|p| p.clamp(1, 100) as u64);
        // SPEC-1.4: invoices are read live from Stripe, never stored
        let invoices = stripe
            .list_customer_invoices(customer_id, limit)
            .await
            .map_err(stripe_err)?;
        invoices
            .into_iter()
            .map(|inv| StripePaymentResponse {
                id: inv.id,
                amount: inv.amount_paid,
                currency: inv.currency,
                status: inv.status,
                created: inv.created,
                invoice_pdf: inv.invoice_pdf,
            })
            .collect()
    } else {
        Vec::new()
    };

    Ok(success(payments, request_id))
}

#[derive(Debug, Deserialize)]
pub struct PaginationQuery {
    pub per_page: Option<i32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn price(id: &str, product_id: &str, active: bool) -> StripePriceResponse {
        StripePriceResponse {
            id: id.into(),
            product_id: product_id.into(),
            unit_amount: Some(100),
            currency: "usd".into(),
            recurring_interval: Some("month".into()),
            recurring_interval_count: Some(1),
            active,
        }
    }

    fn tier_config_with_products() -> TierConfig {
        let mut tc = TierConfig::from_env();
        tc.lifetime_product_id = Some("prod_life".into());
        tc.early_adopter_product_id = Some("prod_ea".into());
        tc.standard_product_id = Some("prod_std".into());
        tc
    }

    /// AC: three active prices on three different products, each
    /// matching one of `tc.{lifetime,early_adopter,standard}_product_id`; the
    /// no-`price_id` fallback must resolve to the one on `standard_product_id`,
    /// not whichever Stripe lists first.
    #[test]
    fn fallback_resolves_the_standard_products_price_not_the_first_active_one() {
        let tc = tier_config_with_products();
        let prices = vec![
            price("price_life", "prod_life", true),
            price("price_ea", "prod_ea", true),
            price("price_std", "prod_std", true),
        ];
        assert_eq!(
            standard_tier_fallback_price(&tc, &prices).unwrap(),
            "price_std"
        );
    }

    #[test]
    fn fallback_ignores_an_inactive_standard_price() {
        let tc = tier_config_with_products();
        let prices = vec![price("price_std_old", "prod_std", false)];
        assert!(standard_tier_fallback_price(&tc, &prices).is_err());
    }

    #[test]
    fn fallback_errors_when_no_standard_product_is_configured() {
        let tc = TierConfig::from_env();
        let prices = vec![price("price_std", "prod_std", true)];
        assert!(standard_tier_fallback_price(&tc, &prices).is_err());
    }

    fn tier_config_with_prices() -> TierConfig {
        let mut tc = TierConfig::from_env();
        tc.free_price_id = Some("price_life".into());
        tc.early_adopter_price_id = Some("price_ea".into());
        tc.standard_price_id = Some("price_std".into());
        tc.lifetime_slots = 10;
        tc.early_adopter_slots = 10;
        tc.lifetime_visible = true;
        tc.early_adopter_visible = true;
        tc.standard_visible = true;
        tc
    }

    #[test]
    fn checkout_refuses_the_lifetime_zero_price() {
        let tc = tier_config_with_prices();
        assert!(validate_checkout_price(&tc, "price_life", 0, 0).is_err());
    }

    #[test]
    fn checkout_refuses_an_unknown_price() {
        let tc = tier_config_with_prices();
        assert!(validate_checkout_price(&tc, "price_someone_else", 0, 0).is_err());
    }

    #[test]
    fn checkout_refuses_a_hidden_tier() {
        let mut tc = tier_config_with_prices();
        tc.early_adopter_visible = false;
        assert!(validate_checkout_price(&tc, "price_ea", 0, 0).is_err());
    }

    #[test]
    fn checkout_refuses_a_sold_out_early_adopter_tier() {
        let tc = tier_config_with_prices();
        assert!(validate_checkout_price(&tc, "price_ea", 0, 10).is_err());
    }

    #[test]
    fn checkout_accepts_a_visible_standard_price() {
        let tc = tier_config_with_prices();
        assert!(validate_checkout_price(&tc, "price_std", 0, 0).is_ok());
    }

    #[test]
    fn checkout_accepts_an_early_adopter_price_with_a_free_slot() {
        let tc = tier_config_with_prices();
        assert!(validate_checkout_price(&tc, "price_ea", 0, 5).is_ok());
    }
}
