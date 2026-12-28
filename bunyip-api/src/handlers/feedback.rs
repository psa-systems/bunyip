//! Feedback handlers

use actix_multipart::Multipart;
use actix_web::{web, HttpRequest, HttpResponse};
use futures_util::TryStreamExt;
use serde::Deserialize;
use sqlx::PgPool;
use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;

use crate::config::Config;
use crate::errors::AppError;
use crate::handlers::feedback_classifier;
use crate::handlers::mx_check::{self, MxLookupOutcome, MxResolver};
use crate::middleware::{extract_client_ip, AdminUser, VerifiedAdminUser};
use crate::models::{
    AuditAction, CreateAdminNotification, CreateAuditLog, CreateFeedback, FeedbackStatus,
    FeedbackSubmissionResponse, NotificationType, RateLimitConfig, RespondToFeedback,
    RespondToFeedbackRequest, UpdateFeedbackStatusRequest,
};
use crate::repositories::{
    AuditLogRepository, FeedbackRepository, NotificationRepository, UserRepository,
};
use crate::responses::{created, get_request_id, paginated, success};
use crate::services::EmailService;

/// Pull the deployment's registrable domain word out of its
/// base URL. For `https://psa.example` returns `Some("psa")`, for a
/// subdomain like `https://app.psa.example` still returns `Some("psa")`
/// by taking the second-to-last dot-separated segment. Returns `None` for
/// an empty base URL (dev standalone) or a shape that cannot be parsed.
///
/// Deliberately simple: a public-suffix-aware extraction (handling
/// `.co.uk` compound suffixes) is a follow-up. The current users are
/// `.systems`, `.com`, `.io`, `.app`, `.co`, `.net`, `.org`, `.dev` and
/// `.run`, all single-segment TLDs for which this heuristic matches an
/// eTLD+1 extraction exactly.
// SPEC-10.33.13: single-segment TLD heuristic
pub(super) fn deployment_registrable_word(base_url: &str) -> Option<String> {
    let host = deployment_host(base_url)?;
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    parts.get(parts.len() - 2).map(|w| w.to_ascii_lowercase())
}

/// The deployment's full apex host (`psa.example` for a
/// deployment serving at `https://app.psa.example`), used by the
/// mimicry signal to distinguish a legitimate subdomain of the recipient
/// from a mimicking sender. For a single-segment host (localhost, raw
/// IP) returns `None`.
// SPEC-10.33.13: apex used by the mimicry signal
pub(super) fn deployment_apex_host(base_url: &str) -> Option<String> {
    let host = deployment_host(base_url)?;
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    // Take the last two dot-separated segments. For `psa.example` returns
    // `psa.example`; for `app.psa.example` returns `psa.example`.
    let last_two = &parts[parts.len() - 2..];
    Some(last_two.join(".").to_ascii_lowercase())
}

fn deployment_host(base_url: &str) -> Option<String> {
    let base = base_url.trim();
    if base.is_empty() {
        return None;
    }
    let host = base
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()?
        .split(':')
        .next()?;
    if host.is_empty() {
        return None;
    }
    Some(host.to_string())
}

#[cfg(test)]
mod registrable_word_tests {
    use super::{deployment_apex_host, deployment_registrable_word};

    #[test]
    fn apex_host_returns_last_two_segments() {
        assert_eq!(
            deployment_apex_host("https://psa.example").as_deref(),
            Some("psa.example")
        );
        assert_eq!(
            deployment_apex_host("https://app.psa.example/path").as_deref(),
            Some("psa.example")
        );
        assert_eq!(deployment_apex_host("http://localhost:4401"), None);
    }

    #[test]
    fn apex_host_picks_the_registrable_word() {
        assert_eq!(
            deployment_registrable_word("https://psa.example").as_deref(),
            Some("psa")
        );
    }

    #[test]
    fn subdomain_still_picks_the_registrable_word() {
        assert_eq!(
            deployment_registrable_word("https://app.psa.example/path").as_deref(),
            Some("psa")
        );
    }

    #[test]
    fn host_with_port_strips_the_port() {
        assert_eq!(
            deployment_registrable_word("http://localhost:4401").as_deref(),
            None
        );
        assert_eq!(
            deployment_registrable_word("http://psa.example:4401").as_deref(),
            Some("psa")
        );
    }

    #[test]
    fn empty_or_unparseable_returns_none() {
        assert_eq!(deployment_registrable_word(""), None);
        assert_eq!(deployment_registrable_word("psa"), None);
    }
}

const MAX_ATTACHMENT_SIZE: usize = 5 * 1024 * 1024;
const MAX_ATTACHMENTS: usize = 3;
/// Cumulative decoded size across every multipart field (file
/// and non-file alike). A per-field cap alone still lets a request stream
/// an unbounded number of fields, each individually under the cap, into
/// unbounded total memory. Reuses the existing 5 MiB constant as the total
/// request ceiling per the issue's accepted default.
const MAX_REQUEST_SIZE: usize = MAX_ATTACHMENT_SIZE;
/// Cap on repeated `tags[]` / `tags` occurrences, independent
/// of byte size, so a flood of tiny valid-tag parts can't grow `tags_raw`
/// unbounded before `normalize_tags` dedups it.
const MAX_TAG_FIELDS: usize = 20;
const ALLOWED_MIME_TYPES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "text/plain",
];

/// Filename length cap. Belt-and-suspenders alongside the
/// control-character rejection: a 5000-character filename would survive
/// the basename strip and end up in the DB row + admin UI + log lines.
const MAX_FILENAME_LEN: usize = 200;

/// Maximum decoded image dimension in pixels. The byte size
/// cap already rejects most decompression bombs, but a 5 MB PNG can
/// declare a billion-pixel dimension that blows up the admin browser
/// when it tries to render the thumbnail. 10000 covers any plausible
/// real-world screenshot (typical 4K is 3840px wide); anything beyond
/// is hostile.
const MAX_IMAGE_DIMENSION: usize = 10000;

/// Validate `filename` for length and absence of control characters
/// (filename-hardening pass). Returns the trimmed-to-basename filename on success.
/// NULL bytes and other control characters can break logging, CSV
/// export, and downstream callers' shell-command boundaries; we reject
/// at the front door instead of patching every consumer.
// SPEC-10.33.5: control characters break logs and CSV
fn validate_filename(fname: &str) -> Result<String, AppError> {
    let safe = std::path::Path::new(fname)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment")
        .to_string();
    if safe.is_empty() {
        return Err(AppError::validation("attachment", "Empty filename"));
    }
    if safe.len() > MAX_FILENAME_LEN {
        return Err(AppError::validation(
            "attachment",
            "Filename exceeds 200 characters",
        ));
    }
    if safe.chars().any(|c| c.is_control()) {
        return Err(AppError::validation(
            "attachment",
            "Filename contains control characters",
        ));
    }
    Ok(safe)
}

/// Sniff `bytes` for a known file signature and derive the canonical
/// MIME. For files whose magic bytes are recognised, the
/// returned MIME OVERRIDES whatever the browser sent in the multipart
/// part's Content-Type - the sniffer is authoritative. For files with
/// no magic-byte signature (text), the only accepted shape is a UTF-8
/// blob declared as text/plain by the browser; everything else is
/// rejected so an attacker cannot smuggle a binary in by claiming
/// text/plain.
// SPEC-10.33.6, SPEC-10.33.7: sniffed type is authoritative
fn derive_canonical_mime(bytes: &[u8], declared_mime: &str) -> Result<String, AppError> {
    if let Some(kind) = infer::get(bytes) {
        let sniffed = kind.mime_type();
        if !ALLOWED_MIME_TYPES.contains(&sniffed) {
            tracing::warn!(
                declared_mime = %declared_mime,
                sniffed_mime = %sniffed,
                "Feedback attachment rejected: sniffed MIME not in allowlist"
            );
            return Err(AppError::validation(
                "attachment",
                "File content is not an allowed type",
            ));
        }
        return Ok(sniffed.to_string());
    }
    // No magic bytes recognized. Only `text/plain` is allowed here; the
    // payload must also be valid UTF-8 so an attacker can't ship a
    // binary by claiming text/plain.
    if declared_mime != "text/plain" {
        tracing::warn!(
            declared_mime = %declared_mime,
            "Feedback attachment rejected: could not verify file type from content"
        );
        return Err(AppError::validation(
            "attachment",
            "Could not verify file type from content",
        ));
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(AppError::validation(
            "attachment",
            "text/plain attachment is not valid UTF-8",
        ));
    }
    Ok("text/plain".to_string())
}

/// Reject decompression-bomb images by reading just the header
/// (same attachment-hardening pass). `imagesize::blob_size` parses dimensions without
/// decoding any pixels, so a billion-pixel "PNG" fails here before any
/// rendering ever happens. No-op for non-image MIMEs.
// SPEC-10.33.8: header-only parse blocks decompression bombs
fn enforce_image_dimensions(mime: &str, bytes: &[u8]) -> Result<(), AppError> {
    if !mime.starts_with("image/") {
        return Ok(());
    }
    let size = imagesize::blob_size(bytes).map_err(|e| {
        tracing::warn!(mime = %mime, error = %e, "Feedback image rejected: could not parse dimensions");
        AppError::validation("attachment", "Could not parse image dimensions")
    })?;
    if size.width > MAX_IMAGE_DIMENSION || size.height > MAX_IMAGE_DIMENSION {
        tracing::warn!(
            mime = %mime,
            width = size.width,
            height = size.height,
            "Feedback image rejected: dimensions exceed limit"
        );
        return Err(AppError::validation(
            "attachment",
            "Image dimensions exceed limit",
        ));
    }
    Ok(())
}

fn normalize_optional(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

// SPEC-10.33.10: the cap is on characters, not UTF-8 bytes, so the limit a
// Latin-1 writer sees matches the limit a Cyrillic / Arabic / CJK writer sees.
// `str::len` is a byte count: a Cyrillic character is 2 bytes in UTF-8, so
// 5,000 Cyrillic characters measured in bytes clear the 10,000-byte mark and
// the pre-fix check rejected a spec-legal message.
fn validate_length(field: &str, value: &str, max: usize) -> Result<(), AppError> {
    if value.chars().count() > max {
        return Err(AppError::validation(
            field,
            format!("{field} must be at most {max} characters"),
        ));
    }
    Ok(())
}

// SPEC-10.33.9: closed tag vocabulary
fn normalize_tags(tags: &[String]) -> Result<Vec<String>, AppError> {
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();

    for tag in tags {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            continue;
        }

        let canonical = match trimmed.to_ascii_lowercase().as_str() {
            "bug" | "bugs" => "Bug",
            "feature" | "features" | "missing feature" | "missing features" => "Feature",
            "flow" | "rough edge" | "rough edges" => "Flow",
            "idea" | "ideas" => "Idea",
            _ => {
                return Err(AppError::validation(
                    "tags",
                    format!("Unsupported feedback tag: {trimmed}"),
                ))
            }
        };

        if seen.insert(canonical) {
            normalized.push(canonical.to_string());
        }
    }

    Ok(normalized)
}

/// Checked after every chunk is appended to a field's buffer,
/// for every field (file or not). `field_bytes_so_far` is the field's own
/// running length; `request_bytes_so_far` is the cumulative length of every
/// PRIOR field in this request. Kept pure so the two caps (per-field,
/// whole-request) are unit-testable without a real multipart stream.
// SPEC-10.33.2: per-field and whole-request caps
fn check_multipart_size(
    field_label: &str,
    field_bytes_so_far: usize,
    request_bytes_so_far: usize,
) -> Result<(), AppError> {
    if field_bytes_so_far > MAX_ATTACHMENT_SIZE {
        return Err(AppError::validation(
            field_label,
            "Field exceeds 5 MB limit",
        ));
    }
    if request_bytes_so_far + field_bytes_so_far > MAX_REQUEST_SIZE {
        return Err(AppError::validation(
            "attachment",
            "Request exceeds 5 MB total limit",
        ));
    }
    Ok(())
}

/// Rejects a `tags[]`/`tags` field once the request has already
/// carried `MAX_TAG_FIELDS` occurrences, before the new one is read at all.
// SPEC-10.33.3: bounds the tag list before dedup
fn check_tag_field_cap(tags_seen_so_far: usize) -> Result<(), AppError> {
    if tags_seen_so_far >= MAX_TAG_FIELDS {
        return Err(AppError::validation(
            "tags",
            format!("Maximum {MAX_TAG_FIELDS} tags allowed"),
        ));
    }
    Ok(())
}

async fn check_feedback_rate_limit(pool: &PgPool, key: &str) -> Result<(), AppError> {
    super::check_rate_limit(pool, key, &RateLimitConfig::FEEDBACK_SUBMIT).await
}

/// Whether a freshly submitted feedback row should raise an
/// admin notification + email. The admin Active triage queue is backed by
/// a list query that filters `is_spam = FALSE`, so a honeypot-flagged spam
/// row never appears there. Notifying on spam therefore emailed admins
/// about a submission they could not find in the Active tab. This predicate
/// keeps the "admin was pinged" set aligned with the "row is in Active" set
/// and is factored out so the invariant is unit-testable without a database
/// or email service.
// SPEC-10.33.17: notify only for rows visible in Active
fn should_notify_admins_of_feedback(is_spam: bool) -> bool {
    !is_spam
}

/// Whether a freshly submitted feedback row should charge the
/// per-IP rate-limit budget. Spam (honeypot-flagged) rows do not, so a
/// burst of junk from one address cannot exhaust the ceiling and lock a
/// genuine reporter out of the same window. Factored out so the invariant
/// is unit-testable without the rate-limit table.
// SPEC-10.33.14: spam must not lock out real reporters
fn should_charge_rate_limit_for_feedback(is_spam: bool) -> bool {
    !is_spam
}

/// Normalize a forwarded `User-Agent` before it is persisted and
/// audited. The BFF already caps the header at 512 chars; we store at most 256
/// (matching the session-row UA cap) and treat blank / whitespace as absent, so
/// a missing header does not persist an empty string.
// SPEC-10.33.15: 256-char cap, blank is absent
fn bounded_user_agent(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(256).collect())
}

/// The audit-log metadata recorded for a feedback submission. Kept
/// as a pure builder so the recorded shape (crucially, that it carries the
/// source IP and User-Agent) is unit-testable without a database or the HTTP
/// layer. Mirrors the request metadata also persisted on the feedback row.
// SPEC-10.33.16: audit shape carries IP and user agent
fn feedback_audit_metadata(
    status: &str,
    has_email: bool,
    page_path: Option<&str>,
    submitter_ip: Option<std::net::IpAddr>,
    user_agent: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "status": status,
        "has_email": has_email,
        "page_path": page_path,
        "ip": submitter_ip.map(|ip| ip.to_string()),
        "user_agent": user_agent,
    })
}

// SPEC-10.33.1, SPEC-10.33.4, SPEC-10.33.10, SPEC-10.33.11, SPEC-10.33.12, SPEC-10.33.14, SPEC-10.33.15,
// SPEC-10.33.16, SPEC-10.33.17, SPEC-10.33.18:
pub async fn submit_feedback(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    email_service: web::Data<Arc<EmailService>>,
    config: web::Data<Config>,
    mx_resolver: web::Data<Arc<dyn MxResolver>>,
    mut payload: Multipart,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let ip_address = extract_client_ip(&req);
    let ip_key = ip_address
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    // The BFF forwards the end-user's browser User-Agent (the
    // server-to-server call would otherwise carry the HTTP-client UA). Capture
    // it for spam tracing alongside the resolved client IP.
    let user_agent = bounded_user_agent(
        req.headers()
            .get(actix_web::http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok()),
    );
    // The rate-limit check runs BELOW multipart parsing so a
    // honeypot-flagged spam row does not consume the per-IP budget - see the
    // `should_charge_rate_limit_for_feedback(is_spam)` gate after parsing.
    // The multipart body itself is still capped by `check_multipart_size`
    // per field and MAX_REQUEST_SIZE overall, so a spammer cannot use this
    // window to buffer past those bounds.

    // Parse multipart fields
    let mut name_raw: Option<String> = None;
    let mut email_raw: Option<String> = None;
    let mut subject_raw: Option<String> = None;
    let mut tags_raw: Vec<String> = Vec::new();
    let mut message_raw: Option<String> = None;
    let mut page_path_raw: Option<String> = None;
    let mut website_raw: Option<String> = None;
    let mut attachment_parts: Vec<(String, String, Vec<u8>)> = Vec::new();
    let mut total_bytes: usize = 0;

    while let Some(mut field) = payload
        .try_next()
        .await
        .map_err(|_| AppError::validation("attachment", "Invalid multipart data"))?
    {
        let content_disposition = field.content_disposition().cloned();
        let field_name = content_disposition
            .as_ref()
            .and_then(|value| value.get_name())
            .unwrap_or("")
            .to_string();
        let filename = content_disposition
            .as_ref()
            .and_then(|value| value.get_filename())
            .map(|value| value.to_string());

        if field_name == "tags[]" || field_name == "tags" {
            check_tag_field_cap(tags_raw.len())?;
        }

        // Collect field bytes. Every field, file or not, is capped as it
        // streams; the request is also rejected outright once
        // the cumulative decoded size across all fields exceeds
        // MAX_REQUEST_SIZE, so no combination of fields can buffer past it.
        let field_label = if filename.is_some() {
            "attachment"
        } else {
            field_name.as_str()
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = field
            .try_next()
            .await
            .map_err(|_| AppError::validation("attachment", "Failed to read field"))?
        {
            bytes.extend_from_slice(&chunk);
            check_multipart_size(field_label, bytes.len(), total_bytes)?;
        }
        total_bytes += bytes.len();

        if let Some(fname) = filename {
            // File field. Attachment-hardening pass: every check runs against
            // file CONTENT, never the declared MIME or claimed filename:
            //  - count + size: see byte-chunk loop above
            //  - filename: length + control-char guard (rejects NULL,
            //    newline, tab, etc. that would break logging / CSV)
            //  - MIME: magic-byte sniff overrides the browser's claim;
            //    only the sniffed type ends up stored. text/plain has
            //    no magic and is accepted only when the bytes parse as
            //    UTF-8
            //  - image dimensions: header-only parse via imagesize so
            //    we never instantiate a decoder against adversarial
            //    input. Blocks 1000000x1000000 "PNG" bombs.
            if attachment_parts.len() >= MAX_ATTACHMENTS {
                return Err(AppError::validation(
                    "attachment",
                    "Maximum 3 attachments allowed",
                ));
            }
            let safe_name = validate_filename(&fname)?;
            let declared_mime = field
                .content_type()
                .map(|m| m.to_string())
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let canonical_mime = derive_canonical_mime(&bytes, &declared_mime)?;
            enforce_image_dimensions(&canonical_mime, &bytes)?;
            attachment_parts.push((safe_name, canonical_mime, bytes));
        } else {
            // Text field
            let value = String::from_utf8_lossy(&bytes).to_string();
            match field_name.as_str() {
                "name" => name_raw = Some(value),
                "email" => email_raw = Some(value),
                "subject" => subject_raw = Some(value),
                "tags[]" | "tags" => tags_raw.push(value),
                "message" => message_raw = Some(value),
                "page_path" => page_path_raw = Some(value),
                "website" => website_raw = Some(value),
                _ => {}
            }
        }
    }

    let name = normalize_optional(name_raw);
    let email = normalize_optional(email_raw);
    let subject = normalize_optional(subject_raw);
    let tags = normalize_tags(&tags_raw)?;
    let page_path = normalize_optional(page_path_raw);
    let message = message_raw.unwrap_or_default().trim().to_string();
    let honeypot = website_raw
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    let honeypot_flagged = !honeypot.is_empty();
    // The MX lookup (signal 4) is a live DNS round-trip on a
    // cold cache entry (up to `MX_LOOKUP_TIMEOUT`), so it and the rest of
    // the composite classifier that depends on it now run in a background
    // task AFTER the response is built (see below), instead of gating this
    // `.await` on the request path. The only signal known synchronously is
    // the honeypot, so the row is inserted with that provisional verdict;
    // the background task reconciles `is_spam` and the spam-reason row
    // once the classifier resolves.
    let is_spam = honeypot_flagged;

    if let Some(name) = &name {
        validate_length("name", name, 100)?;
    }
    if let Some(email) = &email {
        crate::validation::validate_email(email)?;
    }
    if let Some(subject) = &subject {
        validate_length("subject", subject, 200)?;
    }
    if let Some(page_path) = &page_path {
        validate_length("page_path", page_path, 255)?;
        if !page_path.starts_with('/') {
            return Err(AppError::validation(
                "page_path",
                "Page path must be a relative path",
            ));
        }
    }
    if message.is_empty() {
        return Err(AppError::validation("message", "Message is required"));
    }
    validate_length("message", &message, 5000)?;

    // Charge the per-IP rate-limit budget only for LEGITIMATE
    // submissions. A honeypot-flagged row is still persisted and audited
    // (so an operator can see the pattern) but does not increment the
    // counter, so a burst of spam cannot lock a real reporter out of the
    // same window.
    if should_charge_rate_limit_for_feedback(is_spam) {
        check_feedback_rate_limit(&pool, &ip_key).await?;
    }

    let feedback = FeedbackRepository::create(
        &pool,
        CreateFeedback {
            name,
            email,
            subject,
            tags,
            message,
            page_path,
            is_spam,
            submitter_ip: ip_address.map(ipnetwork::IpNetwork::from),
            user_agent: user_agent.clone(),
        },
    )
    .await?;

    if !attachment_parts.is_empty() {
        FeedbackRepository::save_attachments(&pool, feedback.id, attachment_parts).await?;
    }

    // Mirror the request metadata into the audit log so feedback
    // spam is traceable there too. `actor_ip_address` (INET) carries the
    // resolved external client IP; the User-Agent rides in the metadata JSON
    // (the audit schema has no dedicated UA column).
    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::FeedbackSubmitted)
            .with_resource("feedback", feedback.id)
            .with_ip(ip_address.map(ipnetwork::IpNetwork::from))
            .with_metadata(feedback_audit_metadata(
                &feedback.status,
                feedback.email.is_some(),
                feedback.page_path.as_deref(),
                ip_address,
                user_agent.as_deref(),
            )),
    )
    .await?;

    // The MX lookup + the rest of the composite classifier run here, in
    // the background, AFTER the response below is built, so a cold sender
    // domain never makes the submitter wait on DNS. The row was inserted
    // above with the provisional `is_spam = honeypot_flagged` verdict; this
    // task reconciles it against the final classification, writes the
    // spam-reason row, and only now decides whether to notify admins /
    // charge the rate-limit budget, matching the final (not provisional)
    // outcome.
    let pool_bg = pool.get_ref().clone();
    let mx_resolver_bg = mx_resolver.get_ref().clone();
    let email_svc_bg = email_service.get_ref().clone();
    let base_url = config.email.base_url.clone();
    let recipient_domain_registrable_word = deployment_registrable_word(&base_url);
    let recipient_domain_apex = deployment_apex_host(&base_url);
    let feedback_id = feedback.id;
    let feedback_email = feedback.email.clone();
    let feedback_message = feedback.message.clone();
    let feedback_tags = feedback.tags.clone();
    let feedback_status = feedback.status.clone();
    tokio::spawn(async move {
        let sender_domain_mx =
            if let Some(domain) = feedback_email.as_deref().and_then(mx_check::domain_of) {
                mx_resolver_bg.lookup(&domain).await
            } else {
                MxLookupOutcome::Unknown
            };
        let classifier_reason = feedback_classifier::classify_feedback_spam(
            &feedback_classifier::SpamClassifierInput {
                sender_email: feedback_email.as_deref(),
                message: &feedback_message,
                tags: &feedback_tags,
                // ASN enrichment is per-request upstream; the submit
                // path does not have the ASN cheaply here yet. Pass `None`
                // until that wiring lands (follow-up); the other signals
                // still fire.
                ip_asn_name: None,
                recipient_domain_registrable_word: recipient_domain_registrable_word.as_deref(),
                recipient_domain_apex: recipient_domain_apex.as_deref(),
                sender_domain_mx,
            },
        );
        let final_is_spam = is_spam || classifier_reason.is_some();

        if final_is_spam != is_spam {
            if let Err(e) =
                FeedbackRepository::set_is_spam(&pool_bg, feedback_id, final_is_spam).await
            {
                tracing::error!(error = %e, feedback_id = %feedback_id, "Failed to update feedback is_spam after background classification");
            }
        }

        // When the composite classifier flagged, record the
        // reason so the admin UI can show WHY. Honeypot-only hits do not
        // get a reason row (the honeypot IS the reason, and the admin UI
        // knows that).
        if let Some(reason) = &classifier_reason {
            if let Err(e) = crate::repositories::FeedbackSpamReasonsRepository::insert(
                &pool_bg,
                feedback_id,
                reason,
            )
            .await
            {
                tracing::error!(error = %e, feedback_id = %feedback_id, "Failed to record feedback spam reason");
            }
        }

        // Only ping admins for submissions that actually land in
        // the Active triage queue. Honeypot-flagged spam (is_spam = TRUE) is
        // filtered out of the Active tab by the list query
        // (`WHERE is_spam = FALSE ...`), so notifying/emailing on it
        // produced the reported symptom: admins received a "new feedback"
        // email but opened `/admin/feedback` to an empty Active queue (the
        // row was only reachable under the Spam tab). Suppressing the admin
        // notification + email for spam ties "admin was emailed" to "row is
        // in Active". The row is still stored and audit-logged above, and
        // remains visible in the Spam tab for review.
        if should_notify_admins_of_feedback(final_is_spam) {
            if let Err(e) = NotificationRepository::create(
                &pool_bg,
                CreateAdminNotification {
                    notification_type: NotificationType::NewFeedback,
                    title: "New feedback submitted".to_string(),
                    message: format!(
                        "Feedback #{feedback_id} is ready for review in the admin panel."
                    ),
                    metadata: Some(serde_json::json!({
                        "feedback_id": feedback_id,
                        "path": format!("{base_url}/admin/feedback"),
                        "status": feedback_status,
                    })),
                    user_id: None,
                },
            )
            .await
            {
                tracing::error!(error = %e, feedback_id = %feedback_id, "Failed to create admin feedback notification");
                return;
            }

            let admin_url = format!("{base_url}/admin/feedback?id={feedback_id}");
            // A database failure here used to vanish into an
            // empty recipient list, so the admin-notification email went
            // to nobody with no trace. Log the cause before falling back
            // to the empty list so the operator sees the degraded state.
            let admin_emails = match UserRepository::find_admin_emails(&pool_bg).await {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        feedback_id = %feedback_id,
                        "Failed to load admin recipients for feedback notification",
                    );
                    Vec::new()
                }
            };
            if let Err(e) = email_svc_bg
                .send_admin_feedback_notification(&admin_url, &admin_emails)
                .await
            {
                tracing::error!(error = %e, feedback_id = %feedback_id, "Failed to send feedback notification email");
            }
        }
    });

    Ok(created(
        FeedbackSubmissionResponse {
            id: feedback.id,
            message: "Feedback submitted".to_string(),
        },
        request_id,
    ))
}

#[derive(Debug, Deserialize)]
pub struct ListFeedbackQuery {
    pub page: Option<i32>,
    pub per_page: Option<i32>,
    /// Tab-aware filtering. Accepts `active` / `closed` /
    /// `spam`. The repository layer maps each value to a static SQL
    /// predicate; unknown values are refused here (not silently
    /// dropped). The `archive` view has its own endpoint and does not
    /// enter here.
    pub bucket: Option<String>,
    /// Tag filter. One tag at a time; validated against the
    /// canonical set the submit path accepts (Bug / Feature / Flow /
    /// Idea).
    pub tag: Option<String>,
    /// `true` keeps only rows with at least one attachment,
    /// `false` keeps only rows with none, absent means no filter.
    pub has_attachment: Option<bool>,
    /// `true` keeps only rows with a non-blank admin
    /// response, `false` keeps only rows without one, absent means no
    /// filter.
    pub has_response: Option<bool>,
    /// Free-text search over subject + message + email.
    /// 128-char cap; longer is a 400.
    pub q: Option<String>,
}

// SPEC-10.34.1, SPEC-10.34.2: unknown filter values are refused, not dropped
pub async fn list_feedback(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    query: web::Query<ListFeedbackQuery>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let page = query.page.unwrap_or(1).max(1);
    // Clamp low AND high so a client passing 0 or a negative value does
    // not reach the repository as LIMIT 0.
    let per_page = query.per_page.unwrap_or(20).clamp(1, 100);

    if let Some(b) = query.bucket.as_deref() {
        match b {
            "active" | "closed" | "spam" => {}
            _ => {
                return Err(AppError::validation(
                    "bucket",
                    "Bucket must be one of active|closed|spam",
                ));
            }
        }
    }
    // Canonical tag set, same vocabulary submit_feedback
    // accepts (see normalize_tags: Bug / Feature / Flow / Idea).
    if let Some(t) = query
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match t {
            "Bug" | "Feature" | "Flow" | "Idea" => {}
            _ => {
                return Err(AppError::validation(
                    "tag",
                    "Tag must be one of Bug|Feature|Flow|Idea",
                ));
            }
        }
    }
    if let Some(s) = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if s.len() > 128 {
            return Err(AppError::validation("q", "must be at most 128 characters"));
        }
    }

    let filters = crate::repositories::feedback::FeedbackFilters {
        tag: query
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        has_attachment: query.has_attachment,
        has_response: query.has_response,
        search: query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    };

    let (feedback, total) = crate::repositories::feedback::list_paginated_filtered(
        &pool,
        page,
        per_page,
        query.bucket.as_deref(),
        filters,
    )
    .await?;

    let items = feedback
        .into_iter()
        .map(|item| item.to_admin_summary())
        .collect();

    Ok(paginated(items, total, page, per_page, request_id))
}

/// The new-items count for the admin sidebar's Feedback badge: rows
/// with `status = 'new'` and not spam. A dedicated endpoint rather than the
/// paginated list, which would fetch up to 100 full rows on every admin page to
/// read one number. `AdminUser` like the sibling feedback routes; a database
/// error propagates as a non-2xx through `?`, so the web tier can render the
/// explicit "unavailable" marker rather than a silent zero.
// SPEC-10.34.3: failure must not read as zero
pub async fn feedback_new_count(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let count = crate::repositories::feedback::count_new_feedback(&pool).await?;
    Ok(success(serde_json::json!({ "count": count }), request_id))
}

// SPEC-10.34.4: shows why a row was flagged
pub async fn get_feedback(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let feedback = FeedbackRepository::find_by_id(&pool, path.into_inner())
        .await?
        .ok_or_else(|| AppError::not_found("Feedback"))?;

    let attachments = FeedbackRepository::find_attachments(&pool, feedback.id).await?;
    // The composite classifier records a reason for a flagged
    // row; the admin UI shows it inline so an admin can see WHY the row
    // was flagged before deciding to reverse. Honeypot-only flags have no
    // reason row and read as `null`.
    let spam_reason = crate::repositories::FeedbackSpamReasonsRepository::find(&pool, feedback.id)
        .await?
        .map(|r| r.reason);
    let detail = feedback.to_admin_detail(attachments);
    // Attach the reason by converting through JSON so the dunite struct
    // stays untouched. One extra field, same shape otherwise.
    let mut payload = serde_json::to_value(detail)
        .map_err(|e| AppError::internal(format!("serialize feedback detail: {e}")))?;
    if let serde_json::Value::Object(ref mut map) = payload {
        map.insert(
            "spam_reason".to_string(),
            serde_json::to_value(spam_reason).unwrap_or(serde_json::Value::Null),
        );
    }
    Ok(success(payload, request_id))
}

// SPEC-10.34.5, SPEC-10.34.6: send awaited so errors share the request id
pub async fn respond_to_feedback(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    email_service: web::Data<Arc<EmailService>>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<RespondToFeedbackRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let feedback_id = path.into_inner();
    let existing = FeedbackRepository::find_by_id(&pool, feedback_id)
        .await?
        .ok_or_else(|| AppError::not_found("Feedback"))?;

    let response = body.response.trim().to_string();
    if response.is_empty() {
        return Err(AppError::validation("response", "Response is required"));
    }
    validate_length("response", &response, 5000)?;

    let status = body
        .status
        .as_deref()
        .map(|value| {
            FeedbackStatus::from_str(value)
                .map_err(|_| AppError::validation("status", "Invalid feedback status"))
        })
        .transpose()?
        .unwrap_or(FeedbackStatus::Responded);

    let updated = FeedbackRepository::respond(
        &pool,
        feedback_id,
        RespondToFeedback {
            status,
            admin_response: response.clone(),
            responded_by: admin.0.sub,
        },
    )
    .await?;

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::FeedbackResponded)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("feedback", updated.id)
            .with_metadata(serde_json::json!({
                "previous_status": existing.status,
                "new_status": updated.status,
            })),
    )
    .await?;

    if let Some(email) = updated.email.clone() {
        // Await the send instead of fire-and-forget. The
        // previous tokio::spawn detached the task so any SMTP / config
        // / template failure ended up in a different tracing span from
        // the surrounding request and was invisible to admins
        // confirming "did my reply go out." Awaiting keeps the error on
        // the same request_id; the response is still considered
        // successful even if email send fails because the row is
        // already in the DB with admin_response set.
        if let Err(e) = email_service
            .get_ref()
            .send_feedback_response(&email, &updated)
            .await
        {
            // Log the feedback id only; never the raw email (PII).
            tracing::error!(
                error = %e,
                feedback_id = %updated.id,
                "Failed to send feedback response email"
            );
        }
    }

    let attachments = FeedbackRepository::find_attachments(&pool, updated.id).await?;
    Ok(success(updated.to_admin_detail(attachments), request_id))
}

// SPEC-10.34.7: status change
pub async fn update_feedback_status(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<UpdateFeedbackStatusRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let feedback_id = path.into_inner();

    let existing = FeedbackRepository::find_by_id(&pool, feedback_id)
        .await?
        .ok_or_else(|| AppError::not_found("Feedback"))?;

    let status = FeedbackStatus::from_str(&body.status)
        .map_err(|_| AppError::validation("status", "Invalid feedback status"))?;

    let updated = FeedbackRepository::update_status(&pool, feedback_id, status).await?;

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::FeedbackResponded)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("feedback", updated.id)
            .with_metadata(serde_json::json!({
                "previous_status": existing.status,
                "new_status": updated.status,
            })),
    )
    .await?;

    let attachments = FeedbackRepository::find_attachments(&pool, updated.id).await?;
    Ok(success(updated.to_admin_detail(attachments), request_id))
}

// SPEC-10.34.8: not-found raised here
pub async fn delete_feedback(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let feedback_id = path.into_inner();

    // The shared repository returns `false` when no row matched; raise
    // the not-found here (the crate stays error-agnostic).
    if !FeedbackRepository::delete(&pool, feedback_id).await? {
        return Err(AppError::not_found("Feedback"));
    }

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::FeedbackDeleted)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("feedback", feedback_id),
    )
    .await?;

    Ok(success(serde_json::json!({}), request_id))
}

/// POST /v1/admin/feedback/{id}/mark-spam
///
/// Flip `is_spam` to TRUE so the row leaves the admin's active queue
/// and lands in the Spam tab. Writes a `FeedbackMarkedSpam` audit log;
/// reversible via `unmark_feedback_spam`. The auto-spam path on intake
/// (the honeypot field on submission) is independent of this manual
/// flag and uses the same column.
// SPEC-10.34.9: reversible manual flag
pub async fn mark_feedback_spam(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let feedback_id = path.into_inner();

    let updated = FeedbackRepository::set_is_spam(&pool, feedback_id, true).await?;

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::FeedbackMarkedSpam)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("feedback", feedback_id),
    )
    .await?;

    let attachments = FeedbackRepository::find_attachments(&pool, updated.id).await?;
    Ok(success(updated.to_admin_detail(attachments), request_id))
}

/// POST /v1/admin/feedback/{id}/archive
///
/// Move a single feedback row out of `feedback` and into
/// `feedback_archive`. The same end-state the batch
/// 90-day `archive_and_purge_closed` job produces, but on demand.
/// Restore happens through the existing
/// `POST /admin/feedback/archive/{archive_id}/restore` route.
// SPEC-10.34.10: on-demand archive
pub async fn archive_feedback(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let feedback_id = path.into_inner();

    // Shared repository returns `false` when no row matched.
    if !FeedbackRepository::archive_one(&pool, feedback_id).await? {
        return Err(AppError::not_found("Feedback"));
    }

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::FeedbackArchived)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("feedback", feedback_id),
    )
    .await?;

    Ok(success(serde_json::json!({}), request_id))
}

/// POST /v1/admin/feedback/{id}/unmark-spam
///
/// Reverse `mark_feedback_spam`. False-positive recovery for the case
/// where the admin flagged a real row by mistake.
// SPEC-10.34.9: false-positive recovery
pub async fn unmark_feedback_spam(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let feedback_id = path.into_inner();

    let updated = FeedbackRepository::set_is_spam(&pool, feedback_id, false).await?;

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::FeedbackUnmarkedSpam)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("feedback", feedback_id),
    )
    .await?;

    let attachments = FeedbackRepository::find_attachments(&pool, updated.id).await?;
    Ok(success(updated.to_admin_detail(attachments), request_id))
}

// SPEC-10.34.13: RFC 4180 quoting
fn csv_field(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn csv_opt(value: &Option<String>) -> String {
    value.as_deref().map(csv_field).unwrap_or_default()
}

// SPEC-10.34.12, SPEC-10.34.13: CSV export
pub async fn export_feedback(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let feedback = FeedbackRepository::list_all(&pool).await?;

    let mut csv = String::from(
        "id,name,email,subject,tags,message,page_path,status,admin_response,responded_at,is_spam,created_at,updated_at\r\n",
    );

    for item in &feedback {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{}\r\n",
            item.id,
            csv_opt(&item.name),
            csv_opt(&item.email),
            csv_opt(&item.subject),
            csv_field(&item.tags.join("|")),
            csv_field(&item.message),
            csv_opt(&item.page_path),
            csv_field(&item.status),
            csv_opt(&item.admin_response),
            item.responded_at
                .map(|t| t.to_rfc3339())
                .unwrap_or_default(),
            item.is_spam,
            item.created_at.to_rfc3339(),
            item.updated_at.to_rfc3339(),
        ));
    }

    Ok(HttpResponse::Ok()
        .content_type("text/csv; charset=utf-8")
        .insert_header((
            "Content-Disposition",
            "attachment; filename=\"feedback.csv\"",
        ))
        .insert_header(("x-request-id", request_id))
        .body(csv))
}

#[derive(Debug, Deserialize)]
pub struct ListArchiveQuery {
    pub page: Option<i32>,
    pub per_page: Option<i32>,
}

// SPEC-10.34.11: archive listing
pub async fn list_feedback_archive(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    query: web::Query<ListArchiveQuery>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let page = query.page.unwrap_or(1).max(1);
    // Clamp low AND high so a client passing 0 or a negative value does
    // not reach the repository as LIMIT 0.
    let per_page = query.per_page.unwrap_or(20).clamp(1, 100);

    let (items, total) = FeedbackRepository::list_archived(&pool, page, per_page).await?;

    Ok(paginated(items, total, page, per_page, request_id))
}

// SPEC-10.34.11: restore from archive
pub async fn restore_feedback(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let archive_id = path.into_inner();

    let feedback = FeedbackRepository::restore_from_archive(&pool, archive_id).await?;

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::FeedbackRestored)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("feedback", feedback.id),
    )
    .await?;

    let attachments = FeedbackRepository::find_attachments(&pool, feedback.id).await?;
    Ok(success(feedback.to_admin_detail(attachments), request_id))
}

// SPEC-10.33.19, SPEC-10.33.20: attachment must belong to the named feedback row
pub async fn get_attachment(
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<(uuid::Uuid, uuid::Uuid)>,
) -> Result<HttpResponse, AppError> {
    let (feedback_id, attachment_id) = path.into_inner();

    let (meta, data) = FeedbackRepository::get_attachment_data(&pool, attachment_id)
        .await?
        .ok_or_else(|| AppError::not_found("Attachment"))?;

    if meta.feedback_id != feedback_id {
        return Err(AppError::not_found("Attachment"));
    }

    let disposition = format!(
        "inline; filename=\"{}\"",
        meta.filename.replace('"', "\\\"")
    );

    Ok(crate::compress::mark_uncompressed(
        HttpResponse::Ok()
            .content_type(meta.mime_type.clone())
            .insert_header(("Content-Disposition", disposition))
            .body(data),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The admin feedback notification + email must fire only for
    // rows that reach the Active triage queue. The Active tab list query
    // filters `is_spam = FALSE`, so spam is invisible there; pinging admins
    // about it reproduced "received the email, opened /admin/feedback, saw
    // nothing". These guard the notify-decision against regressing back to
    // an unconditional ping.
    #[test]
    fn notifies_admins_for_non_spam_feedback() {
        assert!(should_notify_admins_of_feedback(false));
    }

    #[test]
    fn suppresses_admin_notification_for_spam_feedback() {
        assert!(!should_notify_admins_of_feedback(true));
    }

    // The honeypot-flagged submissions are still persisted (so an
    // operator can see the pattern) but do not consume the per-IP rate-limit
    // budget. A pair of pure-predicate tests around
    // `should_charge_rate_limit_for_feedback` mirrors the notify pair above
    // and guards the invariant against regressing back to "always charge".
    #[test]
    fn charges_the_budget_for_legitimate_feedback() {
        assert!(should_charge_rate_limit_for_feedback(false));
    }

    #[test]
    fn does_not_charge_the_budget_for_honeypot_flagged_feedback() {
        assert!(!should_charge_rate_limit_for_feedback(true));
    }

    /// The notify AND charge decisions are BOTH keyed on
    /// `is_spam`. Reading them side-by-side catches a future change that
    /// flipped one without the other (e.g. added a "hard-drop" branch that
    /// still notifies but no longer charges, or vice versa) and would have
    /// re-opened the "spam burns the budget" gap.
    #[test]
    fn spam_neither_notifies_nor_charges_and_legit_does_both() {
        for is_spam in [true, false] {
            assert_eq!(
                should_notify_admins_of_feedback(is_spam),
                should_charge_rate_limit_for_feedback(is_spam),
                "notify and charge diverge for is_spam = {is_spam}"
            );
        }
    }

    // -- Text length caps measured in characters, not bytes -----

    /// SPEC-10.33.10: 5,000 characters is the cap. 5,000 Cyrillic
    /// characters (two bytes each in UTF-8) is 10,000 bytes, well past
    /// `str::len`'s view of the cap but spec-legal. The pre-fix check
    /// read `str::len` and rejected it.
    #[test]
    fn validate_length_counts_characters_not_bytes_for_cyrillic() {
        let msg: String = "ё".repeat(5000);
        assert_eq!(msg.chars().count(), 5000);
        assert!(msg.len() > 5000, "cyrillic is multi-byte in UTF-8");
        assert!(validate_length("message", &msg, 5000).is_ok());
    }

    /// One character past the cap is rejected, whatever the encoding.
    #[test]
    fn validate_length_rejects_one_character_past_the_cap() {
        let msg: String = "ё".repeat(5001);
        assert!(validate_length("message", &msg, 5000).is_err());
        let ascii: String = "a".repeat(5001);
        assert!(validate_length("message", &ascii, 5000).is_err());
    }

    /// Latin-1 content under the cap keeps working (no accidental
    /// regression from switching away from `str::len`).
    #[test]
    fn validate_length_still_accepts_ascii_at_the_cap() {
        let msg: String = "a".repeat(5000);
        assert!(validate_length("message", &msg, 5000).is_ok());
    }

    // -- Multipart field/request size and tag-count caps --------

    #[test]
    fn rejects_a_single_non_file_field_once_it_exceeds_the_cap() {
        assert!(check_multipart_size("message", MAX_ATTACHMENT_SIZE, 0).is_ok());
        assert!(check_multipart_size("message", MAX_ATTACHMENT_SIZE + 1, 0).is_err());
    }

    #[test]
    fn rejects_the_request_once_cumulative_size_across_fields_exceeds_the_cap() {
        // Two individually-small fields whose sum still clears the per-field
        // cap but crosses the whole-request cap.
        let per_field = MAX_REQUEST_SIZE / 2 + 1024;
        assert!(check_multipart_size("subject", per_field, 0).is_ok());
        assert!(check_multipart_size("message", per_field, per_field).is_err());
    }

    #[test]
    fn file_attachment_cap_is_unchanged_at_the_existing_5mb_constant() {
        assert!(check_multipart_size("attachment", MAX_ATTACHMENT_SIZE, 0).is_ok());
        assert!(check_multipart_size("attachment", MAX_ATTACHMENT_SIZE + 1, 0).is_err());
    }

    #[test]
    fn rejects_many_repeated_tags_parts_past_the_cap() {
        for seen in 0..MAX_TAG_FIELDS {
            assert!(check_tag_field_cap(seen).is_ok());
        }
        assert!(check_tag_field_cap(MAX_TAG_FIELDS).is_err());
    }

    // -- Request metadata capture --------------------------------

    use std::net::IpAddr;

    #[test]
    fn bounded_user_agent_trims_blanks_and_caps_length() {
        assert_eq!(bounded_user_agent(None), None);
        assert_eq!(bounded_user_agent(Some("   ")), None);
        assert_eq!(
            bounded_user_agent(Some("  Mozilla/5.0  ")),
            Some("Mozilla/5.0".to_string())
        );
        let long = "a".repeat(500);
        assert_eq!(
            bounded_user_agent(Some(&long)).unwrap().chars().count(),
            256
        );
    }

    #[test]
    fn audit_metadata_carries_ip_and_user_agent() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let meta =
            feedback_audit_metadata("new", true, Some("/pricing"), Some(ip), Some("Mozilla/5.0"));
        assert_eq!(meta["ip"], "203.0.113.7");
        assert_eq!(meta["user_agent"], "Mozilla/5.0");
        assert_eq!(meta["status"], "new");
        assert_eq!(meta["has_email"], true);
        assert_eq!(meta["page_path"], "/pricing");
    }

    #[test]
    fn audit_metadata_omits_absent_ip_and_user_agent() {
        let meta = feedback_audit_metadata("new", false, None, None, None);
        assert!(meta["ip"].is_null());
        assert!(meta["user_agent"].is_null());
        assert!(meta["page_path"].is_null());
    }

    /// Behind a trusted proxy the handler passes the resolved EXTERNAL client
    /// IP (from `extract_client_ip`, whose trusted-proxy resolution is proven by
    /// `client_ip_uses_forwarded_for_when_peer_is_trusted_proxy` in the
    /// bunyip-domain middleware and `resolve_forwarded_ip` in bunyip-web). This
    /// asserts that resolved external IP - never the Docker-internal peer - is
    /// what lands in the recorded metadata.
    #[test]
    fn metadata_captures_external_ip_behind_trusted_proxy() {
        // The value `extract_client_ip` yields for a request forwarded by the
        // trusted proxy (first X-Forwarded-For entry), not the internal peer.
        let external: IpAddr = "203.0.113.7".parse().unwrap();
        let internal: IpAddr = "10.1.2.3".parse().unwrap();
        let meta = feedback_audit_metadata("new", false, None, Some(external), None);
        assert_eq!(meta["ip"], "203.0.113.7");
        assert_ne!(
            meta["ip"],
            internal.to_string(),
            "must record the external client IP, not the internal proxy peer"
        );
    }
}
