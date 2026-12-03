# Audit log

Every mutating admin action lands in the audit log. The admin Audit page and the admin API route `GET /v1/admin/audit-logs` read it (see [API](../api.md#audit-events)). This page covers the filter surface and the shape of a row.

## Row shape

Each row carries:

- `actor_id`, `actor_email`, `actor_role`, `actor_ip_address`: who did it, and from where.
- `action`: the enum value, e.g. `two_factor_reset`, `feedback_spam_marked`, `oidc_client_created`, `user_deactivated`.
- `severity`: `info`, `warning`, `error` or `critical`. The classifier is fixed in code; an operator cannot tune it.
- `resource_type` / `resource_id`: what the action was against.
- `old_values` / `new_values`: the before and after of a change, when the write site records them.
- `metadata`: a JSON object the write site chose. Shape is per-action.
- `is_admin_action`: flags admin actions; the `admin_only` filter keys on it.
- `created_at`: the UTC time of the write.

Severities are not configurable. A deployment that wants a particular action at `critical` must change the enforcement site.

## Filters

The audit page and the API route share a fixed filter set, so an operator does not get a search form that admits arbitrary queries:

- **User filter** (`user_id`). Scopes the view to one actor.
- **Since filter** (`since`). One of `1h`, `24h`, `7d`, `30d`; the API also takes an RFC 3339 timestamp. Shorter windows render fast.
- **Severity filter** (`severity`). One of `info`, `warning`, `error`, `critical`.
- **Action filter**. Chips for the predefined action list the UI exposes. A chip for an action the current page has not loaded is still visible.
- **Free-text search** (`q`). Case-insensitive substring match on the actor email and the resource id. Trimmed, at most 128 characters.

The chip option lists are declared once and audited against the write sites, so a new action that ships without a chip option would be invisible on the filter row.

## What is NOT in the audit log

- **Read access.** A user reading their own account page does not write an audit row. A super-admin reading the audit itself does not log the read.
- **Successful sign-ins to downstream RPs.** The audit lives on bunyip; a downstream RP writes its own audit for its own API usage.
- **Failed logins per se.** The `AuthRateLimiter` tracks these for the rate-limit decision; the audit log records a row only when the rate limit trips or a login-approval event fires.

## Retention

The audit table is not pruned by bunyip. A deployment that needs retention policy applies one from outside: a scheduled DELETE against the table with a retention window, or a read-and-archive job to object storage.

## Related

- [Authentication](../authentication.md) names the auth events written to the audit log.
- [API](../api.md#audit-events) documents `GET /v1/admin/audit-logs` and its query parameters.
