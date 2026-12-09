# App Launcher

The App Launcher is the dashboard surface at `/dashboard` and is what a signed-in member sees first. It renders one tile per application the operator has registered, and routes the member through to that application's own entry point when they click Launch.

Each tile falls into one of four states. The states are checked in order, and the first match wins: Coming soon, Maintenance, Active, Locked.

## Tile states

### Coming soon

Set per application from `/admin/applications` (row toggle and edit form). A Coming soon tile shows the application's name, its Coming Soon pill, and a disabled "Coming Soon" button in place of Launch. The application is not reachable; the tile is there to tell members the application exists and that work on it is underway. Coming soon wins over every other state.

### Maintenance

Set per application by the operator when a scheduled or ad-hoc outage is in progress. A Maintenance tile shows the application name and a disabled Launch button; members see the application exists but cannot enter it. The URL health worker (see below) does not demote a maintenance tile, so a planned outage and a live probe failure read distinctly.

### Active

The normal state. Launch is enabled and routes through to the application's entry point.

### Locked

Set on tiers or members whose plan does not include the application. A Locked tile shows the lock affordance and routes to the plan page instead of the application.

## Reachability filter (`url_health_enabled`)

When the `url_health_enabled` feature toggle is on, `GET /v1/applications` runs the probe gate before returning the tile list. For each application:

- If the latest probe result is `ok`, the tile is kept.
- If the application is marked Coming soon, the tile is kept regardless of its probe result (there is no live endpoint to probe).
- If the application has no probe row yet (the worker has not reached it), the tile is kept.
- Otherwise, the tile is hidden from the launcher until the next probe comes back `ok`.

The toggle leaves the admin probe state visible on `/admin/applications` either way; what it gates is the member-facing filter. Turning the toggle off restores the launcher to showing every registered application that is not Locked.

## Admin controls

- `/admin/applications` row toggle: per-application Coming soon switch.
- `/admin/applications` edit form: the same switch, plus the application's other fields.
- `/admin/features`: the `url_health_enabled` toggle that controls whether the reachability filter runs.

See [Feature toggles](../../feature-toggles.md) for the toggle inventory and operator notes.
