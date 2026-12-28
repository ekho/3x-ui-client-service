# 3x-ui-client-service

A self-hosted Go subscription gateway and client portal for 3x-ui. This is an
early integration release. Validate with synthetic accounts on an isolated
panel before considering a migration. No deployment credentials are included.

The Go module, binary and GHCR image use the name **3x-ui-client-service**.
Deploy `ghcr.io/ekho/3x-ui-client-service` by version and digest. Existing
`CLIENT_SERVICE_*` settings and the default SQLite filename are retained
for compatibility. Preserve the existing data volume when changing image names.

## Local checks

```sh
go test -race ./...
docker build -t 3x-ui-client-service:local .
docker run --rm -p 127.0.0.1:8080:8080 3x-ui-client-service:local
curl --fail http://127.0.0.1:8080/__health
```

With no settings only the landing page, support page and health endpoint are
available. Terminate HTTPS at a trusted reverse proxy. Port 8080 serves the
gateway. Port 8081 is disabled by default and must only be exposed over HTTPS.
Do not log request URLs, headers, bodies or cookies at the proxy.

## Configuration

Prefix all settings below with `CLIENT_SERVICE_`. Booleans accept true or false.
For secrets, set either the named variable or append `_FILE` and give a path to
a mounted secret. Using both is an error. File contents must be readable by UID
65532. Keep secrets out of the image and repository.

| Setting | Purpose |
| --- | --- |
| PUBLIC_URL, TITLE, MESSAGE | Public HTTPS origin, display name and subscription text |
| UPSTREAM | Private subscription origin, without a path. Empty disables subscriptions |
| RAW_PATH, JSON_PATH, CLASH_PATH | Existing upstream prefixes, default /sub, /json and /clash |
| PANEL_URL, XUI_API_TOKEN | Panel address including optional web prefix, excluding /panel/api, and secret token for client and device requests. Required for HTML subscription pages and policy lookups |
| POLICY_FILE | Optional [profile mapping](internal/profiles/README.md) |
| RENEW_URL, SUPPORT_URL | Optional HTTPS links |
| RULES_HOST, RULES_ORIGIN, RULES_DIR | Optional rules hostname with either a fixed origin or an absolute read-only directory for ru-app-list.yaml and category-ads-all.mrs |
| HELLO_HOST | Optional separate hostname serving only / from RULES_DIR/index.html |
| CONVERTER_HOST, CONVERTER_TEMPLATE, CONVERTER_CERTIFICATES | Optional sing-box hostname and absolute paths to a JSON template and trusted public PEM certificates |
| TRUSTED_PROXIES | Space-separated proxy CIDRs, empty by default. Allow only your proxy and sanitize forwarded headers |
| DISABLE_FEED_CACHE | Set true to bypass the process-local subscription lookup cache. Default false. Up to 10,000 positive entries for 15 seconds without sliding renewal. Direct panel edits can take up to 15 seconds to affect downloads. HTML, account and administrative requests bypass this cache. Every download checks local restrictions and fetches its own feed with device headers. |
| ENFORCE_LIMITS | Default false for observation. Counters are process local |
| CABINET_ENABLED, USER_GROUPS | Enable accounts only for listed, space-separated panel groups. Use ungrouped explicitly for clients without a group |
| SQLITE_PATH | Persistent database, default /data/client-service.db. Mount a writable directory |
| DB_DSN | Optional secret PostgreSQL connection string. A connection error never switches databases |
| PIN_PEPPER, SESSION_KEY | Independent secrets of at least 32 random bytes for cabinet access |
| DEVICES_ENABLED, PASSKEYS_ENABLED | Optional cabinet modules |
| ROTATION_ENABLED, ROTATION_KEY | Opt-in full reissue, requires cabinet and an independent 32-byte secret |
| ROTATION_VERSION, PREVIOUS_ROTATION_VERSION, PREVIOUS_ROTATION_KEY | Current key label (default v1) and optional earlier version and key for unfinished operations |
| ADMIN_ENABLED, ADMIN_API_TOKEN | Dedicated administrator listener and separate secret of at least 32 random bytes |
| ACTIVATION_ENABLED, OTP_KEY | Operator-issued codes, disabled until a trusted operator channel exists |
| CHAT_V1_ENABLED, CHAT_URL, CHAT_USERNAME, CHAT_PASSWORD, CHAT_KEY | Require a compatible [support workflow](internal/support/README.md). Leave disabled for legacy workflows |

The administrator listener requires a Bearer token including for GET /admin/metrics.
For key migration use PREVIOUS_ before SESSION_KEY, OTP_KEY, CHAT_KEY or
ADMIN_API_TOKEN and a matching PREVIOUS_*_UNTIL timestamp (RFC3339). Maximum
overlap is 30 days, 15 minutes, one hour and 24 hours respectively. Previous PIN
pepper can be supplied as PREVIOUS_PIN_PEPPER for migration on successful login.
Keep previous secrets only as long as needed. Reload settings by restarting.

## Built-in sing-box 1.14 profiles

Keep the existing `/sb/{id}` path. Remove `CLIENT_SERVICE_CONVERTER_ORIGIN`
and mount the template and public certificate bundle read-only before upgrading.
Include `<all-proxy-tags>` in the selector and urltest outbound lists.
Restart after changing files. A single internal gateway request authorizes
the feed. No external conversion service, device impersonation or arbitrary
source URL is used. A panel requiring HWID can still deny the request.

Only compatible Hysteria2 links with a matching SHA-256 certificate fingerprint,
valid dates and matching SNI are included. Install the new public certificate
when rotating a node. Never supply its private key. XHTTP is excluded.
A feed with no compatible channels returns 404.

## Operational boundaries

Run a single replica. Database migrations run on cabinet startup. Back up
before upgrading. A disconnected cabinet fails closed while independently
authorized subscriptions can still be fetched. Health reports process
liveness only. No fallback to stored VPN configurations is supported.

See [rotation and operator controls](docs/rotation.md) before enabling reissue.
Master status confirms synchronization only. Device blocking
requires a panel adapter that can distinguish administrator and user actions.
No chat workflow, operator bot, reverse proxy or 3x-ui instance is bundled.
Keep activation disabled until operator verification is available. The included
Russian UI uses local QR generation and configurable branding.

See [release policy](docs/releases.md). The web portal includes Kazuhiko
Arase's MIT-licensed QR Code Generator for JavaScript.

## Private administration

Enable ADMIN_ENABLED with a separate ADMIN_API_TOKEN and CABINET_ENABLED.
The versioned [OpenAPI contract](api/openapi/admin-v1.yaml) describes the
private listener on :8081. Release assets include standalone HTML and JSON.
The public :8080 listener never serves administrative methods. Keep activation
disabled until user-facing authentication is ready. Protect both networks and
never log Authorization or response bodies, especially subscriptions/link.

Use one Idempotency-Key per change and keep it across retries. The operation
journal keeps terminal records for seven days and retains unresolved changes.
If a process stops with an ambiguous panel result, inspect manualReview and
check the actual subscription before taking another action. Never recover an
old credential to undo an incomplete rotation. Administrative event metadata
expires after 90 days. The caller-supplied initiator is for attribution only.

The process applies global concurrency, request and invalid-token limits.
Category limits start in observation mode. ADMIN_ENFORCE_LIMITS enables
enforcement after review. ADMIN_LIMITS accepts a JSON object overriding the
[default thresholds](internal/adminlimits/config.go). All settings use the
CLIENT_SERVICE_ prefix. Restarting resets in-memory quotas only.

### Routing revisions

With POLICY_FILE configured, POST to `/admin/v1/routing/get` with `{}` to
read the active revision and its exceptions. Use `routing/list` to page through
history and `routing/get` with a revision number for an older entry. Revision
zero uses the deployed base alone. Neither resolver URLs nor the base policy
are exposed. The request size limit is 8192 bytes except for apply, preview
and import (4 MiB). The combined policy allows 4096 entries, subject to the
[profile size and mixed DNS checks](internal/profiles/README.md).

Use `routing/entries` to search up to 200 rows per page. Preview changes
with `routing/preview` and the same expected revision before add, update,
remove, import, apply or rollback. Imports support JSON, CSV and TXT.
Read `routing/export` for a portable copy and `routing/diff` for changes.
See [the v1 contract](api/openapi/admin-v1.yaml) for request fields.

Use `routing/check` with up to 100 hostnames or IPs in `targets`. No DNS
lookup is performed. Mount the directory containing verified Loyalsoldier
bundles at `/etc/geodata` read-only. Check warnings and geodataVersion before
using a result. A missing category can produce UNKNOWN. Devices may run a
different version. The gateway does not depend on these files to issue feeds.

`routing/apply` replaces the complete exception set. `routing/rollback` copies
a previous revision into a new one. Both require the current
`expectedRevision`, confirmation and an idempotency key. A stale revision
returns 409. Both validate against the current base, check profile generation
in both directions, commit the revision with the audit event, publish the
policy and invalidate cached feed metadata. Reads use the read quota.
Changes share the accounts quota. Preview and check use the diagnostics quota. Run one active service instance per database.

When the cabinet is enabled, keep the parent directory of SQLITE_PATH on a
private, writable, persistent volume even with PostgreSQL. The service stores
a checksummed snapshot of the last validated exceptions and revision at
`<SQLITE_PATH>.routing.json` with mode 0600. A running gateway and a restart
with a valid snapshot can generate profiles during a cabinet database outage.
First startup, a missing or invalid snapshot, or an interrupted write marked by
`.pending` requires a successful database connection before generating profiles.
An older database cannot replace a newer snapshot. Restore a matching database
and snapshot together. Cabinet-free deployments use the base policy directly.
