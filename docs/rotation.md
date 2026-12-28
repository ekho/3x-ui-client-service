# Reissue and protective holds

Enable `CLIENT_SERVICE_ROTATION_ENABLED=true` on a configured cabinet only
after checking the panel's client, assignment and node API with synthetic
users. Use an independent random secret of exactly 32 bytes through
`CLIENT_SERVICE_ROTATION_KEY_FILE`. Newline terminators are stripped.
Change `CLIENT_SERVICE_ROTATION_VERSION` when changing the key. Retain the
previous key and label until every in-flight operation using it has finished.
Back up keys separately. Never silently replace a lost key. Run one instance.

Use one authoritative master and route **all** public subscription paths
through the gateway. Block direct public access to the panel feed.
The built-in sing-box renderer uses the same gateway. A disabled client can still have a valid-looking profile at the
upstream. Master access is required for the gateway's client-state check.
If the cabinet database is unavailable, the gateway relies on live panel
authorization. An external re-enable during a database outage may allow
temporary access. Reconciliation resumes on the regular five-minute cycle.

## Customer route

An authenticated owner requests a full replacement using a fresh PIN or
passkey confirmation and POST /api/subscriptions/rotate with JSON
`{"acknowledge":true}`. GET on the same path returns status and start time.
GET /api/account withholds the link during a hold or incomplete rotation.
Keep the permanent cabinet address before proceeding. Reimport the new
link on each device after completion. Old open tunnels may remain connected.

Before starting, the master must report all assigned remote nodes online
with Xray running and clean configuration. Missing assignments and local
listeners without a node heartbeat cannot be verified. The encrypted
operation survives restarts. The worker changes the link first, checks the
old link, replaces credentials, clears user device associations and verifies
a fresh post-change heartbeat for every required node. It never restores
old credentials. Master data cannot prove actual rejection by every VPN
listener. Independent connection probes are outside this release.

## Operator API

Use the separate administrator listener behind HTTPS and bearer authentication.
Never expose it on the public gateway listener. Verify ownership before taking
action. All routes below use POST with application/json under
`/admin/subscriptions/`. Send the permanent ID as `account`. Mutations
also require `acknowledge: true`. Never include the VPN link or keys.

| Route | Operation |
| --- | --- |
| status | Inspect the hold, rotation and start time |
| emergency | Allow an offline node at start. Still require confirmation before releasing the new link |
| protect | Close the feed, revoke sessions, disable the client and rotate while disabled. Cabinet login remains available |
| restore | Confirm the owner and independent restrictions first. Restore only after verified replacement and synchronization. Expiry or quota exhaustion keeps VPN off |
| exclude | During a pending replacement only. Supply the original numeric node ID as a string in `node` and `decommissioned: true` only after independently confirming permanent shutdown |

Accepted requests may still be pending. Recheck status. Never exclude a node
solely because it is offline. The administrator must review identity conflicts.
A separate administrative suspension must be honored. An operator setting an
already disabled panel record to disabled again leaves no distinct signal.
Check bans before restoring. Renewal alone does not clear a protective hold.

Retries back off from 3 seconds to 10 seconds, 30 seconds, 1 minute and
5 minutes at 30 seconds, 2 minutes, 15 minutes and 1 hour respectively.
Inspect the audit log for delays and repeated external re-enables. No bot
or external notifications are bundled. Resolved holds expire after one
calendar year or sooner on account purge. Active holds do not time out.
