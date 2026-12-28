# Client routing profiles

`Config.Render(key, app, group, body)` receives a **fresh, authorized** JSON
response and a group verified by the gateway. Do not pass client-supplied group
names. Use an empty string on lookup failure and the reserved `ungrouped`
marker only for a verified client with no group. No key or profile is cached.

The result includes the rendered body, optional Happ routing link, direction
flag and a transformation flag. A rejected result is terminal (503). The gateway returns 404 for an empty compatible selection. It never falls back to native output after selecting a renderer.
Never substitute a previously successful response after an upstream denial.

## Mixed Mihomo profiles

Use a client with Rematch and persistent selection. After selecting a new country,
**restart the entire Mihomo core before browsing**. In 1.19.36 changing the
selector or flushing DNS alone leaves previous DoH connections open. A UI
toggle is sufficient only if it actually restarts the core. Port 53 interception
applies inside TUN when enabled by the client. Traffic outside the client is
outside this policy. For mixed public and private answers Mihomo can inspect
only a selected address, so it may allow the connection.

The admin API returns HTTP 422 with `CLASH_DNS_CONFLICT` and `error.domain`
when active directions require incompatible resolver groups. Change the
directional pair together in a single preview and apply. `PROFILE_TOO_LARGE`
means that estimated routing and DNS across the configured manual and
automatic profiles exceed 14 MiB. The remaining 2 MiB of the 16 MiB response
limit are reserved for connection parameters. Neither rejection changes the
active revision. Recheck after topology changes.

## Named inbounds

The gateway passes `xray`, or `happ` and `incy` with an optional `/iphone` suffix. The
suffix requires explicit iPhone evidence in User-Agent, X-Device-OS or
X-Device-Model with no conflicting iPad, iPod, Windows or Android evidence.
It changes only multi-path probing (2 seconds between sequential probes, otherwise
15 seconds concurrently). Device headers never establish authorization.

For names like `🇨🇭CH_fwd_fx-ru-01_vx_2|usage`, the portion before `|`
provides country, direction, node, variant and optional sequence number.
Named profiles use verified grants independently of tariff. Countries retain
first appearance order. The following deployment settings apply to members.

```json
{
  "display_names": {
    "🇳🇱NL_fwd_node-a_vx": "🇳🇱 Нидерланды 1",
    "old-a": "🇳🇱 Нидерланды 1",
    "🇳🇱NL_fwd_node-b_vxcf": "🇳🇱 Нидерланды 3",
    "🇳🇱NL_exp_node-b_awg": "🇳🇱 Нидерланды 🧪 1"
  },
  "channel_types": ["vx", "vxcf", "hy2"],
  "channel_nodes": ["node-a", "node-b"]
}
```

When `display_names` is set, each label must identify one canonical name.
Aliases with that label use the same policy throughout a rename or rollback.
Only mapped records participate. Automatic profiles carry ⚡, manual profiles
follow in country and numeric order. Experimental entries without an explicit
direction are omitted. Keep the assigned
numbers when a route disappears. Only traffic and expiry suffixes in the
panel format (`|📊9.31GB|⏳20D`) survive on mapped records.

With labels or channel priorities configured, the balancer tries primary
variants before numbered alternatives. Prefer the least represented transport,
then a change of node, then transport priority, least used node, node priority
and technical name. The default transport order is vx, vxcf, hy2. Nodes not
in the list remain eligible. Omitting all three settings retains legacy order.

For unclassified names, the default is VPN on forward profiles and direct
on reverse profiles. Use foreign DNS on that same route. A name keeps its
decision across a change in public answers, even for mixed countries.
Only IP-only requests use public address overrides and GeoIP. With
`IPOnDemand`, the private-address guard runs first and a domain catch-all
precedes ordinary address rules. A separate local freedom outbound uses
`finalRules` to block answers mixing private and public addresses. Happ uses the 14
private IPv4 ranges from its bundled macOS 6.7 database in this guard
because its latency probe cannot open geoip.dat. Recheck the ranges when
upgrading Happ. Routing still uses geoip:private for all clients. `Config.RoutePolicy` defines the common
priorities for Xray, Mihomo, and diagnostics. Deployment infrastructure
and local destinations cannot be overridden by editable lists.

One path needs no probes. Multiple compatible VLESS/XHTTP or Hysteria paths
use leastPing with a blocking fallback within that country and direction.
Exact duplicates collapse. Name and template conflicts stay manual where
safe. Unclassified, experimental and service entries are excluded.
`compact` omits covered paths. `diagnostic` retains manual entries too.
Ordinary Xray JSON uses diagnostic mode and requires named profiles.
Manual fwd/rev paths also require embedded DNS and routing. Mixed directions
are disabled per application until acceptance (`allow_mixed` map).

Mark service endpoints excluded from subscriptions in 3x-ui itself.
The renderer also drops `_svc_` records. The gateway rejects residual
service markers on native or fallback responses, including encoded links.
It cannot recover an omitted remark or infer service status from a port.

The topology settings in the following example support pre-migration names.

## Legacy configuration example

All addresses and ports below are synthetic. Replace them with the operator's
own deployment topology. Omit configuration to keep the panel's native view.

```json
{
  "group_profiles": {"paired": "device-direct", "inverse": "vpn-ru-exit"},
  "direct_sites": ["domain:direct.test", "domain:safe.test"],
  "safe_sites": ["domain:safe.test"],
  "direct_ips": ["geoip:private", "192.0.2.0/24"],
  "control_ips": ["198.51.100.1/32"],
  "happ_view": "compact",
  "incy_view": "compact",
  "bridges": {"a.test": "a.test", "b.test": "c.test"},
  "forward_names": ["One", "Two"],
  "forward_ports": [
    {"protocol": "vless", "first": 1001, "second": 2001},
    {"protocol": "vless", "first": 1001, "second": 2002},
    {"protocol": "vless", "first": 1002, "second": 2003},
    {"protocol": "hysteria", "first": 1003, "first_alternate": 1001, "second": 2004}
  ],
  "probe_url": "https://probe.test/ping",
  "split_sites": ["domain:direct.test"],
  "direct_dns_url": "https://192.0.2.1/dns",
  "proxy_dns_url": "https://198.51.100.2/dns",
  "entries": ["entry1.test", "entry2.test"],
  "reverse_ports": [3001, 3002],
  "reverse_name": "Return",
  "reverse_probe_url": "https://reverse.test/check"
}
```

- `native` retains panel output. `diagnostic` prepends balanced profiles to
  the manual paths. `compact` omits manual paths only if all are covered.
  An unrelated service endpoint keeps every manual path visible.
- `happ_views` and `incy_views` accept per-subscription overrides keyed by
  lowercase hexadecimal SHA-256 of the current subscription ID. Replace
  overrides on rotation. Keep the override list private.
- Two forward bridge pairs must expose matching sets of six to eight
  authorized routes per side. The same hostname may serve both sides.
  Provide `split_sites` and both HTTPS resolver URLs to enable split DNS for
  grouped compact forward profiles. The direct resolver requires an IPv4
  literal on port 443. Only profile-generated DNS gets that exception.
- Reverse routing uses the two entries and two distinct ports, all four
  paths with matching identity and XHTTP/REALITY. The legacy policy name
  `vpn-ru-exit` is a compatibility label. Sites and IPs are configurable.
- INCY requires an inbound array on every document. Unsupported or incomplete
  topologies and pre-balanced panel documents retain their native format.
