# Client routing profiles

`Config.Render(key, app, group, body)` receives a **fresh, authorized** JSON
response and a group verified by the gateway. Do not pass client-supplied group
names. Use an empty string on lookup failure and the reserved `ungrouped`
marker only for a verified client with no group. No key or profile is cached.

The result includes the rendered body, optional Happ routing link, direction
flag and a transformation flag. When transformation fails, the gateway should
serve the panel's original authorized response in the requested format.
Never substitute a previously successful response after an upstream denial.

## Configuration example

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
