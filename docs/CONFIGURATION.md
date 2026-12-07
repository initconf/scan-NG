# scan-NG — Configuration Reference

Every tuning knob is collected in **`scripts/scan-config.zeek`** so you don't have
to edit individual heuristics. Override any of these from your own site policy
(loaded after the package), or edit `scan-config.zeek` directly. This page is the
annotated reference.

> scan-NG ships **no site-specific configuration**: no `Site::local_nets`, no
> feed paths, no whitelists. Thresholds are set to sane defaults, but every
> address-, host- and feed-specific value is empty and must be supplied by you.
> `scripts/site-policy.zeek.example` is a commented template of the knobs most
> sites end up needing.

---

## 1. Master switches — which heuristics run

```zeek
redef Scan::activate_SubnetKnock     = T;
redef Scan::activate_KnockKnockScan  = T;
redef Scan::activate_Backscatter     = T;
redef Scan::activate_LandMine        = T;
redef Scan::activate_LowPortTrolling = T;
redef Scan::activate_AddressScan     = T;
redef TRW::use_TRW_algorithm         = F;   # off by default
```

Each detector's `filterate_*` predicate short-circuits when its flag is `F`, so
disabling one costs nothing on the fast path. (PortScan has been removed from the
package — see [DETECTORS.md](DETECTORS.md#portscan--removed).)

---

## 2. Feed files

scan-NG reads several external tables via Zeek's Input framework. Each is watched
with `REREAD`, so edits are picked up live. Missing feeds degrade safely.

**All feed paths default to the empty string, which means "no feed".** An empty
path is not an error: the Input table is never registered, the dependent feature
simply stays inert, and Zeek logs nothing about it. Set only the feeds you
actually have.

| Option | Default | Used by | Effect when empty |
|---|---|---|---|
| `Scan::subnet_feed` | `""` | LandMine (`site-subnets.zeek`) | LandMine stays silent (fail-safe: needs `|subnet_table| ≥ 1`). **Set this to use LandMine.** |
| `Scan::portexclude_file` | `""` | global skip list (`skip-services.zeek`) | No dynamic port exclusions. |
| `ipportexclude_file` | `""` | KnockKnock (`check-knock.zeek`) | No `(ip,port)` KnockKnock exceptions. |
| `blocknet_feed` | `""` | drop policy (`blocked-nets.zeek`) | Empty `blocked_nets`; only matters when the drop policy is enabled. |
| `Scan::whitelist_ip_file` | `""` | `scan-inputs.zeek` (not loaded) | — |
| `Scan::whitelist_subnet_file` | `""` | `scan-inputs.zeek` (not loaded) | — |

Each configured feed is watched with `REREAD`, so edits are picked up live
without restarting Zeek. A feed that is configured but unreadable *does* warn
(and, for the blocknet feed, raises `Scan::BlocknetsFileReadFail`).

The subnet feed is tab-separated — it lists the subnets that are **allocated**,
so that everything else in your space is treated as dark:

```
#fields Network      Gateway     Enclaves  Use
192.0.2.0/24         192.0.2.1   CAMPUS    Research group
```

---

## 3. Per-heuristic thresholds

### LandMine
```zeek
redef Scan::landmine_thresh_trigger = 5;                       # distinct dark hosts
redef Scan::landmine_ignore_ports  = { 53/tcp, 53/udp, 1094/tcp, 1095/tcp };
redef Scan::allow_icmp_landmine_check = F;
redef Scan::ignore_landmine_ports  = { 8/icmp };               # 8/icmp = DoS backscatter
```

### KnockKnockScan
Ports that force the stricter thresholds (sticky/sensitive services prone to
false positives):
```zeek
redef Scan::knock_medium_threshold_ports += { 17500/tcp, 135/tcp, 139/tcp, 445/tcp, 389/tcp, 88/tcp, 3268/tcp, 9200/tcp, … };
redef Scan::knock_high_threshold_ports   += { 53/tcp, 80/tcp, 443/tcp, 445/tcp, 3389/tcp, 5900/tcp, 8080/tcp, … };
```
Thresholds themselves (in `check-knock.zeek`): HIGH = 12, MED = 5, LOW = 3;
`COMMUTE_DISTANCE` = 320 mi.

### AddressScan
```zeek
redef Scan::shut_down_thresh        = 100;   # raises ShutdownThresh
redef Scan::suppress_UDP_scan_checks = T;
```

### HotSubnet
```zeek
# hot_subnets_threshold (hotsubnets.zeek): { 10, 25, 100, 200, 255, 500, 1000, … }
```

---

## 4. Global skip / suppression lists

These affect the **entire** detection pipeline (evaluated in `not_scanner()`):

```zeek
redef Scan::skip_services         -= { … };   # REMOVES ports from the skip list => they become watched
redef Scan::skip_outbound_services += { 3128/tcp, 80/tcp, 8080/tcp };  # local hosts hitting these externally are ignored
redef Scan::skip_scan_sources     += { 255.255.255.255 };
redef Scan::skip_scan_nets        += { … };
redef Scan::skip_dest_server_ports += {
    [192.0.2.30, 52311/tcp],      # e.g. an endpoint-management relay
    …
};
```

Note the `-=` on `skip_services`: the config *removes* a large list of ports from
the default skip set so that scanning of those services is detected.

---

## 5. Site policy (`scripts/site-policy.zeek.example`)

The package intentionally contains no site policy. Copy the template, fill it
in, and load it from your `local.zeek` **after** the package:

```zeek
@load scan-NG/scripts
@load ./site-policy.zeek
```

It is pure declarative tuning (no notices or actions of its own), covering:

- `Site::local_nets` — **required.** Every heuristic is built on the
  inbound/outbound distinction Zeek derives from it. Set it here or in your
  `local.zeek`; scan-NG no longer sets it for you.
- `Site::neighbor_nets` — adjacent/trusted networks; folded into
  `never_drop_nets` by `scan-config.zeek`.
- `scan_hosts` / `skip_scan_sources` — **your own authorised scanners.**
  Vulnerability scanners look exactly like attackers to every heuristic here.
- `never_drop_nets` — never act against these, even on a confirmed detection.
- `skip_scan_nets` — whole networks never treated as a scan source.
- `skip_dest_server_ports` — local services with naturally high fan-in.
- `troll_skip_service` — extra LowPortTroll exemptions (e.g. 143, 587, 443,
  636, 993, 110 if your users reach those in bulk).
- `skip_outbound_services`, `likely_server_ports`.

---

## 6. Scan summary

```zeek
redef enable_scan_summary = T;   # write scan_summary.log (per-scanner lifecycle)
```

`scan_summary.log` columns: `ts, scanner, state (DETECT/UPDATE/FINISH/…),
detection, start_ts, end_ts, detect_ts, detect_latency, total_conn,
total_hosts_scanned, duration, scan_rate, country_code, region, city, distance,
event_peer`. The `distance` column is a GeoIP haversine value and is *not*
deterministic across MaxMind DB versions — the test canonifier normalizes it (see
[TESTING.md](TESTING.md)).

---

## 7. Enforcement (disabled by default)

The shipped build **only detects and logs**. To auto-block, load:

- `scripts/scan-policy-drop.zeek` — not loaded by the package; load it from
  your `local.zeek` (`Scan::enable_drop_policy = F` switches it off again at
  run time). A `Notice::policy` hook that adds `Notice::ACTION_DROP` (for external
  scanners not in `never_drop_nets`, whose port isn't skipped) or `ACTION_EMAIL`
  (for local hosts scanning that are not in `Scan::scan_hosts`). Note that
  `ACTION_DROP` does nothing until a NetControl
  backend is wired up, which makes it a safe way to dry-run the policy.
- `netcontrol-scan-rules.zeek` — NetControl / catch-and-release integration.

Relevant knobs:
```zeek
redef Scan::never_drop_nets += { Site::neighbor_nets };
redef can_drop_connectivity = T;
redef dont_drop_locals      = T;
redef Scan::use_catch_n_release = T;   # (scan-base default)
```

Enable these only after you trust the detection output for your environment.

---

## 8. Memory / accuracy trade-off

```zeek
redef Scan::enable_big_tables = F;   # F = HyperLogLog cardinality; T = exact sets
```

KnockKnock is the exception: it always counts exactly, capped at its highest
threshold when this is `F`.

With `F` (default) the large distinct-host / distinct-port counters use
HyperLogLog estimation (`hll_cardinality_*`), bounding memory on high-volume
links at the cost of small counting error. Set `T` for exact counts on
lower-volume deployments.

## Site hooks and the cluster safeguard

- `Scan::exempt_source(orig)` and `Scan::exempt_hot_subnet(orig)` are hooks for
  exemptions decided at run time, for example from a table your site fills from
  its own feed. A handler that `break`s exempts the address: the first from scan
  detection altogether, the second from making its subnet hot.

  ```zeek
  hook Scan::exempt_source(orig: addr)
      { if ( orig in My::cdn_ranges ) break; }
  ```

- `Scan::proxy_pool_check_interval` (default 5 min; 0 secs disables): each worker
  compares its proxy pool with the cluster layout and raises
  `Scan::ProxyPoolDegraded` (and a reporter warning) when proxies are missing.
  Every scan check goes to a proxy chosen from that pool, so a short pool
  concentrates detection on the proxies the worker does know.
- `Scan::enable_drop_policy` (default T): master switch of the drop policy, when
  that is loaded.
