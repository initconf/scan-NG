# scan-NG — Cluster Architecture

How scan-NG stays correct across a multi-node Zeek cluster: node roles, HRW
routing, the event map, and where authoritative state lives. Read
[DESIGN.md](DESIGN.md) first for the single-process pipeline.

The central idea: **a scanner's decision state must live on exactly one node**, so
that N workers seeing the same scanner produce exactly one notice. scan-NG
achieves this with HRW (Highest Random Weight / rendezvous) hashing on the
scanner's subnet.

---

## 1. The sharding key

```
get_subnet(ip)  =  ip/24   for IPv4
                   ip/64   for IPv6
```

Every routing decision hashes on `get_subnet(scanner)`. Because HRW maps a given
key to exactly one proxy (stably, with minimal reshuffling on membership change),
**all connections from a scanner's subnet converge on the same proxy** — the one
that owns that scanner's aggregation state and dedup.

---

## 2. Node roles & state ownership

| Node | Sees | Owns (authoritative state) | Responsibilities |
|---|---|---|---|
| **Worker** | raw connections | `known_scanners` *cache* (`&read_expire=1 day`; filled by the proxies' `m_w_add_scanner` broadcasts, plus `m_w_known_scanner` re-announcements of scanners a restarted worker missed); `worker_stats` | Runs `check_scan` + all `filterate_*` (cheap). Emits candidates & stats upward. Reads pcap / live interface. |
| **Proxy** (pool) | routed events only | for the /24s HRW gives it: the **confirmed `known_scanners`** (`&read_expire=1 day`) and per-scanner detection state: `likely_scanner`, `distinct_peers`, `landmine_distinct_peers`, `distinct_backscatter_peers`, `hot_subnets`, `interests`, `manager_stats` (despite the name; see `ss.zeek`) | Runs `potential_scanner` → `run_scan_detection`; raises detection **NOTICEs**; aggregates workers' stats and writes `scan_summary.log`; broadcasts confirmed scanners to workers, and re-announces a known scanner when a worker still forwards it (rate limited). |
| **Manager** | routed events only | NetControl / catch-and-release state; `port_spikes` (`Scan::Spike`); STATISTICS aggregation. It declares an expiring `known_scanners` (`expire_func` → `m_w_remove_scanner`), but in cluster mode nothing fills it: detection runs on the proxies and `netcontrol-scan-rules.zeek` is not loaded. | Catch-and-release (its `catch_release_forgotten` tells proxies and workers to drop the scanner), port-spike detection, telemetry aggregation. Scanner lifetime is each node's own 1-day `&read_expire`. |
| **Logger** (or manager-is-logger) | log writes | — | Writes `notice.log`, `scan_summary.log`, `host_open_ports.log`. Log **filters run on the logger**, so output files land under the logger's directory. |

A proxy cannot see `connection` / analyzer state, so everything a heuristic needs
is serialized into the routed event args (a `conn_info`, a fully-built stats
record, etc.).

---

## 3. Event map (`m_w_*` = manager/master→worker, `w_m_*` = worker→manager)

| Call site | Primitive → topic | Event | Direction |
|---|---|---|---|
| `check-scan-impl.zeek` | `publish_hrw(proxy_pool, subnet)` | `potential_scanner` | worker → proxy |
| `check-scan-impl.zeek` | `publish(worker_topic)` | `m_w_add_scanner` | proxy → workers |
| `check-scan-impl.zeek` | `publish(worker_topic)` when a known scanner is still forwarded | `m_w_known_scanner` | proxy → workers (re-announcement, at most once per scanner per `reannounce_interval`, default 1 min) |
| `check-scan-impl.zeek` | `publish_hrw(proxy_pool, subnet)` | `aggregate_scan_stats` | worker → proxy |
| `ss.zeek` | `publish_hrw(proxy_pool, subnet)` | `aggregate_scan_stats` | worker → proxy |
| `hotsubnets.zeek` | `publish(worker_topic)` | `m_w_add_hot_subnet` | proxy → workers |
| `scan-spikes.zeek` | `publish(manager_topic)` | `track_port_spikes` | proxy/worker → manager |
| `expire-known-scanners.zeek` | `publish(worker_topic)` + `publish(proxy_topic)` | `known_scanner_remove` | manager → workers + proxies |
| `host-profiling.zeek` | `publish(worker_topic)` | `Site::m_w_add_host_profiles` | manager → workers |
| `host-profiling.zeek` | `publish(manager_topic)` | `Site::w_m_new_host_profile` | worker → manager |
| `identify-web-spiders.zeek` | `publish(worker_topic)` + `publish(proxy_topic)` | `m_w_add_whitelist_ip` | worker → workers + proxies |

> The package relies exclusively on explicit `Cluster::publish` /
> `Cluster::publish_hrw`. The older `Cluster::manager2worker_events` /
> `worker2manager_events` auto-forwarding redefs are commented out throughout.

Note the one naming quirk: `Scan::m_w_add_scanner` is published to workers *from
the proxy* (which is where detection happens), not from the manager, despite the
`m_w_` prefix.

---

## 4. End-to-end flow for one scanner

```
worker: connection → check_scan → filterate_* → tags
        └─ publish_hrw(proxy_pool, get_subnet(orig), potential_scanner, conn_info, …)
                                   │
proxy (owner of that subnet):     ▼
        potential_scanner → run_scan_detection (L>S>K>B>A>T)
        └─ on hit:  add_to_known_scanners
                    AddHotSubnet(orig)          → hs/hot_subnets, maybe HotSubnet notice
                    NOTICE(<heuristic>)         → forwarded to logger → notice.log
                    publish(worker_topic, m_w_add_scanner, ss)
                                   │
all workers:                       ▼
        m_w_add_scanner → add to local known_scanners cache
                          (subsequent packets from this scanner are dropped early)
        └─ publish_hrw(proxy_pool, aggregate_scan_stats, worker_stats[orig])
                                   │
proxy:                             ▼
        aggregate_scan_stats → merge into manager_stats (HLL merge)
        report_manager_stats → log_scan_summary → scan_summary.log
```

Because the proxy is the single writer for a given scanner, the scanner appears
**once** in `notice.log` regardless of how many workers observed its packets.

---

## 5. Hot-subnet propagation

`filterate_SubnetKnock` runs on **workers** and reads the hot-subnet set `hs`, but
a subnet only becomes hot on the **proxy** that owns it. To bridge that,
`hs` uses an `&on_change` hook:

```zeek
global hs: set[subnet] &create_expire=7days &on_change=Scan::hs_changed;

function Scan::hs_changed(s: set[subnet], tpe: TableChange, idx: subnet) {
    if ( tpe == TABLE_ELEMENT_NEW && Cluster::is_enabled() &&
         Cluster::local_node_type() == Cluster::PROXY )
        Cluster::publish(Cluster::worker_topic, Scan::m_w_add_hot_subnet, idx);
}

event Scan::m_w_add_hot_subnet(s: subnet) { add hs[s]; }   # runs on workers
```

The node-type guard ensures only the proxy that just marked a subnet hot fans it
out; worker-side adds (arriving via `m_w_add_hot_subnet`) do not re-publish, so
there is no loop.

> **Migration note.** This replaced `global hs: … &backend=Broker::MEMORY`. The
> Broker-specific `&backend` attribute is deprecated (slated for removal in Zeek
> 9.1) and is *hard-rejected* by the ZeroMQ cluster backend. The `whitelist` /
> `whitelist_subnet` sets in `scan-base.zeek` had `&backend` dropped as well.
> `whitelist_subnet` is populated only by the (currently disabled)
> `scan-inputs.zeek` Input feed, which keeps it in sync via its own explicit
> `Cluster::publish` fan-out. `whitelist` additionally has a *runtime* writer —
> `identify-web-spiders.zeek`, which whitelists web crawlers on the workers — so
> its `Scan::whitelist_ip()` helper explicitly publishes each add to the other
> workers and the proxies (`m_w_add_whitelist_ip`); the receive handler applies
> the add without re-publishing, so there is no loop. `hs` cannot use that
> single-writer pattern (its adds are proxy-owned and it uses `&on_change`),
> while `whitelist` cannot use `&on_change` (its writers and readers are both
> workers, so a node-type guard can't break the publish loop) — hence the two
> different but equivalent mechanisms.

---

## 6. Startup ordering under `-r pcap`

When a worker replays a pcap with `-r`, Zeek drains it the instant the process
starts — potentially *before* the ZeroMQ transport has finished connecting to the
proxy, which would silently drop every `potential_scanner` publish. Cluster
deployments reading pcaps (including the cluster btest) must therefore
`suspend_processing()` at `zeek_init` and `continue_processing()` only once the
worker is connected to the proxy and manager (via `Cluster::node_up`). Live
interface deployments do not have this concern.

See [TESTING.md](TESTING.md) for the concrete ZeroMQ cluster btest that exercises
all of the above.
