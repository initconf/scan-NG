# scan-NG — Design Guide

This document describes how `scan-NG` is put together: the layered script
architecture, the per-connection detection pipeline, and the shared state model.
For the cluster-specific data-flow see [CLUSTER.md](CLUSTER.md); for the
individual heuristics see [DETECTORS.md](DETECTORS.md); for tuning see
[CONFIGURATION.md](CONFIGURATION.md).

All source is under `scripts/` in the `Scan` module namespace. The load order is
defined by `scripts/__load__.zeek`.

---

## 1. Design goals

1. **Many complementary heuristics, one pipeline.** Different scan styles
   (horizontal, vertical, darknet, low-port, subnet-wide, backscatter) have very
   different signatures. Each is a small, independently-toggleable module that
   plugs into a common dispatch path.
2. **Correct under cluster deployment.** State that decides "have we already
   flagged this scanner?" must be authoritative and deduplicated across workers.
   scan-NG uses HRW (rendezvous) hashing to pin each scanner to one proxy that
   owns its state — so a scanner produces exactly one notice no matter how many
   workers saw its packets. (Standalone `zeek -r` runs the same logic in a single
   process.)
3. **Cheap on the fast path.** Workers only run lightweight `filterate_*`
   predicates per connection; the expensive aggregation happens on the proxy,
   and only for connections that already look scan-like.
4. **Fail safe.** Feed-dependent heuristics (e.g. LandMine needs the allocated-
   subnet feed) stay silent rather than mis-fire when their feed is missing.
5. **Detect first, act separately.** The default build only logs. Enforcement
   (dropping, catch-and-release, email) is isolated in separate policy files that
   are disabled out of the box.

---

## 2. Layered architecture

```
                         ┌─────────────────────────────┐
   connection events ───►│ check-scan.zeek             │  worker-side ingress:
                         │  not_scanner() gate         │  whitelists, skip lists,
                         │  filterate_* predicates ────┼─► one-letter tags L S K B A T
                         └──────────────┬──────────────┘
                                        │ conn_info + tags
                                        ▼
                         ┌─────────────────────────────┐
                         │ check-scan-impl.zeek        │  dispatch + cluster routing:
                         │  check_scan_cache() ───HRW──┼─► potential_scanner @ owning proxy
                         │  run_scan_detection()       │  priority L>S>K>B>A>T, first wins
                         │  add_to_known_scanners()    │
                         └──────────────┬──────────────┘
                                        │ on hit
              ┌─────────────────────────┼───────────────────────────┐
              ▼                         ▼                           ▼
   ┌──────────────────┐   ┌────────────────────────┐   ┌──────────────────────┐
   │ NOTICE (proxy)   │   │ AddHotSubnet(orig)     │   │ PortSpike(port,orig) │
   │ -> notice.log    │   │ -> hotsubnets.zeek     │   │ -> scan-spikes.zeek  │
   │    (on manager)  │   │    -> SubnetKnock      │   │    -> Scan::Spike    │
   └──────────────────┘   └────────────────────────┘   └──────────────────────┘

   parallel data plane:   worker_stats ──► aggregate_scan_stats ──► manager_stats
                          (ss.zeek)                                  └► scan_summary.log
```

Script layers:

| Layer | Scripts | Responsibility |
|---|---|---|
| **Foundation** | `scan-base.zeek` | Core types (`scan_info`, `conn_info`, `start_ts`), the `known_scanners` state, helper functions (`get_subnet`, `is_darknet`, `is_failed`, …), and the cluster event declarations. |
| **Ingress** | `check-scan.zeek` | The connection-event handlers, the `not_scanner()` gate, and the per-heuristic `filterate_*` predicates that produce filter tags. |
| **Dispatch** | `check-scan-impl.zeek` | `check_scan_cache` (HRW route or local), `run_scan_detection` (the priority dispatcher), and `add_to_known_scanners` (the sole writer of `known_scanners`). |
| **Detectors** | `check-knock`, `check-knocksubnet`, `check-addressscan`, `check-landmine`, `check-lowporttroll`, `check-backscatter`, `trw`(+`trw-impl`) | Each exposes a `filterate_*` predicate and a `check_*` aggregator. See [DETECTORS.md](DETECTORS.md). |
| **Secondary detectors** | `hotsubnets`, `scan-spikes`, `port-flux-density` | Fire off confirmed scanners / ports rather than raw connections. |
| **Summary** | `ss.zeek` | The per-scanner lifecycle accumulator and `scan_summary.log`. |
| **Support / FP-suppression** | `host-profiling`, `site-subnets`, `skip-services`, `blocked-nets`, `conn-history`, `identify-web-spiders`, `expire-known-scanners`, `stats`, `debug` | Ground-truth of open services, allocated-subnet feed, dynamic skip lists, border-blocked nets, prior-handshake suppression, web-bot whitelisting, scanner expiry, telemetry, logging helper. |
| **Config / policy** | `scan-config`, `site-policy.zeek.example`*, `scan-policy-drop`*, `netcontrol-scan-rules`* | Central tuning; site policy is a template you copy, enforcement a script you load yourself. (*not loaded by the package) |

Scripts commented out of `__load__.zeek` (**not active**): `scan-inputs`,
`netcontrol-scan-rules`, `check-port-knock`. The site-policy template (`site-policy.zeek.example`) and the drop
policy (`scan-policy-drop.zeek`) are not loaded either — load them from your own
`local.zeek`.
`old-scan.zeek` is the legacy Bro-1.5 monolith and is never loaded. The PortScan
family (`check-portscan`, `port-scan`, `port-address-scan`) has been removed
entirely; see [DETECTORS.md](DETECTORS.md#portscan--removed).

---

## 3. The detection pipeline, step by step

1. **Connection event.** `check-scan.zeek` hooks `new_connection`,
   `connection_state_remove`, `connection_attempt`, `connection_rejected`, etc.
   Darknet/hot-subnet candidates use `new_connection` to react before the 5 s
   `tcp_attempt_delay`.
2. **Gate.** `not_scanner()` short-circuits whitelisted sources, `skip_*` lists,
   already-known scanners, `skip_dest_server_ports`, the KnockKnock exception
   file, and Cloudflare/well-known ranges.
3. **Filtration.** Every activated heuristic's `filterate_*` predicate runs. Each
   returns a one-letter **tag** if the connection is a candidate for that
   heuristic (`L`=LandMine, `S`=SubnetKnock, `K`=KnockKnock, `B`=Backscatter,
   `A`=AddressScan, `T`=LowPortTroll). Tags are concatenated into a
   `filterator` string. A 5-minute `uid_table` de-dupes repeat connections.
4. **Route.** `check_scan_cache` builds a `conn_info` (just `conn_id` + first
   timestamp) and, in cluster mode,
   `Cluster::publish_hrw(Cluster::proxy_pool, get_subnet(orig), Scan::potential_scanner, …)`
   — pinning the scanner's subnet to one proxy. Standalone calls
   `run_scan_detection` directly.
5. **Dispatch.** `run_scan_detection` runs the candidate heuristics in fixed
   priority order and **stops at the first match**:
   `LandMine → SubnetKnock → KnockKnockScan → Backscatter → AddressScan → LowPortTroll`.
6. **Confirm.** On any match **except Backscatter**, the scanner is recorded via
   `add_to_known_scanners`, its subnet is fed to HotSubnet via `AddHotSubnet`, and
   `Scan::PortSpike` is raised for the Spike detector. Backscatter is *never*
   registered as a scanner (the point is to avoid blocking DoS victims).
7. **Notify + fan-out.** The heuristic raises a `NOTICE` (written once on the
   logger). In cluster mode the proxy broadcasts `Scan::m_w_add_scanner` to all
   workers so their local `known_scanners` caches suppress further processing.

---

## 4. State model

The key records (all in `scan-base.zeek`):

- **`scan_info`** — the per-scanner record synced across the cluster: `scanner`,
  `status` (confirmed?), `detection` (which heuristic, as a *string*),
  `detect_ts`, `event_peer`.
- **`conn_info`** — `{cid: conn_id, ts: time}`; the minimal unit shipped
  worker→proxy instead of a full `connection` (a proxy cannot see connection
  state, so everything it needs must be serialized).
- **`known_scanners: table[addr] of scan_info`** — the authority for "already
  flagged." Declared twice under role guards: the manager/standalone copy expires
  (`&read_expire = known_scanners_create_expire`, default 1 day, with an
  `expire_func` that drives removal + summary finalization); the worker copy is a
  plain non-expiring cache updated only via `m_w_*` events.

Detector-local aggregation tables (`likely_scanner`, `distinct_peers`,
`landmine_distinct_peers`, `distinct_backscatter_peers`, `hot_subnets`, `hs`,
`interests`, `manager_stats`, …) live **on the proxy** in cluster mode, sharded by
the HRW key, and in the single process in standalone mode. Most carry
`&create_expire`/`&read_expire` for memory bounding.

`enable_big_tables` (default `F`) toggles, throughout the detectors, between exact
`set`-based counting and HyperLogLog cardinality estimation (`opaque of
cardinality`) for the large distinct-host/port counters — a memory/accuracy
trade-off. Exception: KnockKnock always counts exactly. Its thresholds are tiny
(3/5/12) and an HLL could read 12 as 11, so by default its set stops growing at
the highest threshold (at most 12 addresses per scanner and port); with `T` the
set is uncapped.

### Cross-node shared sets

`hs` (the set of hot subnets) must be visible on workers, because
`filterate_SubnetKnock` reads it there, yet it is only *written* on the proxy that
owns a given subnet. It uses an `&on_change` hook that publishes each newly-hot
subnet to the workers via `Cluster::publish` (see
[CLUSTER.md](CLUSTER.md#hot-subnet-propagation)). This replaced the deprecated
`&backend=Broker::MEMORY` auto-sync, which the ZeroMQ cluster backend rejects.

---

## 5. Standalone vs. cluster

The same source runs both ways. `Cluster::publish_hrw` is a no-op when the
cluster is disabled, and every routed event is *also* fired locally, so the
standalone path is behaviour-identical to the old inline code. This is why the
btest suite can exercise each heuristic with a plain `zeek -r pcap` run and still
have a single cluster test validate the distributed dedup. See
[CLUSTER.md](CLUSTER.md).

---

## 6. Extending scan-NG

To add a heuristic:

1. Add a `filterate_<name>(c, darknet): string` predicate in a new script and
   return a unique one-letter tag when a connection is a candidate.
2. Add a `check_<name>(cid, established, reverse): bool` aggregator that updates
   proxy-owned state and raises the `NOTICE` at threshold.
3. Wire the tag into `run_scan_detection` (`check-scan-impl.zeek`) at the desired
   priority, gated on an `activate_<name>` flag.
4. Register the `Notice::Type` and the `activate_<name>` option; surface the
   option in `scan-config.zeek`.
5. Keep all cluster-shared decision state proxy-authoritative and serialize
   everything the proxy needs into the routed event args. Follow the
   HRW-dedup pattern already used by `potential_scanner`.
