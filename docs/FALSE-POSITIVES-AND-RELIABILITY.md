# scan-NG — False Positives & Reliability

Two analyses: **(1)** where benign traffic gets flagged as a scanner, tabulated
with a remediation path, and **(2)** reliability / fault-tolerance gaps. This is a
design/roadmap document — nothing here is implemented yet.

> Two framing facts for the shipped build:
> - `scan-inputs.zeek` is **not loaded**, so the file whitelists
>   (`ip-whitelist.scan.2`, `subnet-whitelist.scan.2`) are dead — `Scan::whitelist`
>   is populated only by web-spider detection. The `not_scanner()` whitelist gates
>   (`check-scan.zeek:57,65`) are effectively empty.
> - The drop policy (`scripts/scan-policy-drop.zeek`) is **not loaded**,
>   so detections produce NOTICEs + `known_scanners` entries but no `ACTION_DROP`
>   by default. "Flagged" below means "logged and drop-eligible once enforcement
>   is turned on."
> - The package ships **no site policy at all** (no `Site::local_nets`, no
>   whitelists, no feeds). Several mitigations named below therefore start out
>   *empty* rather than merely small — see `scripts/site-policy.zeek.example`.

---

## 1. False-positive scenarios

Likelihood is for the **default build** (enforcement off). Note that the
mitigations listed as "hand-listed" or "tiny" refer to what a tuned deployment
would have; the shipped package starts with these sets empty, so an untuned
deployment should expect the HIGH-likelihood rows to fire until it populates
`site-policy.zeek`.

| # | Detector | Benign scenario | Why it fires (file:line) | Existing mitigation | Likelihood |
|---|---|---|---|---|---|
| F1 | **SubnetKnock** | Benign host in a hot /24 or /64 — CGNAT/NAT, shared hosting, campus/dorm, cloud region — flagged on its **first packet**, even a fully-established SF to a live server. | `filterate_SubnetKnock` returns `"S"` on subnet membership alone, ignoring state/port/darknet (`check-knocksubnet.zeek:19-30`); `check_SubnetKnock` NOTICEs "1 hosts" (`:45-54`); `new_connection` invokes it on the first SYN (`check-scan.zeek:259`). | `not_scanner()` (whitelist empty by default), `never_drop_nets`, `ignore_hot_subnets` (one /44). **No per-origin corroboration.** | **HIGH** |
| F2 | **SubnetKnock / HotSubnet** | Multi-tenant cloud/CDN/hosting **/24** goes hot from 10 of its own tenants, then flags benign tenants. | HotSubnet aggregates by /24 with no multi-tenancy notion (`hotsubnets.zeek:130-155`); drives `hs`. | CDN/cloud ranges must be hand-listed in `never_drop_nets`; **no generic AWS/GCP/Azure/OVH/DO exclusion**. | **HIGH** |
| F3 | **HotSubnet** | A /24 crosses 10 "scanners" that are themselves **upstream FPs** (F4/F5/F6), cascading into SubnetKnock. | `AddHotSubnet` called for every confirmed scanner with no independence/quality check (`check-scan-impl.zeek:60`). | tiny allowlist. FP **amplifier**. | **MED-HIGH** |
| F4 | **AddressScan** | Legit fan-out to **down/decommissioned/filtered** hosts: monitoring (Nagios), backup agents, config mgmt, or an MTA to unreachable MX → 20 distinct failed peers. | distinct-`resp` count fires at 20 for non-server ports (`check-addressscan.zeek:280-309`); admits SYN-only history (`:160`). | `skip_dest_server_ports`, local infra in `skip_scan_sources` (both empty until you populate them); `host_profiles` check is **commented out** (`:198-199`). | **HIGH** |
| F5 | **AddressScan** | TCP **P2P / DHT / BitTorrent / blockchain** client SYNing many transient/unreachable peers. | same path; UDP is suppressed but TCP P2P is not (`scan-config.zeek:142`). | none specific. | **MED-HIGH** |
| F6 | **LandMine** | **Stale/partially-loaded subnet feed** marks a *live* subnet as darknet → benign traffic to 5 real hosts is "darknet." | main path computes darknet inline as `resp !in subnet_table` (`check-scan.zeek:152`), **bypassing** `is_darknet()`'s count-consistency guard and 2-hr `allocated_cache` grace (`scan-base.zeek:199-211`). | `is_darknet()` guards used only by `new_connection`; feed-empty backfills are commented-out FIXMEs (`site-subnets.zeek:139-171`). | **MED-HIGH during any feed reload/outage** |
| F7 | **KnockKnock** | **Un-geolocatable / new-allocation / IPv6** source doing modest legit fan-out — needs only **3** failed hosts on a common port. | un-geolocatable (distance `-1`) deliberately gets the low threshold (`check-knock.zeek:155-162,215`). | `host_profiles` (KnockKnock-only, empty after restart), `ipportexclude`. | **MED-HIGH** |
| F8 | **KnockKnock** | Sticky/roaming client (laptop mounts, AD/Kerberos, Dropbox LAN-sync, BigFix) retrying a **moved/decommissioned** server across targets. | medium/high branches at 5/12 (`check-knock.zeek:211-214`); sensitive ports elevated but reachable. | elevated `knock_*_threshold_ports`; `host_profiles` (restart-fragile). | **MED** |
| F9 | **LandMine** | Recently-**decommissioned** IP still contacted; multicast/broadcast toward unallocated space. | inline darknet ignores `allocated_cache` (`check-scan.zeek:152`). | `landmine_ignore_ports`. | **MED** |
| F10 | **LowPortTroll** | Client touching 5 distinct low ports that reset/refuse (RPC/SunRPC/SMB/portmapper). | any `<1024/tcp` not in `troll_skip_service` (`check-lowporttroll.zeek:116-120`); 111/135/139/389/631/548 not excluded. | `troll_skip_service`, `neighbor_nets`, established excluded. | **MED** |
| F11 | **Backscatter** | Asymmetric routing / tap placement makes a real server's SYN-ACKs look like backscatter. | `TCP_SYN_ACK_SENT + resp INACTIVE` / `F`/`R` history (`check-backscatter.zeek:245-248`). | **Backscatter is NOT registered as a scanner** (`check-scan-impl.zeek:54`), so this is a cosmetic NOTICE, not a block. | **LOW** |

### Package-wide suppression gaps (the root causes)

1. **No per-origin corroboration before SubnetKnock** — fires on subnet membership with zero evidence the host itself did anything (root of F1, and F3 via the cascade).
2. **conn-history only LOGS, never vetoes** — `outgoing_SF`/`conn_duration` raise NOTICEs but the `not_scanner` hook that would exempt a host we have a healthy established/long relationship with is commented out (`check-scan.zeek:87-89,106-108`).
3. **Operator whitelist is dead** — `scan-inputs.zeek` unloaded; editing `ip-whitelist.scan.2` has no effect.
4. **`host_profiles` is not persisted and is KnockKnock-only** — empty after every restart (`host-profiling.zeek:5`); AddressScan/SubnetKnock/LandMine never consult it.
5. **LandMine bypasses its own darknet safeguards** on the dominant path (F6/F9).
6. **No default cloud/CDN/hosting exclusion** — suppression is a hand-maintained IP list (F2).
7. **HotSubnet has no scanner-independence requirement** — FP amplifier (F3).
8. **Un-geolocatable → lowest threshold** — protective against evasion, but exposes benign new-allocation/IPv6 sources (F7).

### Remediation path (prioritized)

| Pri | Fix | Addresses | Notes |
|---|---|---|---|
| **P1** | **Per-origin corroboration for SubnetKnock** — require the flagged host to have ≥1 scan-like/failed connection of its own (`is_failed`, `require_failed` lever) plus, optionally, a distinct-failed-destination count, before firing — not subnet membership alone. | F1, and F3 cascade | Single highest-value FP fix. **Implementation note (attempted, reverted):** not a contained change. SubnetKnock is fast-pathed at `new_connection` (`check-scan.zeek:260`) to beat `tcp_attempt_delay`, but `is_failed()` can't be judged at connection *start*; deferring hot-subnet evaluation to `connection_state_remove` (where the outcome is known) changes the pipeline processing *order* and ripples into LowPortTroll / scan_summary timing. The correct approach is a **refactor**: make SubnetKnock a self-contained detector evaluated at `connection_state_remove` (use the worker-synced `hs` set for the hot test — `isHotSubnet` needs proxy-only `hot_subnets_idx`; HRW-route the failed-destination evidence to the owning proxy), remove it from the `new_connection` fast-path and the main dispatch, and re-baseline HotSubnet/SubnetKnock/LowPortTroll/scan_summary with each shift understood. `require_failed` is baseline-neutral only where scanners already fail (they do), so real detections are preserved; the change is the FP suppression of *successful* connections from hot-subnet hosts. |
| **P1** | **Wire conn-history into `not_scanner()`** — exempt origins in `outgoing_SF` / long-duration relationships. | F1, F4, F8 | Code exists; uncomment + gate. Cluster: replicate the sets (or check on the proxy) so the veto is global. |
| **P2** | **Default cloud/CDN/hosting exclusion** — ship a maintained feed (AWS/GCP/Azure/OVH/DO/known CGNAT) into `skip_scan_nets`, and exclude those ranges from HotSubnet aggregation. | F2, F3 | Feed-driven so it stays current. |
| **P2** | **Persist + broaden `host_profiles`** — survive restart (same pattern as interests-ng's baseline persistence), and consult it in AddressScan/SubnetKnock/LandMine. | F4, F7, F8 | Removes the post-restart FP window. |
| **P2** | **Route all darknet decisions through `is_darknet()`** — restore the `allocated_cache` grace + feed-count guard on the `connection_state_remove` path; add a feed-staleness alert (`ACTION_EMAIL`) and a fail-safe. | F6, F9 | Careful: `is_darknet()` returns F on an empty feed, so keep LandMine's empty-feed fail-safe. |
| **P3** | **HotSubnet independence** — require the N scanners to be corroborated (distinct detectors, or a per-scanner confidence), or raise the /24 threshold, or gate on the cloud/CDN feed. | F3 | |
| **P3** | **Load an operator whitelist** — enable `scan-inputs` (or an equivalent Input feed) so `ip-whitelist.scan.2` works. | all | |
| **P3** | **Reconsider un-geolocatable threshold** — a middle threshold (5) rather than the lowest (3), or require corroboration for unknown-origin. | F7 | Tension between evasion resistance and FP. |

---

## 2. Reliability & fault-tolerance

| # | Area | Gap | Impact | Path |
|---|---|---|---|---|
| R1 | **Cluster membership change** | **No `Cluster::node_up`/`node_down` handlers anywhere.** On a proxy join/leave, HRW re-partitions which proxy owns a scanner's /24, but the departing proxy's in-flight aggregation state (`likely_scanner`, `distinct_peers`, `landmine_distinct_peers`, `distinct_backscatter_peers`, `hot_subnets`) is **not migrated**, and worker pre-filter caches are **not cleared**. | Scanners mid-detection on a departing proxy **lose progress** (detection delay / reset); a re-added proxy may double-count. *Correction 2026-11-29:* confirmed `known_scanners` are owned by the proxy for the scanner's /24, not the manager, so a departing proxy's confirmed scanners are lost too. *Partly fixed:* a late/restarted worker learns a scanner it missed the first time it forwards its traffic (the proxy re-announces it, `Scan::m_w_known_scanner`). | Add `node_up`/`node_down` handlers: clear worker pre-filter caches (`hs`, worker `known_scanners`) on membership change so HRW keys repartition cleanly; accept the mid-detection reset, or move critical aggregation to the storage framework. |
| R2 | **State survives restart** | `host_profiles`, hot-subnet state, and detector aggregation are **in-memory only**. A restart drops the open-service ground truth and all in-progress detection. | Post-restart FP window (F4/F7) + detection amnesia until state rebuilds. | Persist `host_profiles` (and optionally the confirmed-scanner set) to disk/Broker-store and reload at startup — same mechanism proven in interests-ng's baseline persistence. |
| R3 | **Feed failure / staleness** | Missing subnet feed silently disables LandMine with only `ACTION_LOG` (`site-subnets.zeek`), and a *stale* feed drives F6. `blocked-nets` failure is `ACTION_EMAIL` (better). No staleness/age check or retry backoff surfaced. | Silent detection loss (LandMine) or FP surge (F6) on feed problems. | Escalate `MissingSubnetsFeed`/`SubnetTableZero` to `ACTION_EMAIL`; add a feed-age/last-good-load check; keep the last good table on a failed reload rather than zeroing. |
| R4 | **Cluster event delivery under load** | Critical state moves via `Cluster::publish`/`publish_hrw` (`potential_scanner`, `m_w_*`). Under ZeroMQ backpressure/overload these can be **dropped**. | Missed detections (FN) and `known_scanners` desync across nodes. | Consider the overload/backpressure knobs, and back the most critical shared state (`known_scanners`) with the storage framework rather than best-effort events; add drop counters to `stats.zeek`. |
| R5 | **Unbounded tables** | `shut_down_thresh_reached: table[addr] of bool` has **no expiry** (`check-addressscan.zeek:63`); grows per shutdown-threshold scanner. (Most other tables now carry `&create_expire`/`&read_expire`.) | Slow memory growth on a long-lived sensor. | Add `&create_expire` (e.g. 1 day). Audit remaining growing tables for expiry. |
| R6 | **Startup ordering** | Detection is live before the subnet feed finishes its async `Input` load; feed-dependent detectors run against a partial table briefly. | Brief LandMine mis-classification window at startup (F6-like). | LandMine's empty-table fail-safe covers the empty case; a partial-load window remains. A "feed loaded" gate is possible but suspend-based gating risks the pcap-termination deadlock seen elsewhere — prefer an `is_darknet()` count-consistency guard on all paths (R3/F6). |
| R7 | **Already fixed** | Worker `known_scanners` now has a `&read_expire` safety net; catch-release now deletes locally (manager + standalone); Broker→`Cluster::publish` + `&on_change` migration for ZeroMQ. | — | Done (see git history / `docs/AUDIT.md`). |

### Reliability priorities
1. **R1 (cluster membership handlers)** — the clearest fault-tolerance gap; a real HA cluster needs `node_up`/`node_down` state management.
2. **R2 (persist `host_profiles`)** — overlaps with the FP work (P2) and removes restart amnesia.
3. **R3 (feed staleness/alerting + keep-last-good)** — turns silent failures into actionable ones and cuts F6.
4. **R4 (critical-state durability under overload)** — for high-volume deployments.
