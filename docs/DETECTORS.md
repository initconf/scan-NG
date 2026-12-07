# scan-NG — Detector & Notice Reference

Reference for every detection heuristic and every `Notice::Type` the package can
raise. For the pipeline that drives these, see [DESIGN.md](DESIGN.md).

Each primary detector exposes two functions: a cheap worker-side
`filterate_<name>` predicate that returns a one-letter **filter tag**, and a
proxy-side `check_<name>` aggregator that owns the counting state and raises the
`NOTICE`. `run_scan_detection` (`check-scan-impl.zeek`) evaluates the tags in a
fixed precedence and stops at the first match.

**Dispatch precedence (first match wins):**
`LandMine (L) → SubnetKnock (S) → KnockKnockScan (K) → Backscatter (B) → AddressScan (A) → LowPortTroll (T)`

---

## Primary heuristics

### LandMine — `L` — `check-landmine.zeek`
Darknet detection. Any external host that touches at least
`landmine_thresh_trigger` (default **5**) *distinct dark* local addresses — local
by `Site::is_local_addr` but **not** present in the allocated-subnet feed
(`Scan::subnet_table`) — is a scanner. Because unallocated space hosts nothing
legitimate, this is high-confidence and fires fast (darknet connections skip the
`tcp_attempt_delay` via `new_connection`).
- **Fail-safe:** requires `|subnet_table| ≥ 1`, so LandMine cannot fire before the
  subnet feed loads. With no feed configured it stays silent.
- Ignores ICMP (unless `allow_icmp_landmine_check`) and `landmine_ignore_ports`.
- Notices: `LandMine`, `LandMineSummary`.

### SubnetKnock — `S` — `check-knocksubnet.zeek`
"Guilt by subnet." Once a /24 or /64 has been marked **hot** (see HotSubnet),
block any host from that subnet on its *very first* connection. Delegates all
hotness bookkeeping to the HotSubnet module (`orig in hs || isHotSubnet(orig)`).
Highest priority after LandMine.
- Notice: `SubnetKnock`.

### KnockKnockScan — `K` — `check-knock.zeek`
The flagship heuristic — an external host contacting *many distinct local hosts on
the same non-existent service/port* is knocking on closed doors. Records
`(orig, dst_port) → {responders}` and applies a **distance- and rarity-scaled
threshold**:
- HIGH = 12 (`HIGH_THRESHOLD_LIMIT`), MED = 5, LOW = 3.
- GeoIP haversine distance `< COMMUTE_DISTANCE` (320 mi), a rare destination port
  (low port-flux density ≤ 2), or membership in `knock_high_threshold_ports`
  raises the bar to HIGH; `knock_medium_threshold_ports` / flux ≤ 5 → MED.
- Skips established / `SF` / mid-stream traffic and anything to a known-open
  service (`Site::host_profiles`) or in the `ipportexclude_file`.
- Notices: `KnockKnockScan`, `KnockKnockSummary`, `LikelyScanner`,
  `IgnoreLikelyScanner`, `KnockSummary`.

### Backscatter — `B` — `check-backscatter.zeek`
Distinguishes real scanning from **DoS backscatter** — the SYN-ACK / FIN / RST
reflections a victim sends when someone spoofs your address space in a flood. The
goal is to *avoid* blocking those victims. Matches SYN-ACK-only, `history` = `F` /
`R`, or half-open-without-SYN connections; classifies backscatter when a source
reflects to ≥ `BACKSCATTER_THRESH` (10) responders across ≤ `BACKSCATTER_PORT_THRESH`
(2) source ports.
- **Never registered as a scanner** — the dispatcher special-cases
  `heuristic != "Backscatter"`, so no `known_scanners` / HotSubnet / PortSpike
  side-effects.
- Notice: `Backscatter`.

### AddressScan — `A` — `check-addressscan.zeek`
Classic horizontal fan-out: one source touching many distinct destinations.
Counts distinct responders per origin against a staged vector
`report_peer_scan` = {20, 30, 50, 100, 1k, …} (inbound) /
`report_outbound_peer_scan` (outbound); server-port scans require > 99. Separately
raises `ShutdownThresh` at `shut_down_thresh` (100) and a `ScanSummary` roll-up at
`scan_summary_trigger` (25).
- Notices: `AddressScan`, `ScanSummary`, `ShutdownThresh`.

### LowPortTroll — `T` — `check-lowporttroll.zeek`
Flags hosts probing many *distinct privileged ports* (< 1024). Accumulates
distinct low ports per origin; fires `LowPortTrolling` at `priv_scan_trigger` (5),
excluding `Site::neighbor_nets` and `troll_skip_service`. Emits a
`LowPortScanSummary` roll-up at `lowport_summary_trigger` (10).
- Notices: `LowPortTrolling`, `LowPortScanSummary`.

### PortScan — *removed*
Per-destination vertical port fan-out (one source, one destination, many ports)
is **not implemented**. An earlier attempt was wired into the dispatch gate but
detected nothing while costing performance, so it was removed rather than shipped
broken. It is recorded here so the mistakes are not repeated:

- `check_PortScan` never ran — its body sat behind an early `return`, and
  `run_scan_detection` had no `P` branch.
- `filterate_PortScan` returned `"P"` for **every** connection (it had no real
  predicate), so the worker-side dispatch gate was always true: every connection
  was HRW-forwarded to a proxy for zero detection.
- Even with the body enabled it had bugs: `known_scanners[orig]$status`
  dereferenced without an `in` membership check (runtime error on the first
  non-scanner), a field assigned to a missing table key, and an
  off-by-one/out-of-bounds pair in its threshold check.
- Its `scan_triples` state (`table[addr] of table[addr] of set[port]`) had no
  expiry and no HyperLogLog option — an unbounded exact-set structure that the
  original authors had themselves flagged as heavy.

**If you implement vertical scan detection**, the lessons are: give the
`filterate_` predicate a genuinely cheap, selective test (e.g. unestablished TCP
to a non-server port) so only real candidates are forwarded; bound the state with
`&create_expire` and an HLL path for high-cardinality sources; and land it with a
btest driving a crafted trace (one source → one destination → 50+ distinct
ports). The removed implementation is preserved in the project's internal
history if you want to read it.

### TRW — `trw.zeek` + `trw-impl.zeek` (module `TRW`) *(disabled)*
Threshold Random Walk (Jung et al.) — a sequential-hypothesis-test scanner
detector. Maintains a per-source likelihood ratio updated on each new local
destination (success decrements, failure increments) and flags when it crosses
the upper threshold derived from `target_detection_prob` (0.99) /
`target_false_positive_prob` (0.01). **Disabled in the shipped config** via
`TRW::use_TRW_algorithm = F`. Notices: `TRWAddressScan`, `TRWScanSummary`.

---

## Secondary detectors

These fire off *confirmed scanners* or *ports*, not raw connections.

### HotSubnet — `hotsubnets.zeek`
Tracks how many confirmed scanners originate from each /24 or /64. `AddHotSubnet`
(called from `run_scan_detection` on every confirmed scanner) records the source
in `hot_subnets[subnet]` and the shared set `hs`, then checks the staged
`hot_subnets_threshold` = {10, 25, 100, 200, 255, 500, …}. Once hot, the subnet
enables SubnetKnock for all its members. Notice: `HotSubnet`.

### Scan::Spike — `scan-spikes.zeek`
Detects surges in the number of unique scanners hitting one port (worm/botnet
sweeps). Manager-authoritative: accumulates `port_spikes[service] → {scanners}`
and fires `Spike` against `uniq_scanners_on_port_threshold` = {10, 20, …}.
Notice: `Spike`.

### port-flux-density — `port-flux-density.zeek`
Measures a port's "flux density" = distinct scanner IPs seen hitting it (per-port
HyperLogLog). KnockKnock and SubnetKnock consume this to scale their thresholds —
a rarely-scanned port gets a stricter threshold. Notice: `ScanSpike` (its `NOTICE`
call is currently commented out).

### Interests — *extracted*
Inbound-attention detection (many external sources converging on one local
`(host, service)` — the inverse of scanning) used to live here as `interests.zeek`
+ `interest-conflict.zeek`. It counted per remote /24, which missed the "random
IPs from everywhere" case, and has been redesigned and moved to the standalone
**interests-ng** package (`Interests::Emergent` / `Interests::Popular`).

---

## Support modules (false-positive suppression & feeds)

| Module | Role | Notices |
|---|---|---|
| `host-profiling.zeek` | Learns legitimately-open local `(host, port)` services so scanners aren't flagged for hitting real servers. Writes `host_open_ports.log`. | — |
| `site-subnets.zeek` | Loads the allocated-subnet feed that defines darknet space for LandMine. | `Watched_Subnet`, `AllocatedSubnetRemoved`, `DarknetSubnetAdded`, `SubnetTableZero`, `ReactivatingSubnetTable`, `MissingSubnetsFeed` |
| `skip-services.zeek` | Dynamic port-exclusion feed (`portexclude_file`). | `SkipPort`, `RemoveSkipPort` |
| `blocked-nets.zeek` | Border-blocked subnet list (`blocknet_feed`), used by the (disabled) drop policy. | `BlocknetsIP`, `BlocknetsFileReadFail` |
| `conn-history.zeek` | Suppresses FPs when local hosts had already completed handshakes to / long connections with a newly-flagged scanner. | `OutgoingSF`, `LongDuration` |
| `identify-web-spiders.zeek` | Whitelists well-behaved crawlers (`robots.txt`, known bot UAs). | `WebCrawler` |
| `expire-known-scanners.zeek` | The removal / unblock path, driven by NetControl catch-and-release. | `Removed`, `NotRemoved` |
| `stats.zeek` / `debug.zeek` | Telemetry / logging helper. | — |
| `scan-base.zeek` | Foundation (auth/guessing notices declared here). | `PasswordGuessing`, `SuccessfulPasswordGuessing`, `DisableCatchRelease` |

Notices declared only in **disabled / unloaded / extracted** scripts
(`scan-inputs`, `check-port-knock`, `old-scan`, and the removed PortScan
family) are not emitted
by the shipped build — e.g. `PurgeOnWhitelist`, `WhitelistAdd/Changed/Removed`,
`Whitelist`, `Blacklist`.

---

## Filter-tag summary

| Tag | filterate | check | activate flag | registered detection string |
|---|---|---|---|---|
| `L` | filterate_LandMineScan | check_LandMine | `activate_LandMine` | `"LandMine"` |
| `S` | filterate_SubnetKnock | check_SubnetKnock | `activate_SubnetKnock` | `"SubnetKnock"` |
| `K` | filterate_KnockKnockScan | check_KnockKnockScan | `activate_KnockKnockScan` | `"KnockKnockScan"` |
| `B` | filterate_Backscatter | check_Backscatter | `activate_Backscatter` | `"Backscatter"` (not a scanner) |
| `A` | filterate_AddressScan | check_AddressScan | `activate_AddressScan` | `"AddressScan"` / `"ShutdownThresh"` |
| `T` | filterate_LowPortTroll | check_LowPortTroll | `activate_LowPortTrolling` | `"LowPortTrolling"` |

The detection is carried as a **string** in `scan_info$detection`, not an enum;
`"potential scanner"` is a transient placeholder set before a heuristic confirms.
