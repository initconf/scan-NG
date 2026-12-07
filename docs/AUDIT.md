# scan-NG — Improvement Audit (Zeek 8.1.1)

A package-wide review of the scripts for **detection accuracy**, **efficiency**,
and **code quality**. Findings are grouped by severity; each cites `file:line`
and a concrete fix. Items marked ✅ have been fixed (see git history); the rest
are open.

> Scope note: this is a detect-and-log package. "Standalone" = `zeek -r pcap`
> (single process); "cluster" = worker → HRW proxy → manager/logger. Fixes must
> preserve standalone output unless the change *is* the fix (then baselines are
> re-recorded).

**Status:**
- *Batch A (fixed):* #1 (KnockKnock `>=`), #2 (Backscatter not a scanner), #3
  (AddressScan index), #6 (host-profiling uninitialized `cid`), #7 (`hs` at
  threshold), #11 (real detection label to workers), #14 (spike expiry).
- *Batch B (fixed, cleanup):* hot-path prints removed, dead `c_landmine_*` table +
  vestigial `stats` comments removed, worker `known_scanners` given a `&read_expire`
  safety net. (The "LowPortTroll aggregator is dead" finding was a **false
  positive** — `check_LowPortTroll` is dispatched from `check-scan-impl.zeek` — so
  it was left intact.)
- *Batch C so far (fixed):* #5 (`worker_stats` bounded to scan candidates, via
  `&priority=-5`; baseline-neutral), #8 (un-geolocatable no longer gets the strict
  threshold — catches more/earlier scanners), #9 (port-flux 1-day tumbling window),
  #12 *partial* (history char-class + guarded derefs + conflict key).
- *Resolved (extracted + redesigned):* #12 Interests — removed from scan-ng and
  rebuilt as the standalone **interests-ng** package, keyed on distinct external
  sources per `(host, service)` (the old per-/24 keying is gone), with
  `Interests::Emergent` / `Interests::Popular` and a synthesized btest.
- *Resolved (removed):* #4 PortScan — removed from the package for a separate
  package (it detected nothing and its no-op filter defeated the dispatch gate).
- *Group 3 (fixed):* catch-release now deletes locally (manager + standalone);
  `detect_ts` is the real detection instant so `detect_latency` is time-to-detect;
  AddressScan peer-counting gate precedence fixed (was counting established conns).
- *Group 4 (fixed, cleanup):* removed the dead `ultra_low_threshold_flag` stub and
  dead `hs`-darknet reassignment; fixed the LandMine flipped-connection regex
  (`/\^h/` → `/\^/`); dropped the local-location startup print.
- *2026-11-29 (fixed):* Spike threshold pointer reset with its window
  (`spike-window-reset`); KnockKnock counts exactly, capped at its highest threshold
  (`knock-thresholds-hll`); a late/restarted worker learns a missed scanner
  when it forwards its traffic and the proxy re-announces it (`cluster-late-worker`,
  part of R1).
- *Deferred, revisit (2026-11-29):* backscatter from likely-server ports
  (`backscatter-web-port`, known failure). Left open on purpose because the fix
  risks false positives; to be designed and evaluated on its own, with a
  false-positive evaluation on real traffic.
- *Deferred/design (still open):* unify the two "darknet" definitions (would break
  LandMine's permissive fast path); wire `conn-history` into a detection veto
  (changes suppression); #13 history-matching strictness; `host_profiles`
  persistence; SubnetKnock guilt-by-subnet; backscatter port-cap off-by-one + HLL
  dedup (FP-sensitive, needs a backscatter test); `scan-config` duplicate redefs
  (unqualified vs `Scan::` may differ); HLL option for `hotsubnets`.

---

## High — correctness / major cost

1. **KnockKnock misses high-value scanners in the default config** —
   `check-knock.zeek:207,209`. Thresholds use exact `==` against a HyperLogLog
   *estimate* (default `enable_big_tables=F`), so a count that steps 11→13 never
   equals 12/5 and never fires. Weakens exactly the `knock_high_threshold_ports`
   (445, 3389, …). **Fix:** `>=` for both HIGH and MED (re-firing is harmless —
   `known_scanners` dedups). **Follow-up (2026-11-29):** `>=` was not enough: the HLL could read 12 as
   11. KnockKnock now counts exactly, with its set capped at the highest threshold
   (`knock-thresholds-hll`).
2. **Backscatter is registered as a scanner in cluster mode** —
   `check-scan-impl.zeek:54-65,159-164`. `run_scan_detection` returns `T` for the
   Backscatter branch, so `potential_scanner` publishes `m_w_add_scanner` and
   every worker adds the (victim) IP to `known_scanners` — the opposite of the
   code's stated intent. Standalone is unaffected (it never goes through
   `potential_scanner`). **Fix:** return `F` for the Backscatter branch.
3. **AddressScan skips its first stage and can crash** —
   `check-addressscan.zeek:44-45,93`. `rps_idx`/`rops_idx` `&default=1` skips
   `report_peer_scan[0]=20` (detection starts at 30), and `idx <= |v|` reads
   `v[|v|]` → out-of-bounds on the top stage. **Fix:** `&default=0` and
   `idx < |v|` (the correct idiom is already in `port-flux-density.zeek:41`).
4. **PortScan defeats the worker-side filter for zero detection** —
   `check-scan.zeek:213-219` + `check-portscan.zeek:131-142`. `filterate_PortScan`
   returns `"P"` for every connection (only gated by `activate_PortScan`), and the
   dispatch gate ORs `/P/`, so every new connection is HRW-forwarded and runs the
   full chain — but `run_scan_detection` has no `P` branch and `check_PortScan` is
   a void stub with an early `return`. **Fix:** set `activate_PortScan=F` and drop
   `/P/` from the gate, or wire a real `check_PortScan(): bool` branch.
5. **`worker_stats` grows per external IP on the fast path** —
   `ss.zeek:143-144`. The `scan_candidates` guard is commented out, so an entry +
   HLL is created for every external source on every connection. **Fix:** restore
   `if (orig !in scan_candidates) return;` (validate scan_summary counts).
6. **host-profiling publishes an uninitialized `conn_id` at startup** —
   `host-profiling.zeek:3,54-78`. `global cid: conn_id;` is never assigned; the
   cluster `zeek_init` handlers publish it, inserting a bogus `0.0.0.0` profile
   and logging garbage on every node. (Source of the `field value missing
   (Site::cid$orig_h)` runtime error.) **Fix:** delete the dead block + `cid`.

## Medium — detection accuracy

7. **`hs` marks a subnet hot at the *first* scanner, not the threshold** —
   `hotsubnets.zeek:110`. `add hs[...]` is unconditional; consumers treat `hs`
   like `isHotSubnet()` (≥ threshold). No false NOTICE only because
   `check_SubnetKnock` re-gates on `isHotSubnet`. **Fix:** move the `add` inside
   the `if (result)` block — aligns semantics and cuts premature "S" forwarding
   and `hs` publish volume. (Efficiency; baseline-neutral.)
8. **Un-geolocatable sources get the strict threshold** —
   `check-knock.zeek:136-160`. `haversine_distance_ip` returns `-1` on lookup
   failure, and `-1 < COMMUTE_DISTANCE(320)` sets `high_threshold_flag=T` — the
   12-host requirement — for exactly the hosts we know least about. The adjacent
   `isHotSubnet` escalation is dead (`local a = 0;`). **Fix:** only raise the
   threshold when a real location exists.
9. **Port-flux density only ever grows** — `port-flux-density.zeek:10-13`.
   `&create_expire=100 days` + monotonic HLL → busy ports never look "rare," so
   KnockKnock's rarity-based threshold scaling erodes to never-fires. **Fix:**
   short `&read_expire` (hours) so density reflects a current spike.
10. **Worker `known_scanners` has no expiry** — `scan-base.zeek:60-62`. A dropped
    `m_w_remove_scanner` leaves entries resident forever. **Fix:** safety-net
    `&read_expire` comfortably longer than the manager's 1-day expiry.
11. **Wrong detection label propagated to workers** —
    `check-scan-impl.zeek:146,161`. Workers record `detection="potential scanner"`
    instead of the real heuristic. **Fix:** set `ss$detection` from the actual
    result before publishing.
12. **Interests bugs** — `interests_idx` is keyed by subnet only, so the staged
    threshold pointer is shared across all `(resp,svc)` targets from one source
    subnet → FN on the real target, spurious staging on others
    (`interests.zeek:17,111`); `interest-conflict.zeek:44` indexes that
    subnet-keyed table with an `addr`; the gate regex `/d|D|ShFgfG/` is a literal
    string, not a char class, and `c$conn` is dereferenced unguarded
    (`interests.zeek:77`).
13. **History matching too strict** — Backscatter fires only on exact single-char
    `history=="F"/"R"` (`check-backscatter.zeek:250`), missing `"FA"`,`"HR"`,…;
    the `history=="H" && /s|a/ !in history` guard is dead. AddressScan admits only
    exact `"S"/"SW"/"Sr"/"SWr"` (`check-addressscan.zeek:158`, their own TODO).
    **Fix:** substring/prefix predicates.
14. **Spike detector goes blind for a week** — `scan-spikes.zeek:35-36`.
    `port_spikes` expires at 10 h but `port_spike_idx` at 7 d; after 10 h the set
    resets while the threshold pointer stays advanced. **Fix:** same expiry on
    both.
15. **Ground-truth gaps** — catch-release deletion never runs standalone and the
    manager never cleans its own `known_scanners`
    (`expire-known-scanners.zeek:35`); a missing subnet feed silently disables all
    darknet detection with only `ACTION_LOG` (`site-subnets.zeek:154`,
    `scan-base.zeek:196`); `host_profiles` is empty after any restart, opening an
    FP window (`host-profiling.zeek:7`); `conn-history`'s "FP suppression" only
    logs, it never vetoes detection (`conn-history.zeek`).

## Low — cleanup (clear wins)

- **Hot-path / stdout prints:** `check-backscatter.zeek:49-52` (`zeek_done` dumps
  the entire table), `ss.zeek:176`, `site-subnets.zeek:132`, `blocked-nets.zeek:55`.
- **Dead code:** LowPortTroll aggregator + summary path unreachable
  (`check-lowporttroll.zeek:16-89`); LandMine binds an **undefined**
  `c_landmine_scan_summary` expire_func (`check-landmine.zeek:26-32`); backscatter
  duplicated HLL/set functions + 3-vs-2 port-cap off-by-one; `stats.zeek:103-126`
  vestigial commented publishes; `host-profiling` no-op `Version::at_least` arms;
  `check-landmine.zeek:146` `/\^h/` typo (should be `/\^/`).
- **Config:** `scan-config.zeek` redefines each `skip_*` twice (unqualified +
  `Scan::`) and puts stray `&redef` on redef statements.
- **Logging accuracy:** `scan_summary`'s `detect_latency` is duration, not
  time-to-detect (`ss.zeek:238-252`).

## Design decisions (need your call, not just a fix)

- **PortScan**: *(resolved — removed from the package)*.
- **SubnetKnock guilt-by-subnet**: fires on a host's *first* connection with no
  per-host evidence (`check-knocksubnet.zeek:45`). Consider requiring one
  failed/darknet signal from that specific origin.
- **host_profiles persistence** across restarts (feed-seed or store).
- **History-matching semantics** for Backscatter/AddressScan (see #13).
