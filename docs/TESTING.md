# scan-NG — Testing Guide

The package ships a `btest` suite under `tests/`. Every heuristic, every
secondary detector (HotSubnet, Spike, scan_summary), the false-positive
suppression paths, the feeds, the drop policy, the unblock path, and the
pipeline's work/state bounds are covered, standalone and on a real ZeroMQ
cluster.

Verified on Zeek **8.1.1**, **8.2.1**, **9.0-dev** and **9.1-dev** (ZeroMQ cluster backend).

---

## 1. Running the suite

```sh
cd tests
btest -j                             # everything, all CPUs (~45 s; `make test` does this)
btest -d scan-ng.summary-accuracy    # verbose output for one test
btest -U scan-ng.summary-accuracy    # (re-)record its baseline
```

A healthy run reports the known failures (§6) as *expected*:
`N of M tests failed (with N expected to fail)`. Anything else is a regression.

---

## 2. The test environment is hermetic

Nothing a test asserts may depend on the machine it runs on. Four host
dependencies can leak in (a GeoIP DB update on the test host broke the
ScanSpike baseline on 2026-11-27 with no code change). All are neutralised in
`tests/Files/testing-config.zeek`, which `$PACKAGE` loads after the package
(alongside the suite's `Site::local_nets`, `192.168.0.0/16`):

| Leak | Why it mattered | Neutralised by |
|---|---|---|
| **GeoIP** (whatever DB the host has) | Not just log text: KnockKnock raises its threshold for scanners within `COMMUTE_DISTANCE` of the target, so a DB update changes *which scanners are detected*. | A committed fixture DB, `Files/GeoIP/test-city.mmdb` (`mmdb_city_db`), with no fallbacks. |
| **Feeds** (subnets, blocknet, KnockKnock exceptions, port excludes) | A site's feed content changes over time and is loaded asynchronously, so under `zeek -r` it can land part-way through a trace. | All four feed paths pinned empty. Feed features are tested with committed fixtures (§4). |
| **Config-framework files** | Overwrite options such as `knock_high_threshold_ports` at runtime — including a test's own `redef`. | `Config::config_files` emptied. |
| **`Scan::local_ip`** | Replaced at startup by an async DNS lookup of the host's own name; it is the origin of `scan_summary.log`'s `distance`. | Pinned to `192.168.0.0` with `Scan::resolve_local_ip = F`. |

HyperLogLog estimates are deterministic because `btest.cfg` sets
`ZEEK_SEED_FILE`. The custom `Files/diff-canonifier` still masks
`port-flux-density: <n>` (the HLL estimate shifts across Zeek versions); GeoIP
distances are no longer masked — they are real assertions now.

### The GeoIP fixture
`Files/GeoIP/test-city.mmdb` is invented: nothing in it comes from a real GeoIP
database. The synthetic traces use private addresses only (the site is
`192.168.0.0/16`, every scanner lives in its own `10.N.x.0/24`), and
`Scripts/gen-geoip-fixture.py` gives each of those networks a place: the site, one
scanner 39 miles away, the others in far capitals. The script holds the whole
table; rebuild the file after changing it:

```sh
python3 Scripts/gen-geoip-fixture.py Files/GeoIP/test-city.mmdb     # needs mmdb-writer, netaddr
```

Because the scanners are private addresses that are not local,
`testing-config.zeek` also sets `Site::private_address_space_is_local = F`.

---

## 3. Ground-truth traces

The traces are synthetic: every count, timestamp and scanner is chosen, so the
tests pin down *exactly* what must be reported. `Scripts/gen-synthetic-traces.py` (scapy)
generates `Traces/synth-*.pcap`; each function's docstring is that trace's ground
truth, and the matching test's `@TEST-DOC` restates what it asserts. Sources are
chosen from the GeoIP fixture with known distances (FAR > 1000 mi; NEAR = 39 mi),
each in its own /24 unless a scenario needs otherwise. A local→local UDP
heartbeat advances packet time so timer-driven state (worker flushes, summary
reports, window expiry) actually runs under `zeek -r`.

```sh
python3 Scripts/gen-synthetic-traces.py Traces                 # all
python3 Scripts/gen-synthetic-traces.py Traces synth-spike     # one
```

When designing a scenario, check the package defaults it touches (e.g.
`knock_high_threshold_ports`, `troll_skip_service`, `skip_services`). The
scenarios were also chosen to stay valid at a site that adds 8443/7000 to
`knock_high_threshold_ports`; `lowport-thresholds` adds 110/143/443/587/636/993
to `troll_skip_service` itself, as a site would.

Assertions use `Scripts/log-rows` (on `PATH` in tests), which counts log rows
matching `field=value` / `field~regex` conditions:

```sh
test "$(log-rows scan_summary.log scanner=1.2.3.4 total_conn=30)" = 1
```

---

## 4. What is covered

### Detection heuristics
| Test | Asserts |
|---|---|
| `knock-thresholds` | KnockKnock tiers at and one below each boundary: rare port → 12, flux 3–5 → 5, flux ≥ 6 → 3; a source within commute distance stays at 12. (Exact counting.) |
| `knock-config-ports` | `knock_high_threshold_ports` overrides the flux tiers; `knock_skip_services` drops a port. |
| `lowport-thresholds` | LowPortTrolling on the 5th distinct privileged port; skip-listed and unprivileged ports don't count. |
| `backscatter-not-a-scanner` | Reflections → one Backscatter notice; the victim is **not** a scanner (no known_scanners / HotSubnet / Spike / summary). |
| `hotsubnet-subnetknock` | 10 scanners from a /24 → HotSubnet; a never-seen host from it is caught on its first probe; control with SubnetKnock off. |
| `feed-subnets-landmine` | The subnet feed decides darknet; LandMine fires on the 5th dark address, on that probe's first packet. |

### Scan::Spike and scan_summary
| Test | Asserts |
|---|---|
| `summary-accuracy` | Every scan_summary row exact: start/end/detect ts, total_conn, total_hosts_scanned, duration, country; post-detection traffic still counted; nothing double-counted; scanners don't bleed into each other. |
| `spike-count` | Spike n=10 exactly once, at and attributed to the 10th distinct scanner on the port; every spiking scanner is a confirmed, summarised scanner. |
| `spike-window-reset` | A fresh 10-h window spikes again at 10 (the threshold pointer resets with the window). |

### False-positive suppression and configuration
| Test | Asserts |
|---|---|
| `benign-no-alerts` | Wide-but-successful clients, repeated sessions and outbound probing: no notices, no per-scanner state; host-profiling learns exactly the 21 real services. |
| `host-profiling-suppression` | A probe to a known-open service is not a closed door (with a no-profile control). |
| `web-spider-whitelist` | robots.txt fetchers and bot User-Agents are whitelisted, then ignored. |
| `gate-options` | whitelist, whitelist_subnet, skip_scan_sources, skip_scan_nets, ipportexclude, skip_dest_server_ports each exempt exactly what they name. |
| `feed-portexclude`, `feed-knock-exceptions` | Feed fixtures load and take effect (with controls). |
| `drop-policy` | The optional drop policy: never_drop_nets, blocknet precedence, skip_services. |
| `catch-release-removal` | catch_release_forgotten removes the scanner (Scan::Removed); a still-active scanner is re-detected on its next probe. |

### Efficiency and state
| Test | Asserts |
|---|---|
| `optimization-dispatch` | run_scan_detection runs exactly once per scan-like connection and never after confirmation (24 runs for 45 probes). |
| `state-bounds` | One entry per scanner in each per-scanner table; nothing for benign traffic; worker_stats fully flushed. |
| `stats-standalone` | Standalone telemetry is cumulative and never compounds: `run_scan_detection` stays 24 across 2 h of dumps. |

### Cluster
Real four-process ZeroMQ clusters (manager-as-logger, 1 proxy, 2 workers) built on
the shared harness in `tests/Files/cluster/`. A synthetic trace is split so each
connection goes to one worker while a scanner's connections are spread across
both; the heartbeat goes to both. Workers start replaying only after a
proxy-driven start barrier (ping/pong/go): `Cluster::node_up` alone was not
enough to guarantee a worker receives the proxy's first broadcast. Some tests use
`--pseudo-realtime` and therefore assert durations rather than absolute times.
Write anything `check.sh` polls to a file, not stdout: stdout is buffered until
the node exits.

| Test | Asserts |
|---|---|
| `cluster` | Both workers replay the same two scanners; exactly one notice each (HRW dedup). |
| `cluster-host-open-ports` | Both workers see the same 21 services; the manager logs each exactly once. |
| `cluster-hotsubnet` | Hot-subnet state reaches the workers: HotSubnet, then SubnetKnock on a new host's first probe. |
| `cluster-spike` | Manager-side Spike counting across workers: exactly one n=10, attributed to the 10th scanner. |
| `cluster-summary-accuracy` | scan_summary aggregated across workers equals the ground truth. |
| `cluster-stats` | The manager logs aggregated worker STATISTICS. |
| `cluster-proxy-pool` | A worker whose proxy pool is short of the layout (a lost `node_up`) warns once in reporter.log and raises `Scan::ProxyPoolDegraded`; healthy clusters (`cluster-stats`) never warn. |
| `cluster-late-worker` | A worker started after both scanners were detected, replaying their traffic, learns both from the proxy's re-announcements (`Scan::m_w_known_scanner`) with no duplicate detections. Fails without the re-announcement. |

Each test gets its own ports (`@TEST-PORT`), so cluster tests run in parallel
with everything else; the slowest, `cluster-summary-accuracy` (~40 s, waiting
on the proxy's report timers), sets the suite's wall time. The cluster tests need
`tcpdump` (to split a trace across the workers) and a Zeek built with ZeroMQ.

Harness notes for tests with a late node: list it in `barrier_exclude` (common.zeek)
so it does not hold up the start barrier, and add it to `cluster-layout.zeek`
itself. A node added with `redef Cluster::nodes +=` in a script handshakes fine
at startup but cannot complete the ZeroMQ handshake when it joins later (seen
on 9.0.0-dev.857; zeekctl always writes every node into the layout, so
production is unaffected).

---

## 5. Layout

```
tests/
  btest.cfg                 FILES_SCAN, TESTING_CONFIG, PACKAGE, Scripts on PATH; nothing from a Zeek source tree
  Files/
    testing-config.zeek     the hermetic environment (§2)
    GeoIP/                  invented GeoIP fixture
    zeromq/                 cluster layout and bootstrap for the ZeroMQ backend
    feeds/                  fixture feeds (*.tsv)
    feeds-sync.zeek         hold packets until fixture feeds are loaded
    snapshot.zeek           print counters/table sizes at packet-time offsets
    cluster/                shared ZeroMQ cluster harness
    diff-canonifier
  Scripts/
    gen-synthetic-traces.py gen-geoip-fixture.py log-rows
    have-zeromq diff-remove-first-timestamp
  Traces/                   synth-*.pcap
  scan-ng/                  the tests
  Baseline/
```

---

## 6. Known failures (open bugs)

Each is a ground-truth test marked `@TEST-KNOWN-FAILURE`; fix the bug, then
delete the marker.

| Test | Bug | Where |
|---|---|---|
| `backscatter-web-port` | Reflections from a victim's likely-server port (80/443/...) are flipped by Zeek (history `^r`/`^h`), the local host becomes the originator, and every entry point drops them as outbound -- the commonest real backscatter is never seen. | `check-scan.zeek` entry points |

Port 0 in the KnockKnock exceptions feed is a real port (0/tcp, 0/udp, 0/icmp), not a wildcard:
the exact `[ip, port]` lookup is intended.

`backscatter-web-port` is deliberately left open (2026-11-29): recognising flipped
reflections changes what the entry points accept and risks new false positives,
so it will be designed and tested on its own. See AUDIT.md.

A worker that missed the one-time `m_w_add_scanner` broadcast (restarted or
late-joining) learns each scanner the first time it forwards its traffic: the
proxy re-announces it (`cluster-late-worker`).

---

## 7. Adding a test

1. Prefer a synthetic scenario in `gen-synthetic-traces.py` with its ground truth
   in the docstring; regenerate, then extend the GeoIP fixture (§2) if you added
   addresses.
2. Assert the ground truth explicitly with `log-rows`; use `btest-diff` as a
   secondary regression net, not as the only assertion.
3. Add a control run where it proves the assertion is meaningful (e.g. "without
   the whitelist the scanner IS detected").
4. Run it 3× and on more than one Zeek version before trusting it.
