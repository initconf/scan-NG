# Changelog

## v4.0.0

A rewrite of the 3.0 code for current Zeek, tested on a ZeroMQ cluster.

- No site configuration ships with the package: no local networks, feed
  paths or whitelists. Feed paths default to empty ("no feed"). See
  docs/CONFIGURATION.md and scripts/site-policy.zeek.example.
- Cluster: workers send candidates to a proxy chosen by rendezvous hashing;
  the proxy owns the counting state, so a scanner is confirmed and reported
  once. Works with the ZeroMQ backend (Cluster::publish throughout, no
  Broker-backed tables). A worker that joins late or restarts learns known
  scanners from the proxy. Scan::ProxyPoolDegraded warns when a worker's
  proxy pool is short of the cluster layout.
- Detection fixes: KnockKnock counts distinct targets exactly up to its
  highest threshold; backscatter victims are no longer registered as
  scanners; AddressScan, LandMine, hot subnets and scan spikes corrected
  (docs/AUDIT.md lists every finding and its status).
- scan_summary.log and the statistics no longer double-count in a cluster.
- PortScan and the Interests scripts are removed (docs/DETECTORS.md).
- Detect and log only by default. scripts/scan-policy-drop.zeek, loaded
  separately, adds the drop action; Scan::enable_drop_policy switches it off.
- New hooks Scan::exempt_source and Scan::exempt_hot_subnet for exemptions a
  site decides at run time.
- Loads with zeek -b.
- Tests: about 30 ground-truth tests on synthetic traces with private
  addresses and an invented GeoIP database, including multi-node cluster
  tests. They need only an installed Zeek, btest and tcpdump.
- Needs Zeek 8.0 or later.

Known gap: backscatter reflected from a victim's server port (80, 443, ...)
is not recognised (test backscatter-web-port, marked as a known failure).
