=================================================================================
scan-NG — Next-Generation Scan Detection for Zeek
=================================================================================

``scan-NG`` is a distributed, cluster-aware, multi-heuristic scan- and
scanner-detection package for Zeek (formerly Bro), developed and operated at
Lawrence Berkeley National Laboratory. It watches inbound traffic for
the many behavioural signatures of reconnaissance — horizontal sweeps,
darknet probing, low-port trolling, subnet-wide knocking, backscatter
from spoofed-source DoS, and coordinated/distributed interest — and emits Zeek
``notice`` entries (and, optionally, a rich ``scan_summary.log``) for each
confirmed scanner.

All code lives under ``scripts/`` in the ``Scan`` module namespace; the load
entry point is ``scripts/__load__.zeek``.

.. contents::
   :local:
   :depth: 2


What it detects
---------------

Each heuristic can be toggled independently (see `Configuration`_). The shipped
default enables all of the following:

=========================  ==============  ==========================================================
Notice                     Heuristic       One-line description
=========================  ==============  ==========================================================
``Scan::LandMine``         LandMine        External host touches N distinct dark (unallocated) local addresses.
``Scan::SubnetKnock``      SubnetKnock     First connection from a host in an already-"hot" subnet.
``Scan::KnockKnockScan``   KnockKnockScan  Host contacts many distinct local hosts on the same closed service/port.
``Scan::Backscatter``      Backscatter     SYN-ACK/RST reflections from a spoofed-source DoS (a victim, not a scanner).
``Scan::AddressScan``      AddressScan     Classic horizontal fan-out to many distinct destinations.
``Scan::LowPortTrolling``  LowPortTroll    Host probing many distinct privileged (<1024) ports.
``Scan::HotSubnet``        HotSubnet       Too many confirmed scanners originate from one /24 or /64.
``Scan::Spike``            Scan::Spike     Sudden surge in the number of unique scanners hitting one port.
=========================  ==============  ==========================================================

Inbound-attention detection (many external sources → one local service) lives in
the separate **interests-ng** package.

Additional notices include ``ScanSummary`` / ``LowPortScanSummary`` /
``LandMineSummary`` (progress roll-ups), ``ShutdownThresh`` (very high fan-out),
``WebCrawler`` (bot
whitelisting), ``OutgoingSF`` / ``LongDuration`` (false-positive suppression from
prior local-to-remote handshakes), and the ``SkipPort`` / subnet-feed maintenance
notices. See ``docs/DETECTORS.md`` for the full inventory.

**TRW** (Threshold Random Walk) is present but disabled (``TRW::use_TRW_algorithm
= F``). **PortScan** (vertical port scanning) is not implemented: the previous
attempt detected nothing while costing a filter tag on every connection, so it
was removed rather than shipped broken. The suite is
**detect-and-log only** by default — the auto-drop policy
(``scripts/scan-policy-drop.zeek``) and ``netcontrol-scan-rules`` are not
loaded.


Installation
------------

Via ``zkg``::

    zkg install scan-NG

Or load the scripts directly from a Zeek policy::

    @load scan-NG/scripts

**scan-NG ships no site-specific configuration.** Before running it you must
tell Zeek which address space is yours, because every heuristic is built on the
inbound/outbound distinction Zeek derives from ``Site::local_nets``::

    redef Site::local_nets += { 192.0.2.0/24, [2001:db8::]/32 };

Set that in your own ``local.zeek``, or start from
``scripts/site-policy.zeek.example`` — a commented template that also covers the
knob you will want next: **your own vulnerability scanners**, which otherwise
look exactly like attackers to every heuristic here.

Several detectors can also use external feed files (see `Configuration`_). All
feed paths default to empty, which means "no feed": the feature stays inert and
nothing is logged about it. LandMine in particular will not fire until you point
``Scan::subnet_feed`` at an allocated-subnet file.


Quick start
-----------

Run against a pcap::

    zeek -C -r traffic.pcap scan-NG/scripts

Inspect the results::

    cat notice.log           # one row per confirmed scanner / event
    cat scan_summary.log     # per-scanner lifecycle (if enable_scan_summary=T)


How it works (in one paragraph)
-------------------------------

For every connection a worker runs cheap per-heuristic ``filterate_*``
predicates, each returning a one-letter tag (``L S K B A T``). The tags are
concatenated and the connection (as a lightweight ``conn_info``) is HRW-routed —
keyed on the scanner's /24 (IPv4) or /64 (IPv6) — to a single **proxy**, which
owns the authoritative aggregation state and runs the heuristics in priority
order (LandMine -> SubnetKnock -> KnockKnockScan -> Backscatter -> AddressScan ->
LowPortTroll; first match wins). On a confirmed scanner the proxy raises the
``NOTICE`` (logged once on the manager/logger), records the scanner in
``known_scanners``, marks its subnet for HotSubnet, and broadcasts the scanner to
all workers so they stop re-processing it. In standalone (``zeek -r``) mode the
same code path runs in a single process. See ``docs/DESIGN.md`` for the full
architecture and ``docs/CLUSTER.md`` for the node-by-node data-flow.


Configuration
-------------

All tuning knobs are collected in ``scripts/scan-config.zeek`` so you do not have
to hunt through individual heuristics. The most important:

- **Master switches** — ``Scan::activate_{LandMine,SubnetKnock,KnockKnockScan,
  Backscatter,AddressScan,LowPortTrolling}`` and ``TRW::use_TRW_algorithm``.
- **Feeds** — ``Scan::subnet_feed`` (allocated subnets; required for LandMine),
  ``Scan::portexclude_file``, ``ipportexclude_file`` (KnockKnock exceptions),
  ``blocknet_feed``, and the (optional) IP/subnet whitelist files.
- **Thresholds** — ``landmine_thresh_trigger``, ``shut_down_thresh``,
  ``knock_{medium,high}_threshold_ports``, ``hot_subnets_threshold``, and the
  per-heuristic staged threshold vectors.
- **Site policy** — ``Site::local_nets``, ``skip_services``,
  ``skip_scan_sources``, ``skip_scan_nets``, ``skip_dest_server_ports``,
  ``never_drop_nets``.

See ``docs/CONFIGURATION.md`` for the annotated, per-option reference.


Documentation
-------------

- ``docs/DESIGN.md`` — architecture, the detection pipeline, and how the pieces fit.
- ``docs/DETECTORS.md`` — reference for every heuristic and every ``Notice::Type``.
- ``docs/CONFIGURATION.md`` — every redef-able option and feed file.
- ``docs/CLUSTER.md`` — the cluster model: node roles, HRW routing, the ``m_w_*`` / ``w_m_*`` event map, and state ownership.
- ``docs/TESTING.md`` — the btest suite, the GeoIP diff-canonifier, and the ZeroMQ cluster test.


Testing
-------

::

    cd tests && btest            # run the whole suite
    cd tests && btest -d <name>  # verbose, single test
    cd tests && btest -U <name>  # (re-)record baselines

The suite covers each heuristic standalone plus a real multi-node **ZeroMQ**
cluster run that proves cross-worker deduplication. Baselines are made portable
across GeoIP database versions by a custom diff-canonifier
(``tests/Files/diff-canonifier``). See ``docs/TESTING.md``.


License
-------

See ``COPYING``.
