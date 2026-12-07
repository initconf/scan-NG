# @TEST-DOC: The allocated-subnet feed decides what is darknet, and LandMine
# fires on darknet -- fast. Same synth-summary.pcap, two fixture feeds:
#   subnets-allocated.tsv lists A's and B's target /24s: nothing they touch is
#     dark, so no LandMine; both are caught by KnockKnockScan as usual.
#   subnets-dark.tsv lists only the heartbeat /24: every target is dark.
#     LandMine (landmine_thresh_trigger=5, highest precedence) must catch each
#     scanner on its 5th dark address, on that probe's first packet (the
#     new_connection fast path -- no tcp_attempt_delay): A at T0+8, B at
#     T0+112 (B's probes are unanswered; same latency).
# Feeds are loaded before the first packet (Files/feeds-sync.zeek).
#
# @TEST-EXEC: mkdir allocated && cd allocated && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE $FILES_SCAN/feeds-sync.zeek ../allocated.zeek
# @TEST-EXEC: test "$(log-rows allocated/notice.log note=Scan::LandMine)" = 0
# @TEST-EXEC: test "$(log-rows allocated/notice.log note=Scan::KnockKnockScan)" = 2
#
# @TEST-EXEC: mkdir dark && cd dark && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE $FILES_SCAN/feeds-sync.zeek ../dark.zeek
# @TEST-EXEC: test "$(log-rows dark/notice.log note=Scan::LandMine src=10.14.102.254 ts=1700000008.000000 p=2323)" = 1
# @TEST-EXEC: test "$(log-rows dark/notice.log note=Scan::LandMine src=10.2.36.85 ts=1700000112.000000 p=5555)" = 1
# @TEST-EXEC: test "$(log-rows dark/notice.log)" = 2
# @TEST-EXEC: test "$(log-rows dark/scan_summary.log scanner=10.14.102.254 state=Scan::DETECT detection=LandMine total_conn=30 total_hosts_scanned=30)" = 1
# @TEST-EXEC: zeek-cut note src p msg < dark/notice.log > dark.notices
# @TEST-EXEC: btest-diff dark.notices

# @TEST-START-FILE allocated.zeek
redef Scan::subnet_feed = @DIR + "/../../Files/feeds/subnets-allocated.tsv";
# @TEST-END-FILE

# @TEST-START-FILE dark.zeek
redef Scan::subnet_feed = @DIR + "/../../Files/feeds/subnets-dark.tsv";
# @TEST-END-FILE
