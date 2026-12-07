# @TEST-DOC: The optional site drop policy (scan-policy-drop.zeek, loaded
# explicitly here whether or not __load__.zeek loads it) decides which
# detections get Notice::ACTION_DROP. testing-config.zeek switches it off
# (Scan::enable_drop_policy = F) so other tests' baselines don't depend on the
# deployment; runs 1-3 switch it on (on.zeek). synth-summary.pcap, two
# scanners, A 10.14.102.254 and B 10.2.36.85, both external KnockKnockScans
# on ports not in skip_services:
#   run 0: policy loaded but switched off -> no actions beyond ACTION_LOG
#   run 1: B's /24 is in never_drop_nets  -> A dropped, B logged only
#   run 2: ...and also in the blocknet feed -> B dropped as well (a border-
#          blocked net is dropped even if never_drop would spare it)
#   run 3: 2323/tcp in skip_services     -> A logged only
#
# @TEST-EXEC: mkdir r0 && cd r0 && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE $TRACES/../../scripts/scan-policy-drop.zeek
# @TEST-EXEC: test "$(log-rows r0/notice.log note=Scan::KnockKnockScan)" = 2
# @TEST-EXEC: test "$(log-rows r0/notice.log 'actions~ACTION_(DROP|EMAIL)')" = 0
#
# @TEST-EXEC: mkdir r1 && cd r1 && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE $TRACES/../../scripts/scan-policy-drop.zeek ../on.zeek $FILES_SCAN/feeds-sync.zeek ../r1.zeek
# @TEST-EXEC: test "$(log-rows r1/notice.log src=10.14.102.254 'actions~ACTION_DROP')" = 1
# @TEST-EXEC: test "$(log-rows r1/notice.log src=10.2.36.85 'actions~ACTION_DROP')" = 0
# @TEST-EXEC: test "$(log-rows r1/notice.log src=10.2.36.85 note=Scan::KnockKnockScan)" = 1
#
# @TEST-EXEC: mkdir r2 && cd r2 && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE $TRACES/../../scripts/scan-policy-drop.zeek ../on.zeek $FILES_SCAN/feeds-sync.zeek ../r1.zeek ../r2.zeek
# @TEST-EXEC: test "$(log-rows r2/notice.log src=10.2.36.85 'actions~ACTION_DROP')" = 1
#
# @TEST-EXEC: mkdir r3 && cd r3 && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE $TRACES/../../scripts/scan-policy-drop.zeek ../on.zeek ../r3.zeek
# @TEST-EXEC: test "$(log-rows r3/notice.log src=10.14.102.254 'actions~ACTION_DROP')" = 0
# @TEST-EXEC: test "$(log-rows r3/notice.log src=10.14.102.254 note=Scan::KnockKnockScan)" = 1

# @TEST-START-FILE on.zeek
redef Scan::enable_drop_policy = T;
# @TEST-END-FILE

# @TEST-START-FILE r1.zeek
redef Scan::never_drop_nets += { 10.2.36.0/24 };
# @TEST-END-FILE

# @TEST-START-FILE r2.zeek
redef Scan::blocknet_feed = @DIR + "/../../Files/feeds/blocknet.tsv";
# @TEST-END-FILE

# @TEST-START-FILE r3.zeek
redef Scan::skip_services += { 2323/tcp };
# @TEST-END-FILE
