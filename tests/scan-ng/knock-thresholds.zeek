# @TEST-DOC: KnockKnockScan's threshold tiers, exactly at and one below each
# boundary (synth-boundary.pcap; exact set counting via enable_big_tables=T so
# this tests the threshold logic, not the estimator -- see knock-thresholds-hll):
#   rare port (flux <= 2)  -> HIGH = 12 : 11 hosts no, 12 hosts yes
#   flux 3..5              -> MED  = 5
#   flux >= 6              -> LOW  = 3  : 3 hosts yes, 2 hosts no
#   source within COMMUTE_DISTANCE (10.9.69.213, 39 mi) -> HIGH regardless of
#   flux: 11 hosts on the busy port is NOT a scan, though 3 would be from afar.
# The tier is visible in the notice: "scanned a total of <threshold> hosts".
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-boundary.pcap $PACKAGE %INPUT
#
# HIGH boundary on rare ports
# @TEST-EXEC: test "$(log-rows notice.log src=10.7.199.81)" = 0
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.8.107.73 p=7002 'msg~total of 12 hosts.*flux-density: 1\)')" = 1
#
# Warm-up on 7010: flux 1,2 -> 12; 3,4,5 -> 5; 6 -> 3
# @TEST-EXEC: test "$(log-rows notice.log src=10.9.163.58 'msg~total of 12 hosts')" = 1
# @TEST-EXEC: test "$(log-rows notice.log src=10.9.40.92 'msg~total of 12 hosts')" = 1
# @TEST-EXEC: test "$(log-rows notice.log src=10.9.89.175 'msg~total of 5 hosts')" = 1
# @TEST-EXEC: test "$(log-rows notice.log src=10.10.233.142 'msg~total of 5 hosts')" = 1
# @TEST-EXEC: test "$(log-rows notice.log src=10.10.32.101 'msg~total of 5 hosts')" = 1
# @TEST-EXEC: test "$(log-rows notice.log src=10.11.197.82 'msg~total of 3 hosts')" = 1
#
# LOW boundary
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.11.220.39 'msg~total of 3 hosts')" = 1
# @TEST-EXEC: test "$(log-rows notice.log src=10.12.1.222)" = 0
#
# Commute distance keeps a nearby source on HIGH
# @TEST-EXEC: test "$(log-rows notice.log src=10.9.69.213)" = 0
#
# Exactly these 8 detections and nothing else
# @TEST-EXEC: test "$(log-rows notice.log)" = 8
# @TEST-EXEC: btest-diff notice.log

redef Scan::enable_big_tables = T;
