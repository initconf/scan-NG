# @TEST-DOC: Site port configuration overrides the flux-based tiers.
# synth-boundary.pcap again (exact counting), but with 7010/tcp declared a
# sticky-config port in knock_high_threshold_ports: every scanner on it now needs
# 12 hosts. The warm-up scanners (12 hosts each) are still detected -- all at
# 12 -- while 10.11.220.39 (3 hosts), which LOW would catch, is not. Ports
# 7001/7002 are unaffected. Also: knock_skip_services drops a port entirely.
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-boundary.pcap $PACKAGE %INPUT
# @TEST-EXEC: test "$(log-rows notice.log p=7010 'msg~total of 12 hosts')" = 6
# @TEST-EXEC: test "$(log-rows notice.log p=7010)" = 6
# @TEST-EXEC: test "$(log-rows notice.log src=10.11.220.39)" = 0
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.8.107.73 p=7002)" = 1
#
# @TEST-EXEC: mkdir skip && cd skip && zeek -C -r $TRACES/synth-boundary.pcap $PACKAGE ../skip.zeek
# @TEST-EXEC: test "$(log-rows skip/notice.log p=7002)" = 0
# @TEST-EXEC: test "$(log-rows skip/notice.log p=7010)" = 7

redef Scan::enable_big_tables = T;
redef Scan::knock_high_threshold_ports += { 7010/tcp };

# @TEST-START-FILE skip.zeek
redef Scan::enable_big_tables = T;
redef Scan::knock_skip_services += { 7002/tcp };
# @TEST-END-FILE
