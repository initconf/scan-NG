# @TEST-DOC: The package loads in bare mode (zeek -b) and reports the same
# scanners there as with the default scripts. synth-summary.pcap: scanners A
# 10.14.102.254 and B 10.2.36.85, one KnockKnockScan each.
#
# @TEST-EXEC: mkdir bare full
# @TEST-EXEC: cd bare && zeek -b -C -r $TRACES/synth-summary.pcap $PACKAGE >out 2>&1
# @TEST-EXEC: cd full && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE >out 2>&1
# @TEST-EXEC: test ! -s bare/out
# @TEST-EXEC: zeek-cut note src msg < bare/notice.log > a && zeek-cut note src msg < full/notice.log > b && cmp a b
# @TEST-EXEC: test "$(log-rows bare/notice.log note=Scan::KnockKnockScan)" = 2
