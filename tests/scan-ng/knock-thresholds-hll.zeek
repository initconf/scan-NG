# @TEST-DOC: The same threshold ground truth as knock-thresholds, but in the
# DEFAULT configuration (enable_big_tables=F), where KnockKnock counts distinct
# hosts per (scanner, port) with a HyperLogLog (hll_cardinality_init(0.1, 0.99),
# check-knock.zeek:71-74, :276-282). Its thresholds are tiny (3/5/12) and a 10%
# error estimator cannot resolve them: 10.9.40.92 probes exactly 12 hosts at
# the HIGH threshold, the estimate lands below 12, and the scanner is missed.
# (Which scanners are affected depends on how their targets hash.) Expected:
# identical detections to the exact-counting run.
#
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-boundary.pcap $PACKAGE %INPUT
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.9.40.92 'msg~total of 12 hosts')" = 1
# @TEST-EXEC: test "$(log-rows notice.log)" = 8
