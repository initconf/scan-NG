# @TEST-DOC: Telemetry counters must count, not compound. Standalone dump_stats
# (stats.zeek, every stat_freq) used to run the cluster round trip
# m_w_send_performance_counters -> w_m_update_performance_counters locally, and
# the "manager" handler added the node's own s_counters into itself, doubling
# every counter that is not reset at each dump. It now logs s_counters directly. synth-summary.pcap has exactly 24 detection runs, all in
# the first 5 minutes (see optimization-dispatch); nothing is dispatched after
# that, so the counter must still read 24 at the end of the 2-hour trace.
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-summary.pcap $PACKAGE $FILES_SCAN/snapshot.zeek %INPUT > out
# @TEST-EXEC: grep -q '^@+5.0 mins run_scan_detection=24 ' out
# @TEST-EXEC: grep -q '^@+2.0 hrs run_scan_detection=24 ' out
# The periodic STATISTICS lines (reporter.log) are cumulative and never compound:
# the last one reads 24 and no line ever exceeds it.
# @TEST-EXEC: grep 'STATISTICS:' reporter.log | grep -o 'run_scan_detection=[0-9]*' > stats.runs
# @TEST-EXEC: test "$(tail -1 stats.runs)" = run_scan_detection=24
# @TEST-EXEC: test "$(grep -cv -e '=0$' -e '=24$' stats.runs)" = 0

redef Snapshot::at += { 5 min, 2 hrs };
