# @TEST-DOC: Cluster-wide telemetry (stats.zeek). With gather_statistics=T the
# manager's dump_stats timer asks every worker for its scan_counters
# (Scan::m_w_send_performance_counters); each worker replies with
# Scan::w_m_update_performance_counters, and once all workers have answered the
# manager logs one aggregated "STATISTICS: [...]" line (log_reporter ->
# reporter.log on the manager). Ground truth: after both workers replay
# synth-summary.pcap, manager/reporter.log has a STATISTICS line whose
# worker-derived counters are non-zero (new_conn_counter counts the scanners'
# 45 probes plus the heartbeat flow on both workers).
#
#
# @TEST-REQUIRES: have-zeromq
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: bash $TRACES/../Files/cluster/setup.sh
# @TEST-EXEC: ./run.sh $TRACES/synth-summary.pcap $TRACES/synth-summary.pcap
# @TEST-EXEC: btest-bg-wait 90
#
# @TEST-EXEC: grep -q 'STATISTICS:' manager/reporter.log
# @TEST-EXEC: grep 'STATISTICS:' manager/reporter.log | grep -qv 'new_conn_counter=0,'
# A healthy cluster must not trip the proxy-pool safeguard (the pcap spans 2 h,
# so the 5-min check runs many times on each worker).
# @TEST-EXEC: ! grep -q "proxies; missing" manager/reporter.log

# @TEST-START-FILE cluster-test.zeek
redef Scan::gather_statistics = T;

# Report every 2 s (manager wall clock) instead of hourly. stat_freq is a plain
# global, not &redef; set it before stats.zeek's zeek_init schedules dump_stats.
event zeek_init() &priority=100
	{
	Scan::stat_freq = 2 secs;
	}
# @TEST-END-FILE

# @TEST-START-FILE check.sh
#!/bin/sh
# Done once a STATISTICS line carrying worker traffic has been logged (the
# first periods can precede the workers' replay and are all zero); otherwise give up after ~30 s (15 reporting periods) so the
# assertions report the miss.
LOG=reporter.log
[ -f DONE ] && exit 0
n=$(cat polls 2>/dev/null || echo 0); n=$((n + 1)); echo $n > polls
if [ -f "$LOG" ] && grep 'STATISTICS:' "$LOG" | grep -qv 'new_conn_counter=0,'; then
	echo DONE > DONE
elif [ $n -ge 150 ]; then
	echo DONE > DONE
fi
exit 0
# @TEST-END-FILE
