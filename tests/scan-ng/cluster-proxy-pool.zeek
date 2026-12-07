# @TEST-DOC: Proxy-pool safeguard (check-scan-impl.zeek). Scan checks are
# HRW-routed over the proxies a worker has seen Cluster::node_up for; if that
# handshake is lost (ZeroMQ hwm drops at startup), detection silently piles
# onto the remaining proxies. Here the layout lists a second proxy,
# "proxy-ghost", that is never started -- exactly what a worker sees when a
# proxy's hello was dropped. Ground truth: proxy_pool_check_interval after
# the first packet each worker reports "sees 1 of 2 proxies; missing: proxy-ghost" once in
# reporter.log and raises one Scan::ProxyPoolDegraded notice; scan detection
# itself still works (via the proxy it has).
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
# @TEST-EXEC: test "$(grep -c 'worker-1 sees 1 of 2 proxies; missing: proxy-ghost' manager/reporter.log)" = 1
# @TEST-EXEC: test "$(grep -c 'worker-2 sees 1 of 2 proxies; missing: proxy-ghost' manager/reporter.log)" = 1
# @TEST-EXEC: test "$(grep -c 'Scan::ProxyPoolDegraded' manager/notice.log)" = 2
# @TEST-EXEC: test "$(grep -c 'Scan::KnockKnockScan' manager/notice.log)" = 2
# The first check runs one interval (1 min) after the first packet (T0 =
# 1700000000), not at the first packet: a check at startup would see the pool
# before the handshake and report a false shortfall.
# @TEST-EXEC: zeek-cut ts note < manager/notice.log | awk '$2 == "Scan::ProxyPoolDegraded" && $1 < 1700000060 {bad++} END {exit bad > 0}'

# @TEST-START-FILE cluster-test.zeek
redef Cluster::nodes += {
	["proxy-ghost"] = [$node_type=Cluster::PROXY, $ip=127.0.0.1],
};
redef Scan::proxy_pool_check_interval = 1 min;
# @TEST-END-FILE

# @TEST-START-FILE check.sh
#!/bin/sh
# Done once both workers' warnings and both KnockKnockScans are in; give up
# after ~60 s.
[ -f DONE ] && exit 0
n=$(cat polls 2>/dev/null || echo 0); n=$((n + 1)); echo $n > polls
if [ "$(grep -c 'sees 1 of 2 proxies' reporter.log 2>/dev/null)" -ge 2 ] &&
   [ "$(grep -c 'Scan::KnockKnockScan' notice.log 2>/dev/null)" -ge 2 ]; then
	echo DONE > DONE
elif [ $n -ge 300 ]; then
	echo DONE > DONE
fi
exit 0
# @TEST-END-FILE
