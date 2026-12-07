# @TEST-DOC: host_open_ports in a cluster (regression test for commit 06cddcd).
# Both workers replay the WHOLE synth-benign.pcap, so every inbound session is
# seen twice. Workers must forward each new (host, port) to the manager with
# Cluster::publish (a bare `event` never left the worker, so the log was never
# written), and the manager must log each pair once. Ground truth: exactly 21
# rows -- 192.168.220.1-20 443/tcp and 192.168.221.1 22/tcp -- with no
# duplicates; the outbound probes from 192.168.5.5 never establish and the 40
# repeat sessions to 192.168.221.1:22 collapse to one row. The benign traffic
# raises no scan notices.
#
# @TEST-REQUIRES: have-zeromq
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: bash $TRACES/../Files/cluster/setup.sh
# @TEST-EXEC: ./run.sh $TRACES/synth-benign.pcap $TRACES/synth-benign.pcap
# @TEST-EXEC: btest-bg-wait 90
#
# @TEST-EXEC: test "$(grep -vc '^#' manager/site_host_open_ports.log)" = "21"
# @TEST-EXEC: test "$(zeek-cut host d_port < manager/site_host_open_ports.log | sort | uniq -d | wc -l)" = "0"
# @TEST-EXEC: zeek-cut host d_port < manager/site_host_open_ports.log | sort -V > open-ports.txt
# @TEST-EXEC: btest-diff open-ports.txt
# @TEST-EXEC: test ! -f manager/notice.log || test "$(grep -c 'Scan::' manager/notice.log)" = "0"

# @TEST-START-FILE cluster-test.zeek
# Full default configuration: every heuristic active.
# @TEST-END-FILE

# @TEST-START-FILE check.sh
#!/bin/sh
# Done once all 21 (host, port) rows have landed. Wait a couple more polls
# after that so a late duplicate would also show up.
LOG=site_host_open_ports.log
[ -f DONE ] && exit 0
[ -f "$LOG" ] || exit 0
if [ "$(grep -vc '^#' "$LOG")" -ge 21 ]; then
	n=$(cat settle 2>/dev/null || echo 0); n=$((n + 1)); echo $n > settle
	[ $n -ge 10 ] && echo DONE > DONE
fi
exit 0
# @TEST-END-FILE
