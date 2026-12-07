# @TEST-DOC: A worker that missed a scanner's one-time announcement (it
# restarted or joined late) learns it on demand: when it forwards that
# scanner's traffic, the owning proxy -- which already knows the scanner --
# re-announces it (Scan::m_w_known_scanner, rate limited), with no bulk sync.
# Here worker-1/2 replay synth-summary.pcap until both scanners are detected;
# only then does "worker-late" start and replay the same traffic as worker-1.
# Ground truth: worker-late ends up knowing both scanners, it learned them
# from re-announcements, and nothing is detected twice (still exactly the 2
# KnockKnockScan notices).
#
# @TEST-REQUIRES: have-zeromq
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: bash $TRACES/../Files/cluster/setup.sh
# worker-late must be in cluster-layout.zeek itself: a node added later with
# `redef Cluster::nodes +=` cannot complete the ZeroMQ handshake when it joins
# after the others (found 2026-11-29 on 9.0.0-dev.857; it works at startup).
# @TEST-EXEC: sed -i 's/^};$/\t["worker-late"] = [$node_type=Cluster::WORKER, $ip=127.0.0.1],\n};/' cluster-layout.zeek
# @TEST-EXEC: grep -q worker-late cluster-layout.zeek
# @TEST-EXEC: ./split.sh $TRACES/synth-summary.pcap
# @TEST-EXEC: ./run.sh ../w1.pcap ../w2.pcap 100
# @TEST-EXEC: sh wait-detected.sh
# @TEST-EXEC: btest-bg-run worker-late "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-late zeek -C -r ../w1.pcap --pseudo-realtime=100 $PACKAGE ../node.zeek ../late.zeek >out 2>&1"
# @TEST-EXEC: btest-bg-wait 120
#
# @TEST-EXEC: zeek-cut note src < manager/notice.log | awk '$1 == "Scan::KnockKnockScan" {print $2}' | sort -u | paste -sd, > detected
# @TEST-EXEC: test "$(wc -c < detected)" -gt 1
# @TEST-EXEC: sed -n 's/^known: //p' worker-late/late-knows.txt > late-knows
# @TEST-EXEC: test "$(cat late-knows)" = "$(cat detected)"
# @TEST-EXEC: test "$(sed -n 's/^reannounced: //p' worker-late/late-knows.txt)" -ge 1
# @TEST-EXEC: test "$(grep -c 'Scan::KnockKnockScan' manager/notice.log)" = 2

# @TEST-START-FILE cluster-test.zeek
redef barrier_exclude += { "worker-late" };
# worker-late starts ~2 s after detection; the default 1 min would still be
# inside the post-detection quiet window.
redef Scan::reannounce_interval = 1 sec;
# @TEST-END-FILE

# @TEST-START-FILE late.zeek
# Record what this worker knows and how many re-announcements it received.
# Written to a file (stdout is buffered until exit) on every change.
global reannounced = 0;

function write_report()
	{
	local v: vector of string;
	for ( a in Scan::known_scanners )
		v += fmt("%s", a);
	sort(v, strcmp);
	local f = open("late-knows.txt");
	print f, fmt("known: %s", join_string_vec(v, ","));
	print f, fmt("reannounced: %d", reannounced);
	close(f);
	}

event Scan::m_w_known_scanner(ss: Scan::scan_info) &priority=-10
	{
	++reannounced;
	write_report();
	}
# @TEST-END-FILE

# @TEST-START-FILE wait-detected.sh
#!/bin/sh
# Wait (up to ~60 s) until both scanners are in the manager's notice.log.
i=0
while [ $i -lt 300 ]; do
	if [ "$(grep -c 'Scan::KnockKnockScan' manager/notice.log 2>/dev/null)" -ge 2 ]; then
		sleep 2
		exit 0
	fi
	sleep 0.2; i=$((i + 1))
done
echo "scanners not detected in time" >&2
exit 1
# @TEST-END-FILE

# @TEST-START-FILE check.sh
#!/bin/sh
# Done once worker-late knows two scanners; give up after ~90 s.
[ -f DONE ] && exit 0
n=$(cat polls 2>/dev/null || echo 0); n=$((n + 1)); echo $n > polls
if grep -q '^known: [^,]*,[^,]*$' ../worker-late/late-knows.txt 2>/dev/null || [ $n -ge 450 ]; then
	echo DONE > DONE
fi
exit 0
# @TEST-END-FILE
