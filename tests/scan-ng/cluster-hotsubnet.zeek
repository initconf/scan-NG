# @TEST-DOC: HotSubnet -> SubnetKnock across a cluster. synth-hotsubnet.pcap is
# split connection-wise (Files/cluster/split.sh), so each of the ten scanners
# 10.16.125.11-20 has half of its 12 probes on each worker; the proxy must
# still detect all ten (KnockKnockScan) and mark 10.16.125.0/24 hot at the
# tenth. The hot subnet is then pushed to the workers (hs &on_change ->
# Scan::m_w_add_hot_subnet), so the single later probe from never-seen
# 10.16.125.99 -- which lands on worker-1 -- must be caught as SubnetKnock on
# its first connection. Ground truth: 10 KnockKnockScan, exactly 1 HotSubnet,
# exactly 1 SubnetKnock (10.16.125.99). The tenth detection also tips
# 2323/tcp to 10 unique scanners, so exactly one Scan::Spike accompanies it.
# Workers replay in pseudo-realtime (x20): the .99 probe comes 30 s of pcap
# time after the tenth scanner, i.e. ~1.5 s of wall time for the hot-subnet
# broadcast to reach the workers -- as it would on a live link.
#
# @TEST-REQUIRES: have-zeromq
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: bash $TRACES/../Files/cluster/setup.sh
# @TEST-EXEC: ./split.sh $TRACES/synth-hotsubnet.pcap
# @TEST-EXEC: ./run.sh ../w1.pcap ../w2.pcap 20
# @TEST-EXEC: btest-bg-wait 120
#
# @TEST-EXEC: test "$(grep -c 'Scan::KnockKnockScan' manager/notice.log)" = "10"
# @TEST-EXEC: test "$(grep -c 'Scan::HotSubnet' manager/notice.log)" = "1"
# @TEST-EXEC: test "$(grep -c 'Scan::SubnetKnock' manager/notice.log)" = "1"
# @TEST-EXEC: zeek-cut note src < manager/notice.log | sort > notices.summary
# @TEST-EXEC: btest-diff notices.summary

# @TEST-START-FILE cluster-test.zeek
redef Scan::activate_SubnetKnock = T;
redef Scan::activate_KnockKnockScan = T;
redef Scan::activate_Backscatter = F;
redef Scan::activate_LandMine = F;
redef Scan::activate_LowPortTrolling = F;
redef Scan::activate_AddressScan = F;
redef TRW::use_TRW_algorithm = F;
# @TEST-END-FILE

# @TEST-START-FILE check.sh
#!/bin/sh
# Done once the SubnetKnock has landed; otherwise give up after ~60 s so a
# miss fails on the assertions instead of hanging until btest-bg-wait.
LOG=notice.log
[ -f DONE ] && exit 0
n=$(cat polls 2>/dev/null || echo 0); n=$((n + 1)); echo $n > polls
if [ -f "$LOG" ] && grep -q 'Scan::SubnetKnock' "$LOG"; then
	echo DONE > DONE
elif [ $n -ge 300 ]; then
	echo DONE > DONE
fi
exit 0
# @TEST-END-FILE
