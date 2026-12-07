# @TEST-DOC: Scan::Spike in a cluster. Uses phase 1 of synth-spike.pcap only
# (scanners FAR[0..11] = 10.7.199.81 .. 10.13.76.71, whose targets are all
# in 192.168.96.0/20): nine scanners at T0, then three more 9 h later, each
# probing 13 hosts on 2323/tcp, split connection-wise across the two workers.
# Detection runs on the proxy; PortSpike forwards every confirmed scanner to the
# manager (Scan::track_port_spikes), which counts unique scanners per port.
# Ground truth: all 12 scanners detected (KnockKnockScan), and exactly ONE
# Scan::Spike -- 2323/tcp with n=10 -- raised by the tenth scanner,
# 10.12.1.222 (FAR[9]), the first of the 9-hours-later group. No n=20 (only
# 12 scanners).
#
# @TEST-REQUIRES: have-zeromq
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: bash $TRACES/../Files/cluster/setup.sh
# @TEST-EXEC: ./split.sh $TRACES/synth-spike.pcap 'net 192.168.96.0/20 or host 192.168.1.53'
# @TEST-EXEC: ./run.sh ../w1.pcap ../w2.pcap
# @TEST-EXEC: btest-bg-wait 120
#
# @TEST-EXEC: test "$(grep -c 'Scan::KnockKnockScan' manager/notice.log)" = "12"
# @TEST-EXEC: test "$(grep -c 'Scan::Spike' manager/notice.log)" = "1"
# @TEST-EXEC: zeek-cut note src p n msg < manager/notice.log | grep 'Scan::Spike' > spike.txt
# @TEST-EXEC: btest-diff spike.txt

# @TEST-START-FILE cluster-test.zeek
redef Scan::activate_SubnetKnock = F;
redef Scan::activate_KnockKnockScan = T;
redef Scan::activate_Backscatter = F;
redef Scan::activate_LandMine = F;
redef Scan::activate_LowPortTrolling = F;
redef Scan::activate_AddressScan = F;
redef TRW::use_TRW_algorithm = F;
# @TEST-END-FILE

# @TEST-START-FILE check.sh
#!/bin/sh
# Done once all 12 detections are in, plus a short settle so a late extra
# Spike would still be caught; give up after ~60 s.
LOG=notice.log
[ -f DONE ] && exit 0
n=$(cat polls 2>/dev/null || echo 0); n=$((n + 1)); echo $n > polls
if [ -f "$LOG" ] && [ "$(grep -c 'Scan::KnockKnockScan' "$LOG")" -ge 12 ]; then
	s=$(cat settle 2>/dev/null || echo 0); s=$((s + 1)); echo $s > settle
	[ $s -ge 10 ] && echo DONE > DONE
elif [ $n -ge 300 ]; then
	echo DONE > DONE
fi
exit 0
# @TEST-END-FILE
