# @TEST-DOC: HotSubnet -> SubnetKnock ("guilt by subnet"), end to end.
# synth-hotsubnet.pcap: ten scanners from 10.16.125.0/24 are each detected by
# KnockKnockScan; the 10th makes the /24 hot (hot_subnets_threshold[0] = 10).
# Then 10.16.125.99 -- never seen before -- sends ONE probe and must be
# blocked on it by SubnetKnock. The ten detections on 2323/tcp also make a
# port Spike (n=10). Ground truth: exactly 10 KnockKnockScan, 1 HotSubnet
# (at the 10th scanner), 1 Spike n=10, 1 SubnetKnock for .99 on 3389/tcp.
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-hotsubnet.pcap $PACKAGE %INPUT
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan 'src~^10\.16\.125\.(1[1-9]|20)$')" = 10
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::HotSubnet src=10.16.125.20 'msg~10\.16\.125\.0/24 has 10 scanners')" = 1
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::SubnetKnock src=10.16.125.99 p=3389)" = 1
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::Spike n=10 p=2323)" = 1
# @TEST-EXEC: test "$(log-rows notice.log)" = 13
# The SubnetKnock victim is summarised as a SubnetKnock scanner.
# @TEST-EXEC: test "$(log-rows scan_summary.log scanner=10.16.125.99 state=Scan::DETECT detection=SubnetKnock total_conn=1 total_hosts_scanned=1)" = 1
# @TEST-EXEC: zeek-cut note src p n < notice.log > notices.summary
# @TEST-EXEC: btest-diff notices.summary
#
# Control: with SubnetKnock off, the single probe from .99 is not a scan.
# @TEST-EXEC: mkdir off && cd off && zeek -C -r $TRACES/synth-hotsubnet.pcap $PACKAGE ../off.zeek
# @TEST-EXEC: test "$(log-rows off/notice.log src=10.16.125.99)" = 0
# @TEST-EXEC: test "$(log-rows off/notice.log note=Scan::HotSubnet)" = 1

# @TEST-START-FILE off.zeek
redef Scan::activate_SubnetKnock = F;
# @TEST-END-FILE
