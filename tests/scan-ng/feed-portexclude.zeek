# @TEST-DOC: The port-exclusion feed (scan-portexclude) adds each listed port
# to skip_services, announces it (Scan::SkipPort), and connections to that port
# no longer count towards AddressScan. synth-summary.pcap with AddressScan
# isolated: A sweeps 30 hosts on 2323/tcp and is caught at 20 hosts
# (report_peer_scan[0]); B's 15 hosts stay below it. With a fixture feed
# listing 2323/tcp and 1094/tcp: two SkipPort notices, both ports in
# skip_services, and A is no longer an AddressScan.
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-summary.pcap $PACKAGE $FILES_SCAN/feeds-sync.zeek %INPUT > out
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::SkipPort 'msg~^Port 2323/tcp added to skip_services$')" = 1
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::SkipPort 'msg~^Port 1094/tcp added to skip_services$')" = 1
# @TEST-EXEC: test "$(log-rows notice.log)" = 2
# @TEST-EXEC: btest-diff out
#
# Control: without the feed A is an AddressScan at its 20th host.
# @TEST-EXEC: mkdir control && cd control && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE ../control.zeek
# @TEST-EXEC: test "$(log-rows control/notice.log note=Scan::AddressScan src=10.14.102.254 'msg~scanned 20 hosts')" = 1
# @TEST-EXEC: test "$(log-rows control/notice.log)" = 1

redef Scan::portexclude_file = @DIR + "/../../Files/feeds/portexclude.tsv";
@load ./control.zeek

event zeek_done()
	{
	print fmt("skip_services has 2323/tcp: %s, 1094/tcp: %s",
	          2323/tcp in Scan::skip_services, 1094/tcp in Scan::skip_services);
	}

# @TEST-START-FILE control.zeek
# Isolate AddressScan.
redef Scan::activate_SubnetKnock = F;
redef Scan::activate_KnockKnockScan = F;
redef Scan::activate_Backscatter = F;
redef Scan::activate_LandMine = F;
redef Scan::activate_LowPortTrolling = F;
redef Scan::activate_AddressScan = T;
redef TRW::use_TRW_algorithm = F;
# @TEST-END-FILE
