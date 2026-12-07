# @TEST-DOC: Every not_scanner() gate option exempts exactly what it names.
# synth-summary.pcap has two scanners, A 10.14.102.254 (30 hosts on 2323) and
# B 10.2.36.85. Each run exempts A in a different way; ground truth for every
# run: A is never reported (no notice, no scan_summary, not a known scanner)
# while B is still detected exactly as without the option.
#   whitelist / whitelist_subnet (runtime sets), skip_scan_sources,
#   skip_scan_nets, ipportexclude (KnockKnock exception table, normally a feed),
#   and skip_dest_server_ports -- per (host, port): exempting 19 of A's 30
#   targets leaves 11 closed doors, one short of HIGH=12, so A is not a scanner.
#
# @TEST-EXEC: mkdir whitelist && cd whitelist && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE ../whitelist.zeek
# @TEST-EXEC: test "$(log-rows whitelist/notice.log src=10.14.102.254)" = 0
# @TEST-EXEC: test ! -f whitelist/scan_summary.log || test "$(log-rows whitelist/scan_summary.log scanner=10.14.102.254)" = 0
# @TEST-EXEC: test "$(log-rows whitelist/notice.log note=Scan::KnockKnockScan src=10.2.36.85 'msg~total of 12 hosts')" = 1
# @TEST-EXEC: mkdir whitelist_subnet && cd whitelist_subnet && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE ../whitelist_subnet.zeek
# @TEST-EXEC: test "$(log-rows whitelist_subnet/notice.log src=10.14.102.254)" = 0
# @TEST-EXEC: test ! -f whitelist_subnet/scan_summary.log || test "$(log-rows whitelist_subnet/scan_summary.log scanner=10.14.102.254)" = 0
# @TEST-EXEC: test "$(log-rows whitelist_subnet/notice.log note=Scan::KnockKnockScan src=10.2.36.85 'msg~total of 12 hosts')" = 1
# @TEST-EXEC: mkdir skip_scan_sources && cd skip_scan_sources && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE ../skip_scan_sources.zeek
# @TEST-EXEC: test "$(log-rows skip_scan_sources/notice.log src=10.14.102.254)" = 0
# @TEST-EXEC: test ! -f skip_scan_sources/scan_summary.log || test "$(log-rows skip_scan_sources/scan_summary.log scanner=10.14.102.254)" = 0
# @TEST-EXEC: test "$(log-rows skip_scan_sources/notice.log note=Scan::KnockKnockScan src=10.2.36.85 'msg~total of 12 hosts')" = 1
# @TEST-EXEC: mkdir skip_scan_nets && cd skip_scan_nets && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE ../skip_scan_nets.zeek
# @TEST-EXEC: test "$(log-rows skip_scan_nets/notice.log src=10.14.102.254)" = 0
# @TEST-EXEC: test ! -f skip_scan_nets/scan_summary.log || test "$(log-rows skip_scan_nets/scan_summary.log scanner=10.14.102.254)" = 0
# @TEST-EXEC: test "$(log-rows skip_scan_nets/notice.log note=Scan::KnockKnockScan src=10.2.36.85 'msg~total of 12 hosts')" = 1
# @TEST-EXEC: mkdir ipportexclude && cd ipportexclude && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE ../ipportexclude.zeek
# @TEST-EXEC: test "$(log-rows ipportexclude/notice.log src=10.14.102.254)" = 0
# @TEST-EXEC: test ! -f ipportexclude/scan_summary.log || test "$(log-rows ipportexclude/scan_summary.log scanner=10.14.102.254)" = 0
# @TEST-EXEC: test "$(log-rows ipportexclude/notice.log note=Scan::KnockKnockScan src=10.2.36.85 'msg~total of 12 hosts')" = 1
# @TEST-EXEC: mkdir skip_dest_server_ports && cd skip_dest_server_ports && zeek -C -r $TRACES/synth-summary.pcap $PACKAGE ../skip_dest_server_ports.zeek
# @TEST-EXEC: test "$(log-rows skip_dest_server_ports/notice.log src=10.14.102.254)" = 0
# @TEST-EXEC: test ! -f skip_dest_server_ports/scan_summary.log || test "$(log-rows skip_dest_server_ports/scan_summary.log scanner=10.14.102.254)" = 0
# @TEST-EXEC: test "$(log-rows skip_dest_server_ports/notice.log note=Scan::KnockKnockScan src=10.2.36.85 'msg~total of 12 hosts')" = 1
#
# Control: with no option, A is detected.
# @TEST-EXEC: zeek -C -r $TRACES/synth-summary.pcap $PACKAGE
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.14.102.254)" = 1

# @TEST-START-FILE whitelist.zeek
event zeek_init() { add Scan::whitelist[10.14.102.254]; }
# @TEST-END-FILE

# @TEST-START-FILE whitelist_subnet.zeek
event zeek_init() { add Scan::whitelist_subnet[10.14.102.0/24]; }
# @TEST-END-FILE

# @TEST-START-FILE skip_scan_sources.zeek
redef Scan::skip_scan_sources += { 10.14.102.254 };
# @TEST-END-FILE

# @TEST-START-FILE skip_scan_nets.zeek
redef Scan::skip_scan_nets += { 10.14.0.0/16 };
# @TEST-END-FILE

# @TEST-START-FILE ipportexclude.zeek
event zeek_init()
	{
	local i = 1;
	while ( i <= 30 )
		{
		local a = to_addr(fmt("192.168.200.%d", i));
		Scan::ipportexclude[a, 2323/tcp] = [$exclude_ip=a, $exclude_port=2323/tcp];
		++i;
		}
	}
# @TEST-END-FILE

# @TEST-START-FILE skip_dest_server_ports.zeek
redef Scan::skip_dest_server_ports += {
	[192.168.200.1, 2323/tcp],
	[192.168.200.2, 2323/tcp],
	[192.168.200.3, 2323/tcp],
	[192.168.200.4, 2323/tcp],
	[192.168.200.5, 2323/tcp],
	[192.168.200.6, 2323/tcp],
	[192.168.200.7, 2323/tcp],
	[192.168.200.8, 2323/tcp],
	[192.168.200.9, 2323/tcp],
	[192.168.200.10, 2323/tcp],
	[192.168.200.11, 2323/tcp],
	[192.168.200.12, 2323/tcp],
	[192.168.200.13, 2323/tcp],
	[192.168.200.14, 2323/tcp],
	[192.168.200.15, 2323/tcp],
	[192.168.200.16, 2323/tcp],
	[192.168.200.17, 2323/tcp],
	[192.168.200.18, 2323/tcp],
	[192.168.200.19, 2323/tcp],
};
# @TEST-END-FILE
