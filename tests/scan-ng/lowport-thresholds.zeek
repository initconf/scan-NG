# @TEST-DOC: LowPortTrolling fires on the 5th distinct privileged port
# (priv_scan_trigger) a source probes, ignoring troll_skip_service (the package's
# list plus the mail and web ports this test adds, as a site would) and
# unprivileged ports. synth-lowport.pcap, all heuristics on:
#   10.13.76.71   23,111,135,139,445                 -> fires at 445, T0+4.01
#   10.14.102.254 23,111,135,139                    -> 4 ports, no
#   10.15.151.126 21,22,25,80,443,110,143,23,111,135 -> only 3 count, no
#   10.16.125.10 1024..6000                         -> unprivileged, no
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-lowport.pcap $PACKAGE %INPUT
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::LowPortTrolling src=10.13.76.71 p=445 ts=1700000004.010000)" = 1
# @TEST-EXEC: test "$(log-rows notice.log)" = 1
# @TEST-EXEC: test "$(log-rows scan_summary.log scanner=10.13.76.71 state=Scan::DETECT detection=LowPortTrolling total_conn=5 total_hosts_scanned=1)" = 1

# What a site typically adds: services it runs and expects to be probed.
redef Scan::troll_skip_service += {
	143/tcp, 587/tcp, 443/tcp, 636/tcp, 993/tcp, 110/tcp,
};
