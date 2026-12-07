# @TEST-DOC: Legitimate traffic must not be called a scan, by ANY heuristic
# (all enabled, as shipped). synth-benign.pcap:
#   - 10.2.36.85 completes SF sessions with 20 different local servers on 443
#     (wide, but every connection succeeds -- a client, not a scanner)
#   - 10.6.32.175 makes 40 SF sessions to one server on 22/tcp
#   - local 192.168.5.5 probes 30 external hosts on 23/tcp (outbound)
# Ground truth: no notices, no scan_summary, and none of these sources ever
# enters scan-ng's per-scanner state (they never pass filteration).
# host-profiling must learn exactly the 21 real services, each once.
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-benign.pcap $PACKAGE %INPUT > out
# @TEST-EXEC: test ! -f notice.log
# @TEST-EXEC: test ! -f scan_summary.log
# @TEST-EXEC: btest-diff out
#
# @TEST-EXEC: test "$(log-rows site_host_open_ports.log)" = 21
# @TEST-EXEC: test "$(log-rows site_host_open_ports.log d_port=443 'host~^192\.168\.220\.')" = 20
# @TEST-EXEC: test "$(log-rows site_host_open_ports.log d_port=22 host=192.168.221.1)" = 1
# @TEST-EXEC: zeek-cut host d_port < site_host_open_ports.log | sort -V > open_ports
# @TEST-EXEC: btest-diff open_ports

event zeek_done()
	{
	print fmt("scan_candidates=%d worker_stats=%d known_scanners=%d",
	          |Scan::scan_candidates|, |Scan::worker_stats|, |Scan::known_scanners|);
	}
