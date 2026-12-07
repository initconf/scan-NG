# @TEST-DOC: A probe to a service the host really runs is not a "knock on a
# closed door". synth-profiled.pcap: an SF session teaches host-profiling that
# 192.168.230.1 serves 9443/tcp; the port is warmed past flux 5 so the LOW
# threshold (3 hosts) applies. Then
#   10.11.220.39 probes 192.168.230.1-3 -> only 2 closed doors -> NOT detected
#   10.12.1.222   probes 192.168.231.1-3 -> 3 closed doors     -> detected
# (Exact counting, so the result is about suppression, not the estimator.)
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-profiled.pcap $PACKAGE %INPUT
# @TEST-EXEC: test "$(log-rows site_host_open_ports.log host=192.168.230.1 d_port=9443)" = 1
# @TEST-EXEC: test "$(log-rows notice.log src=10.11.220.39)" = 0
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.12.1.222 'msg~total of 3 hosts')" = 1
#
# Control: without the learned profile the same three probes ARE a scan.
# @TEST-EXEC: mkdir noprofile && cd noprofile && zeek -C -r $TRACES/synth-profiled.pcap $PACKAGE ../noprofile.zeek
# @TEST-EXEC: test "$(log-rows noprofile/notice.log note=Scan::KnockKnockScan src=10.11.220.39 'msg~total of 3 hosts')" = 1

redef Scan::enable_big_tables = T;

# @TEST-START-FILE noprofile.zeek
redef Scan::enable_big_tables = T;
# Forget every learned service as soon as it is learned.
event connection_established(c: connection) &priority=-10
	{
	if ( c$id$resp_h in Site::host_profiles )
		delete Site::host_profiles[c$id$resp_h];
	}
# @TEST-END-FILE
