# @TEST-DOC: The KnockKnock exception feed (knockknock.exceptions,
# ipportexclude_file) exempts listed (host, port) pairs. Fixture
# knock-exceptions.tsv lists all 30 of scanner A's targets on 2323/tcp, so in
# synth-summary.pcap A is not a KnockKnock scanner, while B is unaffected.
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-summary.pcap $PACKAGE $FILES_SCAN/feeds-sync.zeek %INPUT > out
# @TEST-EXEC: test "$(log-rows notice.log src=10.14.102.254)" = 0
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.2.36.85)" = 1
# @TEST-EXEC: btest-diff out

redef Scan::ipportexclude_file = @DIR + "/../../Files/feeds/knock-exceptions.tsv";

event zeek_done()
	{
	print fmt("exceptions loaded: %d", |Scan::ipportexclude|);
	}
