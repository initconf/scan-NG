# @TEST-DOC: DoS backscatter is recognised, and its victim is NOT treated as a
# scanner. synth-backscatter.pcap: victim 10.17.111.242 reflects unsolicited
# RSTs from its 27015/tcp to 12 local addresses (distinct destination ports).
# Ground truth: exactly one Scan::Backscatter (src victim, p 27015, once the
# 10th distinct reflection -- BACKSCATTER_THRESH -- is evaluated, i.e. within
# the trace's first 30 s); and because the point is to
# avoid blocking the victim: no other notice, no known_scanners entry, no
# HotSubnet/Spike side-effects, no scan_summary row. All heuristics enabled.
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-backscatter.pcap $PACKAGE %INPUT > out
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::Backscatter src=10.17.111.242 p=27015 'ts~^17000000[0-2][0-9][.]')" = 1
# @TEST-EXEC: test "$(log-rows notice.log)" = 1
# @TEST-EXEC: test ! -f scan_summary.log
# @TEST-EXEC: btest-diff out

event zeek_done()
	{
	print fmt("victim in known_scanners: %s", 10.17.111.242 in Scan::known_scanners);
	print fmt("hot subnets: %d, port spikes: %d", |Scan::hs|, |Scan::port_spikes|);
	}
