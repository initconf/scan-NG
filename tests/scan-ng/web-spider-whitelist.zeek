# @TEST-DOC: Well-behaved web crawlers are whitelisted and then never treated
# as scanners. synth-webspider.pcap, all heuristics on:
#   10.3.135.150  GET /robots.txt               -> WebCrawler, then 13 probes: ignored
#   10.4.128.158 GET / with a Googlebot UA     -> WebCrawler, then 13 probes: ignored
#   10.1.135.58  13 probes, no crawling        -> KnockKnockScan (control)
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-webspider.pcap $PACKAGE %INPUT > out
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::WebCrawler src=10.3.135.150 'msg~robots[.]txt')" = 1
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::WebCrawler src=10.4.128.158 'msg~Googlebot')" = 1
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.1.135.58)" = 1
# @TEST-EXEC: test "$(log-rows notice.log)" = 3
# @TEST-EXEC: btest-diff out

event zeek_done()
	{
	print fmt("whitelisted: %s %s, control whitelisted: %s",
	          10.3.135.150 in Scan::whitelist, 10.4.128.158 in Scan::whitelist,
	          10.1.135.58 in Scan::whitelist);
	}
