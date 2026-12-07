# @TEST-DOC: Real ZeroMQ cluster (manager-is-logger + 1 proxy + 2 workers). Both
# workers replay the SAME trace (synth-summary.pcap: scanners A 10.14.102.254
# and B 10.2.36.85), so each scanner's connections are seen by both workers. check_scan_cache HRW-routes every copy to the single
# proxy (keyed on the scanner's /24), which owns known_scanners and must detect
# each scanner exactly once. This proves cluster-mode dedup: manager/notice.log
# carries a single Scan::KnockKnockScan per scanner even though two workers
# fed it. We diff the deterministic (note, src) projection rather than the raw
# notice so the volatile port-flux-density / GeoIP distance can't make it flaky.
#
# @TEST-REQUIRES: have-zeromq
#
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: bash $TRACES/../Files/cluster/setup.sh
# @TEST-EXEC: ./run.sh $TRACES/synth-summary.pcap $TRACES/synth-summary.pcap
# @TEST-EXEC: btest-bg-wait 60
#
# The logger (manager) writes notice.log. Assert exactly one KnockKnockScan per
# scanner, then diff the deterministic projection.
# @TEST-EXEC: test -f manager/notice.log
# @TEST-EXEC: test "$(grep -c 'Scan::KnockKnockScan' manager/notice.log)" = "2"
# @TEST-EXEC: test "$(log-rows manager/notice.log note=Scan::KnockKnockScan src=10.14.102.254)" = 1
# @TEST-EXEC: test "$(log-rows manager/notice.log note=Scan::KnockKnockScan src=10.2.36.85)" = 1
# Project to (note, src), dropping the incidental SkipPort startup notices each
# node emits (their cross-node delivery timing vs. shutdown is not what we test);
# what remains is the deduplicated scanner detection.
# @TEST-EXEC: zeek-cut note src < manager/notice.log | grep -v 'Scan::SkipPort' | sort > notices.summary
# @TEST-EXEC: btest-diff notices.summary

# @TEST-START-FILE cluster-test.zeek
# Isolate KnockKnockScan on every node (same as the standalone KnockKnockScan
# test) so the result is deterministic. Without this the full config is active
# and, because the test env has no subnet feed, the targets look like darknet
# and LandMine (higher dispatch priority) would claim the scanner instead.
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
# Done once notice.log carries both scanners' KnockKnockScan, plus a short
# settle so a duplicate (a dedup failure) would still be caught; give up
# after ~60 s.
LOG=notice.log
[ -f DONE ] && exit 0
n=$(cat polls 2>/dev/null || echo 0); n=$((n + 1)); echo $n > polls
if [ -f "$LOG" ] && [ "$(grep -c 'Scan::KnockKnockScan' "$LOG")" -ge 2 ]; then
	s=$(cat settle 2>/dev/null || echo 0); s=$((s + 1)); echo $s > settle
	[ $s -ge 10 ] && echo DONE > DONE
elif [ $n -ge 300 ]; then
	echo DONE > DONE
fi
exit 0
# @TEST-END-FILE
