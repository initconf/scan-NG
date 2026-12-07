# @TEST-DOC: The unblock path. When NetControl catch-and-release forgets a
# scanner (catch_release_forgotten), expire-known-scanners must drop it from
# known_scanners on this node and say so (Scan::Removed). If it is still
# scanning it must then be re-detected -- not stay invisible -- and since its
# evidence is retained, on its very next probe.
# synth-summary.pcap: A (10.14.102.254) is detected at T0+22.01 (12th probe)
# and keeps probing every 2 s. We forget it 5 s after detection (T0+27.01);
# its next probe is at T0+28.
# Ground truth: Removed at ~T0+27, a second KnockKnockScan ("13 hosts") at
# T0+28.01, A known again at the end, B unaffected, and A's scan_summary still
# accounts for all 30 probes.
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-summary.pcap $PACKAGE %INPUT > out
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::Removed src=10.14.102.254)" = 1
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.14.102.254 'msg~total of 12 hosts' ts=1700000022.010000)" = 1
# KnockKnock counts distinct targets exactly up to its highest threshold (12) and
# then stops, so the re-detection also reports 12 hosts.
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.14.102.254 'msg~total of 12 hosts' ts=1700000028.010000)" = 1
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.14.102.254)" = 2
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.2.36.85)" = 1
# @TEST-EXEC: test "$(log-rows scan_summary.log scanner=10.14.102.254 state=Scan::DETECT total_conn=30 total_hosts_scanned=30)" = 1
# @TEST-EXEC: btest-diff out

global forgotten = F;

hook Notice::policy(n: Notice::Info)
	{
	if ( ! forgotten && n$note == Scan::KnockKnockScan && n?$src && n$src == 10.14.102.254 )
		{
		forgotten = T;
		schedule 5 sec { NetControl::catch_release_forgotten(n$src,
			NetControl::BlockInfo($watch_until=double_to_time(0.0),
			                      $current_interval=0, $current_block_id="test")) };
		}
	}

event zeek_done()
	{
	print fmt("A known at end: %s", 10.14.102.254 in Scan::known_scanners);
	}
