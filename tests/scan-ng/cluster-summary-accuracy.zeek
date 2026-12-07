# @TEST-DOC: scan_summary accuracy across workers. synth-summary.pcap is split
# connection-wise (Files/cluster/split.sh) so each scanner's probes alternate
# between worker-1 and worker-2; the owning proxy must merge the two workers'
# partial stats into the true totals (ground truth: Scripts/gen-synthetic-traces.py):
#   A 10.14.102.254: total_conn=30 total_hosts_scanned=30 duration=58 s
#   B 10.2.36.85:    total_conn=15 total_hosts_scanned=15 duration=42 s
# detection=KnockKnockScan, exactly one KnockKnockScan notice per scanner.
# Every summary row (DETECT and the UPDATE after it) must carry those totals.
# Workers replay in pseudo-realtime (x100) so proxy decisions reach them at a
# realistic pcap time; that rebases timestamps onto the wall clock, so the
# test asserts durations rather than absolute start/end times.
#
#
# @TEST-REQUIRES: have-zeromq
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: bash $TRACES/../Files/cluster/setup.sh
# @TEST-EXEC: ./split.sh $TRACES/synth-summary.pcap
# @TEST-EXEC: ./run.sh ../w1.pcap ../w2.pcap 100
# @TEST-EXEC: btest-bg-wait 120
#
# @TEST-EXEC: test "$(grep -c 'Scan::KnockKnockScan' manager/notice.log)" = "2"
# @TEST-EXEC: zeek-cut scanner state detection total_conn total_hosts_scanned start_ts end_ts < manager/scan_summary.log | awk -F'\t' '{printf "%s\t%s\t%s\tconn=%s\thosts=%s\tduration=%.0f\n", $1, $2, $3, $4, $5, $7 - $6}' | sort -u > summary.txt
# @TEST-EXEC: btest-diff summary.txt

# @TEST-START-FILE cluster-test.zeek
redef Scan::activate_SubnetKnock = F;
redef Scan::activate_KnockKnockScan = T;
redef Scan::activate_Backscatter = F;
redef Scan::activate_LandMine = F;
redef Scan::activate_LowPortTrolling = F;
redef Scan::activate_AddressScan = F;
redef TRW::use_TRW_algorithm = F;

# Re-report every 5 s (wall clock on the proxy) instead of hourly, so an
# UPDATE row is written within the test. LOGGING_TIME is a plain global, not
# &redef, so set it at startup.
event zeek_init()
	{
	Scan::LOGGING_TIME = 5 secs;
	}
# @TEST-END-FILE

# @TEST-START-FILE check.sh
#!/bin/sh
# Done once each scanner has an UPDATE row, i.e. a report written after the
# DETECT row (by then both workers' 10-min pcap-time flushes are in).
LOG=scan_summary.log
[ -f DONE ] && exit 0
[ -f "$LOG" ] || exit 0
grep -q '10.14.102.254	Scan::UPDATE' "$LOG" && grep -q '10.2.36.85	Scan::UPDATE' "$LOG" && echo DONE > DONE
exit 0
# @TEST-END-FILE
