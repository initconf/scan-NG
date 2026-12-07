# @TEST-DOC: Per-scanner state stays proportional to the number of scanners,
# and transient state is released. synth-spike.pcap has 22 scanners (each on
# one port) over 11 h, plus a local heartbeat that is never a candidate.
#   +5 min  (9 scanners seen, phase 1a): 9 candidates, 9 known scanners,
#           9 (scanner,port) counters; their worker_stats not yet flushed.
#   +11.5 h (all 22 seen, everything idle for >= 20 min):
#           22 candidates / known scanners / counters / summaries -- exactly
#           one each, nothing for the heartbeat; worker_stats fully flushed to 0
#           (each flushed once after its 10-min window); port_spikes holds only
#           2323/tcp's fresh phase-2 window (the 10-h phase-1 window expired).
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-spike.pcap $PACKAGE $FILES_SCAN/snapshot.zeek %INPUT > out
# @TEST-EXEC: grep -q '^@+5.0 mins .* scan_candidates=9 worker_stats=9 known_scanners=9 likely_scanner=9 ' out
# @TEST-EXEC: grep -q '^@+11.0 hrs 30.0 mins .* scan_candidates=22 worker_stats=0 known_scanners=22 likely_scanner=22 manager_stats=22 port_spikes=1 ' out
# (Not btest-diff'ed: run_scan_detection compounds hourly -- see stats-standalone.)

redef Snapshot::at += { 5 min, 11.5 hrs };
