# @TEST-DOC: The expensive part of the pipeline (run_scan_detection, which on a
# cluster is a worker->proxy publish per call) must run at most once per
# scan-like connection, and never again for a scanner once it is confirmed.
# synth-summary.pcap: A sends 30 probes and is confirmed on its 12th; B sends 15
# and is confirmed on its 12th. Each probe raises several connection events
# (connection_attempt / _rejected / _state_remove ...), deduplicated by
# uid_table. Ground truth: exactly 12 + 12 = 24 detection runs; without the
# per-connection dedup it would be ~2-3x that, and without the known-scanner
# short-circuit A's 18 and B's 3 later probes would add 21 more (45).
# Snapshot at +300 s (all probes done; before the hourly stats dump, see
# stats-standalone).
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-summary.pcap $PACKAGE $FILES_SCAN/snapshot.zeek %INPUT > out
# @TEST-EXEC: grep -q '^@+5.0 mins run_scan_detection=24 ' out
# @TEST-EXEC: btest-diff out

redef Snapshot::at += { 300 sec };
