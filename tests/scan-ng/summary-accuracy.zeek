# @TEST-DOC: scan_summary.log must report exactly what each scanner did.
# synth-summary.pcap has known ground truth (see Scripts/gen-synthetic-traces.py):
#   A 10.14.102.254 (CN): 30 probes, 30 hosts, 2323/tcp, RST'd (REJ),
#                           first T0=1700000000, last T0+58
#   B 10.2.36.85    (GB): 15 probes, 15 hosts, 5555/tcp, unanswered (S0),
#                           first T0+100, last T0+142
# Each is alone on its port (HIGH threshold 12), so KnockKnockScan detects A on
# its 12th probe (T0+22) and B on its 12th (T0+133, +tcp_attempt_delay 5 s,
# + the next packet to advance time -> T0+139).
# Every row (DETECT and the later hourly UPDATEs) must carry the full counts:
# connections after detection are still accumulated, and nothing is counted
# twice. The two scanners must not bleed into each other.
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-summary.pcap $PACKAGE %INPUT
#
# Exactly one KnockKnockScan per scanner, nothing else.
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.14.102.254 'msg~total of 12 hosts')" = 1
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan src=10.2.36.85 'msg~total of 12 hosts')" = 1
# @TEST-EXEC: test "$(log-rows notice.log)" = 2
#
# A: one DETECT then hourly UPDATEs, every row exact.
# @TEST-EXEC: test "$(log-rows scan_summary.log scanner=10.14.102.254 state=Scan::DETECT)" = 1
# @TEST-EXEC: test "$(log-rows scan_summary.log scanner=10.14.102.254 state=Scan::UPDATE)" -ge 1
# @TEST-EXEC: test "$(log-rows scan_summary.log scanner=10.14.102.254)" = "$(log-rows scan_summary.log scanner=10.14.102.254 detection=KnockKnockScan start_ts=1700000000.000000 end_ts=1700000058.000000 detect_ts=1700000022.010000 total_conn=30 total_hosts_scanned=30 duration=58.000000 country_code=CN)"
#
# B: same, with its own numbers.
# @TEST-EXEC: test "$(log-rows scan_summary.log scanner=10.2.36.85 state=Scan::DETECT)" = 1
# @TEST-EXEC: test "$(log-rows scan_summary.log scanner=10.2.36.85 state=Scan::UPDATE)" -ge 1
# @TEST-EXEC: test "$(log-rows scan_summary.log scanner=10.2.36.85)" = "$(log-rows scan_summary.log scanner=10.2.36.85 detection=KnockKnockScan start_ts=1700000100.000000 end_ts=1700000142.000000 detect_ts=1700000139.000000 total_conn=15 total_hosts_scanned=15 duration=42.000000 country_code=GB)"
#
# Only the two scanners appear.
# @TEST-EXEC: test "$(log-rows scan_summary.log)" = "$(( $(log-rows scan_summary.log scanner=10.14.102.254) + $(log-rows scan_summary.log scanner=10.2.36.85) ))"
#
# @TEST-EXEC: btest-diff scan_summary.log
# @TEST-EXEC: btest-diff notice.log
