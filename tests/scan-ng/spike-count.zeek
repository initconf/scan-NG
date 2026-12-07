# @TEST-DOC: Scan::Spike counts distinct confirmed scanners per port and fires
# at each threshold (10, 20, ...) exactly once. synth-spike.pcap: 9 scanners on
# 2323/tcp at T0, then 3 more at T0+9h. The 10th (10.12.1.222) must raise
# exactly one Spike n=10 on 2323/tcp, attributed to it, at the moment it is
# detected. Every Spike scanner must also be a detected scanner with a
# scan_summary row (Spike only counts confirmed scanners), and the n reported
# must equal the number of distinct scanners detected on the port so far.
# (Phase 2 of the trace -- the window reset -- is asserted by spike-window-reset.)
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-spike.pcap $PACKAGE %INPUT
#
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::Spike p=2323 n=10 src=10.12.1.222 'ts~^1700032401')" = 1
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::Spike n=20)" = 0
#
# n == number of distinct scanners detected on 2323/tcp up to and including the
# spike's scanner (it is the 10th distinct KnockKnockScan src on that port).
# @TEST-EXEC: zeek-cut note src p < notice.log | awk '$1=="Scan::KnockKnockScan" && $3==2323 {print $2}' | awk '!s[$1]++' | sed -n '10p' > tenth
# @TEST-EXEC: test "$(cat tenth)" = 10.12.1.222
#
# The spiking scanner was confirmed and summarised.
# @TEST-EXEC: test "$(log-rows scan_summary.log scanner=10.12.1.222 state=Scan::DETECT detection=KnockKnockScan total_conn=13)" = 1
#
# Every detected scanner (22 of them) gets exactly one DETECT row.
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::KnockKnockScan)" = 22
# @TEST-EXEC: test "$(log-rows scan_summary.log state=Scan::DETECT)" = 22
#
# @TEST-EXEC: zeek-cut note src p n < notice.log > notices.summary
# @TEST-EXEC: btest-diff notices.summary
