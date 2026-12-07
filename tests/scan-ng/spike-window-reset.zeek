# @TEST-DOC: Scan::Spike's per-port window must reset its threshold pointer
# together with its scanner set. port_spikes[p] (&create_expire=10 hrs) is
# created with the port's first scanner; port_spike_idx[p] is meant to share
# that lifetime (commit 5d13842), but it is a &default=0 table, so its entry is
# only *created* at the first threshold crossing -- here 9 hours later. When the
# set expires at T0+10h the pointer survives until T0+19h still pointing at
# "20", so the next window's first 10 scanners raise nothing.
#
# synth-spike.pcap phase 2 (T0+11h) brings 10 new scanners to 2323/tcp in a
# fresh window. Ground truth: a second Spike n=10, attributed to the 10th of
# them, 10.1.135.58.
#
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-spike.pcap $PACKAGE %INPUT
# Precondition: the 10 phase-2 scanners were all detected.
# @TEST-EXEC: test "$(zeek-cut note ts < notice.log | awk '$1=="Scan::KnockKnockScan" && $2 >= 1700039600' | wc -l)" = 10
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::Spike p=2323 n=10 src=10.1.135.58)" = 1
