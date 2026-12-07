# Test helper: print scan-ng's work counters and state-table sizes at chosen
# offsets of *packet* time (seconds after the trace's first packet), so tests
# can assert how much work the pipeline did and how much state it holds.
#
#   redef Snapshot::at += { 300 sec };

module Snapshot;

export {
	option at: set[interval] = {} &redef;
}

global t0: time;

event Snapshot::take(off: interval)
	{
	print fmt("@+%s run_scan_detection=%d scan_candidates=%d worker_stats=%d known_scanners=%d likely_scanner=%d manager_stats=%d port_spikes=%d hot_subnets=%d",
	          off,
	          Scan::s_counters$run_scan_detection,
	          |Scan::scan_candidates|, |Scan::worker_stats|,
	          |Scan::known_scanners|, |Scan::likely_scanner|,
	          |Scan::manager_stats|, |Scan::port_spikes|, |Scan::hs|);
	}

event network_time_init()
	{
	t0 = network_time();
	for ( off in at )
		schedule off { Snapshot::take(off) };
	}
