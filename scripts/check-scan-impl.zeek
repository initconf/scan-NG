module Scan;

export {
	redef enum Notice::Type += {
		## A worker's proxy pool holds fewer proxies than the cluster layout
		## defines. Every scan check goes to a proxy chosen from that pool, so
		## detection then runs on (and can overload) the proxies it does know.
		ProxyPoolDegraded,
	};

	## How often each worker checks its proxy pool against the cluster layout
	## (the first check runs this long after startup). 0 secs disables it.
	option proxy_pool_check_interval = 5 min;

	global check_scan_cache: function(c: connection, established: bool,
	    reverse: bool, filtrator: string);
	global run_scan_detection: function(ci: conn_info, established: bool,
	    reverse: bool, filtrator: string): bool;
}

# Final function which calls various scan-detection heuristics, if activated
# as specificed in scan-user-config.bro
#
# ci: conn_info  - contains conn_id + first seen timestamp for the connection
# established: bool - if connection was established or not
# reverse: bool - if initial sy/ack was seen from the dst without a syn from orig
# filtrator: string  - consist of K(knockknock), L(LandMine), B(BackScatter), A(AddressScan)
# if any of the above filteration is true then based on filtrator string - that specific heuristic will
# be applied to the connection
#
# Returns: bool - returns T or F depending if IP is a scanner
function Scan::run_scan_detection(ci: conn_info, established: bool,
    reverse: bool, filtrator: string): bool
{
	if ( gather_statistics ) {
		s_counters$run_scan_detection += 1;
	}


	local cid = ci$cid;
	local orig = ci$cid$orig_h;

	local heuristic: string;

	if (activate_LandMine && "L" in filtrator && check_LandMine(cid, established, reverse)) {
	    heuristic = "LandMine";
	} else if (activate_SubnetKnock && "S" in filtrator && check_SubnetKnock(cid, established, reverse)) {
	    heuristic = "SubnetKnock";
	} else if (Scan::activate_KnockKnockScan && "K" in filtrator && check_KnockKnockScan(cid, established, reverse)) {
	    heuristic = "KnockKnockScan";
	} else if (Scan::activate_Backscatter && "B" in filtrator && Scan::check_Backscatter(cid, established, reverse)) {
	    heuristic = "Backscatter";
	} else if (activate_AddressScan && "A" in filtrator && check_AddressScan(cid, established, reverse)) {
	    heuristic = "AddressScan";
	} else if (activate_LowPortTrolling && "T" in filtrator && check_LowPortTroll(cid, established, reverse)) {
	    heuristic = "LowPortTrolling";
	} else {
	    return F;
	}

	# Backscatter is a DoS victim, not a scanner. Return F so the caller does
	# NOT publish Scan::m_w_add_scanner: registering it would desync the cluster
	# (every worker would add the victim to known_scanners while the manager does
	# not), the very false positive this heuristic exists to prevent.
	if ( heuristic == "Backscatter" )
		return F;

	Scan::add_to_known_scanners(orig, heuristic);

	#adding a confirmed scanner to monitor its Subnet
	Scan::AddHotSubnet(orig);

	event Scan::PortSpike(cid$resp_p, orig);

	#log_reporter (fmt("2. run_scan_detection: conn_info: %s, filterator: %s", ci, filtrator),0);
	return T;
}

function populate_table_start_ts(ci: conn_info)
{
	local orig = ci$cid$orig_h;

	if ( orig !in table_start_ts ) {
		local st: start_ts;
		table_start_ts[orig] = st;
		table_start_ts[orig]$ts = ci$ts;
	}

	table_start_ts[orig]$conn_count += 1;

	# gather the smallest timestamp for that IP
	# different workers see different ts

	if ( table_start_ts[orig]$ts > ci$ts )
		table_start_ts[orig]$ts = ci$ts;
}

# Entry point from check-scan function - this function dispatches connection to manager if cluster is enabled
# or calls run_scan_detection for standalone instances
# c: connection record
# established: bool - if connection is established
# reverse: bool -
# filtrator: string - comprises of K,L,A,B depending on which one of the filteration was successful
function check_scan_cache(c: connection, established: bool, reverse: bool,
    filtrator: string)
{
	if ( gather_statistics ) {
		s_counters$check_scan_cache += 1;
	}

	local orig = c$id$orig_h;
	local resp = c$id$resp_h;

	local ci: conn_info;

	ci$cid = c$id;
	ci$ts = c$start_time;

	#already identified as scanner no need to proceed further
	if ( orig in Scan::known_scanners && Scan::known_scanners[orig]$status ) {
		s_counters$check_scan_counter += 1;
		return;
	}

	# send to proxy and/or run_scan_detection 
@if ( Cluster::is_enabled() )
	local scan_sub=get_subnet(orig);
	Cluster::publish_hrw(Cluster::proxy_pool, scan_sub, Scan::potential_scanner, ci,
	    established, reverse, filtrator);
@else
	populate_table_start_ts(ci);
	#AddHotSubnet(orig);
	run_scan_detection(ci, established, reverse, filtrator);
@endif
}

# Event runs on manager in cluster setup. All the workers run check_scan_cache locally and
# dispatch conn_info to manager which aggregates the connections of a source IP and
# calls heuristics for scan-dection
# ci: conn_info - conn_id + timestamp
# established: bool - if connect was established
# reverse: bool
# filtrator: string - comprises of K,L,A,B depending on which one of the filteration was successful
# @if ( Cluster::is_enabled() && Cluster::local_node_type() == Cluster::PROXY)
# @endif 

event Scan::potential_scanner(ci: conn_info, established: bool, reverse: bool,
    filtrator: string)
{
	if ( gather_statistics ) {
		s_counters$worker_to_manager_counter += 1;
	}

	#log_reporter(fmt("A in inside potential_scanner: %s, %s", ci, filtrator),0);

	local orig = ci$cid$orig_h;

	if ( orig in Scan::known_scanners ) {
@if ( Cluster::is_enabled() )
		# Up-to-date workers drop a known scanner's traffic themselves, so this
		# came from a worker that missed the announcement. Re-announce it (rate
		# limited, see reannounce_interval) instead of bulk-syncing workers.
		if ( Scan::known_scanners[orig]$status
		    && ( orig !in last_announced
		         || network_time() - last_announced[orig] >= reannounce_interval ) ) {
			last_announced[orig] = network_time();
			Cluster::publish(Cluster::worker_topic, Scan::m_w_known_scanner,
			    scan_info($scanner=orig,
			        $detection=Scan::known_scanners[orig]$detection));
		}
@endif
		return;
	}

	#AddHotSubnet(orig);

	populate_table_start_ts(ci);
	local is_scan = Scan::run_scan_detection(ci, established, reverse, filtrator);

	# if successful scanner, dispatch it to all workers
	# this is needed to keep known_scanners table syncd on all workers
	if ( is_scan ) {
		last_announced[orig] = network_time();
		# run_scan_detection recorded the real heuristic in known_scanners on this
		# (proxy) node -- propagate that label to the workers rather than the
		# "potential scanner" placeholder they used to receive.
		local ss: scan_info = [$scanner=orig,
		    $detection = orig in Scan::known_scanners ?
		        Scan::known_scanners[orig]$detection : "potential scanner"];
@if ( Cluster::is_enabled() )
		Cluster::publish(Cluster::worker_topic, Scan::m_w_add_scanner,ss);
@else
		event Scan::m_w_add_scanner(ss);
@endif
	}
}

# update workers with new scanner info

# @if ( Cluster::is_enabled() && Cluster::local_node_type() == Cluster::WORKER)
# @endif

event Scan::m_w_add_scanner(ss: scan_info)
{
	learn_scanner(ss);
}

event Scan::m_w_known_scanner(ss: scan_info)
{
	learn_scanner(ss);
}

# Add an announced scanner to this worker's known_scanners and hand any stats
# this worker gathered for it to the owning proxy.
function Scan::learn_scanner(ss: scan_info)
{
	#log_reporter(fmt ("check-scan-impl: m_w_add_scanner: %s", ss), 0);
	local orig = ss$scanner;
	local detection = ss$detection;

	if ( orig !in known_scanners ) {
		Scan::add_to_known_scanners(orig, detection);

		# send stats (start_ts, end_ts etc to manager
		if ( orig in worker_stats ) {
			worker_stats[orig]$detection = detection;

@if ( Cluster::is_enabled() )
			local scan_sub = get_subnet(orig);
			Cluster::publish_hrw(Cluster::proxy_pool, scan_sub, Scan::aggregate_scan_stats,
			    worker_stats[orig]);
@else
			event Scan::aggregate_scan_stats(worker_stats[orig]);
@endif
			# The snapshot just sent is now the aggregator's; start a fresh
			# record so expire_worker_stats only sends what comes after it
			# (otherwise these connections are counted twice).
			delete worker_stats[orig];
		}
	}
}

# populates known_scanners table and if scan_summary is enabled then
# handles initialization of scan_summary table as well.
# also logs first Detection entry in scan_summary
# orig: addr - IP address of scanner
# detect: string - what kind of scan was it - knock, address, landmine, backscatter
function Scan::add_to_known_scanners(orig: addr, detect: string)
{
	#log_reporter(fmt("3: Scanner found: [add_to_known_scanners]: orig: %s, detect: %s, %s", orig, detect, Cluster::node),0);

	# check if this scanner is a false positive 

	local new = F;

	if ( orig !in Scan::known_scanners ) {
		local si: scan_info;
		Scan::known_scanners[orig] = si;
		new = T;
	}

	Scan::known_scanners[orig]$scanner = orig;
	Scan::known_scanners[orig]$status = T;
	Scan::known_scanners[orig]$detection = detect;
	Scan::known_scanners[orig]$detect_ts = network_time();
	Scan::known_scanners[orig]$event_peer = fmt("%s", peer_description);

@if ( ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::MANAGER ) || ( ! Cluster::is_enabled() ) )
	if ( orig in worker_stats )
		worker_stats[orig]$detection = detect;
@endif
#log_reporter(fmt("add_to_known_scanners: known_scanners[orig]: DETECT: %s, %s, %s, %s, %s", detect, orig, Scan::known_scanners [orig], network_time(), current_time()),0);
}

# Proxy-pool safeguard. check_scan_cache() routes each potential scanner to a
# proxy by HRW over Cluster::proxy_pool, and a node enters that pool only once
# this worker has seen Cluster::node_up for it. With the ZeroMQ backend the
# node_up handshake (one hello per peer, no retry) can be lost at startup when
# a high-water mark drops messages; the worker then silently routes all scan
# detection to the proxies it did see -- observed on a 5-proxy cluster as 99%
# of detections on one proxy, with notices arriving in backlog-sized batches.
# Warn (reporter.log + a notice) when the pool is short, and again on recovery.
@if ( Cluster::is_enabled() && Cluster::local_node_type() == Cluster::WORKER )

global proxy_pool_degraded = F;

event Scan::check_proxy_pool()
{
	local expected: set[string];
	for ( name, n in Cluster::nodes )
		if ( n$node_type == Cluster::PROXY )
			add expected[name];

	local alive: set[string];
	for ( name, pn in Cluster::proxy_pool$nodes )
		if ( pn$alive )
			add alive[name];

	local missing: vector of string;
	for ( name in expected )
		if ( name !in alive )
			missing += name;
	sort(missing, strcmp);

	if ( |missing| > 0 && ! proxy_pool_degraded ) {
		proxy_pool_degraded = T;
		local msg = fmt("scan-ng: %s sees %d of %d proxies; missing: %s. Scan detection is concentrated on the rest (Cluster::node_up never arrived -- check for ZeroMQ hwm drops / 'Expired hello' at startup).",
		    Cluster::node, |alive|, |expected|, join_string_vec(missing, ","));
		Reporter::warning(msg);
		NOTICE([$note=ProxyPoolDegraded, $msg=msg,
		    $identifier=cat(Cluster::node, |alive|)]);
	} else if ( |missing| == 0 && proxy_pool_degraded ) {
		proxy_pool_degraded = F;
		Reporter::info(fmt("scan-ng: %s now sees all %d proxies", Cluster::node,
		    |expected|));
	}

	schedule proxy_pool_check_interval { Scan::check_proxy_pool() };
}

# Start the clock once network time exists. Scheduled from zeek_init, network
# time is still 0, so the first check would fire on the first packet -- before
# the cluster handshake has filled the pool -- and every worker would report a
# (false) empty pool, then never warn again.
event network_time_init()
{
	if ( proxy_pool_check_interval > 0 secs )
		schedule proxy_pool_check_interval { Scan::check_proxy_pool() };
}

@endif
