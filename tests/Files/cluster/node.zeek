@load ./common.zeek

# Start barrier for the pcap-reading workers.
#
# A worker reads its pcap with -r and would otherwise start the instant it is
# launched -- before ZeroMQ is fully connected (publishes in either direction
# are silently dropped) and possibly long before the OTHER worker. Both matter
# to scan-ng: the proxy's Scan::m_w_add_scanner broadcast is sent once, at
# detection, so a worker that is not yet subscribed misses it for good (it then
# never reports that scanner's stats -- see cluster-summary-accuracy). Seeing
# Cluster::node_up for the proxy is NOT sufficient: that was observed while the
# worker still missed the proxy's next worker_topic broadcast.
#
# So the proxy coordinates:
#   proxy  --harness_ping (worker_topic, every 0.2 s)-->  workers
#   worker --harness_pong (proxy_topic)-->               proxy   (once pinged)
#   proxy  --harness_go   (worker_topic, every 0.2 s)--> workers (once ALL
#                                                                 workers ponged)
# A worker starts replaying only on harness_go, i.e. once every worker has
# proven it receives proxy->worker broadcasts. It also waits for the manager
# (the logger) to be up.
global harness_ping: event() &is_used;
global harness_pong: event(name: string) &is_used;
global harness_go: event() &is_used;

global peers_up: set[string];
global go = F;
global started = F;

function maybe_start()
	{
	if ( ! started && go && "manager" in peers_up )
		{
		started = T;
		continue_processing();
		}
	}

event zeek_init()
	{
	if ( Cluster::local_node_type() == Cluster::WORKER )
		suspend_processing();
	}

event Cluster::node_up(name: string, id: string)
	{
	add peers_up[name];
	if ( Cluster::local_node_type() == Cluster::WORKER )
		maybe_start();
	}

# --- worker side ---
event harness_ping()
	{
	if ( Cluster::local_node_type() == Cluster::WORKER )
		Cluster::publish(Cluster::proxy_topic, harness_pong, Cluster::node);
	}

event harness_go()
	{
	if ( Cluster::local_node_type() != Cluster::WORKER )
		return;
	go = T;
	maybe_start();
	}

# --- proxy side (wall clock: the proxy reads no pcap) ---
global ponged: set[string];

function n_workers(): count
	{
	local n = 0;
	for ( name in Cluster::nodes )
		if ( Cluster::nodes[name]$node_type == Cluster::WORKER && name !in barrier_exclude )
			++n;
	return n;
	}

event harness_pong(name: string)
	{
	add ponged[name];
	}

event drive_barrier()
	{
	if ( |ponged| < n_workers() )
		Cluster::publish(Cluster::worker_topic, harness_ping);
	else
		Cluster::publish(Cluster::worker_topic, harness_go);
	schedule 0.2sec { drive_barrier() };
	}

event zeek_init() &priority=-10
	{
	if ( Cluster::local_node_type() == Cluster::PROXY )
		schedule 0.2sec { drive_barrier() };
	}

event finish()
	{
	terminate();
	}
