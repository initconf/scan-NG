@load ./common.zeek

global nodes_down: set[string] = { "manager" };
global done = F;

# Poll ../check.sh until it creates DONE, then repeatedly broadcast `finish`
# (re-broadcasting tolerates a node that had not subscribed on the first send)
# and terminate once every other node has gone down.
event check_done()
	{
	if ( ! done && file_size("DONE") < 0 )
		system("../check.sh");

	if ( file_size("DONE") >= 0 )
		done = T;

	if ( done )
		{
		Cluster::publish(Cluster::worker_topic, finish);
		Cluster::publish(Cluster::proxy_topic, finish);
		}

	schedule 0.2sec { check_done() };
	}

# Terminate once every node that came up has gone down again (a test may list
# a node in the layout that is never started).
global nodes_up: set[string] = { "manager" };

event Cluster::node_up(name: string, id: string)
	{
	add nodes_up[name];
	}

event Cluster::node_down(name: string, id: string)
	{
	add nodes_down[name];
	for ( n in nodes_up )
		if ( n !in nodes_down )
			return;
	terminate();
	}

event zeek_init()
	{
	schedule 0.2sec { check_done() };
	}
