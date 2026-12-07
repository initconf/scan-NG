# Shared by every node of a scan-ng cluster btest (see setup.sh).
@load ./zeromq-test-bootstrap
@load base/frameworks/cluster

redef Log::default_rotation_interval = 0sec;
redef Log::flush_interval = 0.01sec;

# Broadcast by the manager once check.sh has created DONE.
global finish: event() &is_used;

# Workers a test starts later on purpose; they do not hold up the start
# barrier (node.zeek).
global barrier_exclude: set[string] = {} &redef;

# Per-test configuration (redefs), loaded on all nodes after the package.
@load ./cluster-test
