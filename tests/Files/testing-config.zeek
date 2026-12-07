module Scan;

# Hermetic test environment. Every test loads this after the package (via
# $PACKAGE in btest.cfg), so nothing a test asserts may depend on the host.

# 0. The site of the synthetic traces (Scripts/gen-synthetic-traces.py).
#    The scanners live in 10.0.0.0/8: private addresses that are NOT local
#    here, so Zeek must not add the private ranges to Site::local_nets.
redef Site::local_nets += { 192.168.0.0/16 };
redef Site::private_address_space_is_local = F;

# 1. GeoIP: pin to the committed fixture (see Scripts/gen-geoip-fixture.py and
#    Files/GeoIP/README). Detection *decisions* depend on GeoIP -- KnockKnock
#    raises its threshold for scanners within COMMUTE_DISTANCE of the target --
#    so the GeoIP database of the host must not change test results. No
#    fallbacks: if the fixture cannot be read the run must not silently use
#    the host DB.
redef mmdb_dir = @DIR + "/GeoIP";
redef mmdb_city_db = "test-city.mmdb";
redef mmdb_dir_fallbacks = vector();

# 2. Feeds: the package ships them disabled; pin that here so that a site
#    redef cannot leak in. Live feeds change over time and the Input framework
#    loads them asynchronously, so under `zeek -r` they could land part-way
#    through a trace. Feed features are tested with committed fixtures under
#    Files/feeds/ (loaded via Files/feeds-sync.zeek).
redef Scan::subnet_feed = "";
redef Scan::blocknet_feed = "";
redef Scan::ipportexclude_file = "";
redef Scan::portexclude_file = "";

#    Likewise a Config-framework file, which at runtime overwrites options
#    such as knock_high_threshold_ports and knock_skip_services -- including
#    any redef a test makes.
redef Config::config_files = set();

# 4. The drop policy: whether scan-policy-drop.zeek is loaded is a deployment
#    choice, and when loaded it adds ACTION_DROP/ACTION_EMAIL to
#    every notice the baselines record. Switch it off; tests of the policy
#    itself (drop-policy) switch it back on.
redef Scan::enable_drop_policy = F;

# 3. scan_summary's distance origin: the site of the traces, not this host's
#    address (an async DNS lookup of gethostname()).
redef Scan::local_ip = 192.168.0.0;
redef Scan::resolve_local_ip = F;
