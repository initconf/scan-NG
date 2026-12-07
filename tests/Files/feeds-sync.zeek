# Test helper: hold packet processing until every Input feed the test enabled
# has been read once, so feed contents are in effect from the first packet.
# (The Input framework reads asynchronously; under `zeek -r` the trace would
# otherwise race the feed.) Tests set the feed paths in their own redefs.

module FeedsSync;

global pending: set[string];

event zeek_init() &priority=-100
	{
	for ( f in set(Scan::subnet_feed, Scan::portexclude_file,
	               Scan::ipportexclude_file, Scan::blocknet_feed) )
		if ( f != "" )
			add pending[f];

	if ( |pending| > 0 )
		suspend_processing();
	}

event Input::end_of_data(name: string, source: string) &priority=-100
	{
	if ( source !in pending )
		return;

	delete pending[source];

	if ( |pending| == 0 )
		continue_processing();
	}
