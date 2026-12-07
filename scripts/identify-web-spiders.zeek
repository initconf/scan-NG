module Scan;

export {
	redef enum Notice::Type += {
		WebCrawler,
	};

	global ok_web_bots: pattern = /bot|spider\.html|baidu|letsencrypt/;
	global ok_robots: pattern = /robots\.txt/;

	# Applied on the other cluster nodes to mirror a whitelist add (see below).
	global Scan::m_w_add_whitelist_ip: event(ip: addr) &is_used;
}

# Whitelist `orig` and, in cluster mode, propagate it to the other workers (and
# proxies) so a crawler identified on one worker is suppressed everywhere. This
# replaces the cross-node sync the deprecated &backend=Broker::MEMORY attribute
# on Scan::whitelist used to provide. The writer here is a worker (HTTP events
# fire on workers), so -- unlike the proxy-owned `hs` set -- we cannot guard the
# fan-out by node type; instead the single writer publishes explicitly and the
# receive handler applies the add without re-publishing, so there is no loop.
function Scan::whitelist_ip(orig: addr)
{
	add Scan::whitelist[orig];

	if ( Cluster::is_enabled() ) {
		Cluster::publish(Cluster::worker_topic, Scan::m_w_add_whitelist_ip, orig);
		Cluster::publish(Cluster::proxy_topic, Scan::m_w_add_whitelist_ip, orig);
	}
}

event Scan::m_w_add_whitelist_ip(ip: addr)
{
	# Non-authoritative apply on the receiving nodes; does not re-publish.
	add Scan::whitelist[ip];
}

event http_request(c: connection, method: string, original_URI: string,
    unescaped_URI: string, version: string) &priority=3
{
	if ( ok_robots in original_URI ) {
		local orig = c$id$orig_h;
		#print fmt ("IP: %s, method: %s, original_URI: %s, unescaped_URI: %s, version: %s", orig, method, original_URI, unescaped_URI, version);
		if ( orig !in Scan::whitelist ) {
			local _msg = fmt("web-spider seeking %s", original_URI);
			NOTICE([$note=WebCrawler, $src=orig, $msg=fmt("%s", _msg)]);

			Scan::whitelist_ip(orig);
		}
	}
}

event http_header(c: connection, is_orig: bool, name: string, value: string)
    &priority=2
{
	if ( name == "USER-AGENT" && ok_web_bots in value ) {
		#print fmt ("name: %s, value: %s", name, value);
		local orig = c$id$orig_h;

		if ( orig !in Scan::whitelist ) {
			local _msg = fmt("%s crawler is seen: %s", orig, value);
			NOTICE([$note=WebCrawler, $src=orig, $msg=fmt("%s", _msg)]);
			Scan::whitelist_ip(orig);
		}
	}
}
