# @TEST-DOC: The commonest real backscatter -- reflections from a victim *web
# server* -- must be recognised too. synth-backscatter-web.pcap is the same 12
# reflections as backscatter-not-a-scanner, but from the victim's 80/tcp. Zeek
# treats 80/tcp as a likely server port and flips each connection (conn.log
# history "^r"), so the LOCAL host becomes the originator, and every scan-ng
# entry point drops it as outbound ("only external IPs", check-scan.zeek). The
# heuristic is blind to backscatter from any port in likely_server_ports.
# Ground truth: one Scan::Backscatter for 10.17.111.242 on 80/tcp.
#
# @TEST-KNOWN-FAILURE: Zeek flips server-port reflections (history ^r) and scan-ng ignores them as outbound
#
# @TEST-EXEC: zeek -C -r $TRACES/synth-backscatter-web.pcap $PACKAGE %INPUT
# @TEST-EXEC: test "$(log-rows conn.log id.orig_h=192.168.240.1 history=^r)" = 1
# @TEST-EXEC: test "$(log-rows notice.log note=Scan::Backscatter src=10.17.111.242 p=80)" = 1
