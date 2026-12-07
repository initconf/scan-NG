#!/bin/sh
# Split a scan-ng synthetic trace across two workers, connection-wise.
#
#   ./split.sh <in.pcap> [<extra bpf>]   ->  w1.pcap, w2.pcap
#
# Each connection is assigned by the parity of the LAST OCTET OF ITS LOCAL
# (192.168.0.0/16) ENDPOINT: odd -> worker-1, even -> worker-2. Every packet of
# a connection has the same local endpoint, so connections are never torn, while
# one scanner's probes to consecutive targets alternate between the workers --
# exactly the cross-worker spread the cluster aggregation has to undo.
# The local->local UDP heartbeat (192.168.1.53 <-> .54) goes to BOTH workers so
# both advance packet time. An optional extra BPF is ANDed onto both halves.
set -e
IN=$1; EXTRA=${2:+and ( $2 )}
LOCAL=192.168.0.0/16
HB="(host 192.168.1.53 and host 192.168.1.54)"
inb="(dst net $LOCAL and not src net $LOCAL)"
outb="(src net $LOCAL and not dst net $LOCAL)"
tcpdump -r "$IN" -w w1.pcap "( $HB or ( $inb and ip[19] & 1 = 1 ) or ( $outb and ip[15] & 1 = 1 ) ) $EXTRA" 2>/dev/null
tcpdump -r "$IN" -w w2.pcap "( $HB or ( $inb and ip[19] & 1 = 0 ) or ( $outb and ip[15] & 1 = 0 ) ) $EXTRA" 2>/dev/null
