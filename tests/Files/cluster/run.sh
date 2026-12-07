#!/bin/sh
# Start manager(+logger), proxy and two workers in the background.
#
#   ./run.sh <worker-1 pcap> <worker-2 pcap> [speedup]
#
# With a speedup, workers replay in pseudo-realtime (zeek --pseudo-realtime=N):
# pcap time then advances at N x wall clock, which keeps the relative timing of
# worker-side events and the (wall-clock) proxy/manager realistic -- e.g. a
# proxy decision gets back to the workers before the next pcap minute is
# replayed. Without it the workers drain the pcap in milliseconds.
# Pair with `btest-bg-wait <secs>` in the test.
W1=$1; W2=$2; SPEED=${3:+--pseudo-realtime=$3}
btest-bg-run manager  "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=manager  zeek $PACKAGE ../manager.zeek >out 2>&1"
btest-bg-run proxy    "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=proxy    zeek $PACKAGE ../node.zeek >out 2>&1"
btest-bg-run worker-1 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-1 zeek -C -r $W1 $SPEED $PACKAGE ../node.zeek >out 2>&1"
btest-bg-run worker-2 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-2 zeek -C -r $W2 $SPEED $PACKAGE ../node.zeek >out 2>&1"
