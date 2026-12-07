#!/usr/bin/env python3
"""Generate scan-ng's synthetic ground-truth traces into tests/Traces/synth-*.pcap.

Real captures show *that* the package detects something; these synthetic traces
pin down *exactly* what it must report, because every count, timestamp and
scanner is chosen here. Each trace's ground truth is documented below and is
asserted by the matching btest (see the test's @TEST-DOC).

All external sources come from the committed GeoIP fixture (Files/GeoIP), so
their distance to the targets is known: FAR sources are > 1000 mi away (normal
KnockKnock threshold); NEAR is 39 mi away (inside COMMUTE_DISTANCE, so the HIGH
threshold always applies). Targets are in 192.168.0.0/16 (Site::local_nets).
Every source sits in its own /24 so HotSubnet never fires unless a trace wants
it to.

Time is advanced with a local->local UDP heartbeat (ignored by scan-ng, which
only looks at external originators) so that Zeek's timer-driven state -- table
expiry, worker_stats flushes, scan_summary reporting -- actually runs under
`zeek -r`, where timers only fire as packet time advances.

Usage:  python3 gen-synthetic-traces.py <outdir>      (needs scapy)
Regenerate the GeoIP fixture afterwards if you add new addresses.
"""
import os
import sys

from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap

T0 = 1700000000.0

FAR = [  # distinct /24s, all > 1000 mi from the targets (fixture-verified)
    "10.7.199.81", "10.8.107.73", "10.9.163.58", "10.9.40.92",
    "10.9.89.175", "10.10.233.142", "10.10.32.101", "10.11.197.82",
    "10.11.220.39", "10.12.1.222", "10.12.59.89", "10.13.76.71",
    "10.14.102.254", "10.15.151.126", "10.16.125.10", "10.17.111.242",
    "10.18.51.121", "10.19.220.133", "10.20.254.215", "10.2.36.85",
    "10.3.135.150", "10.1.135.58", "10.4.128.158", "10.5.186.38",
    "10.6.32.175",
]
NEAR = "10.9.69.213"  # 39 mi from the targets (see gen-geoip-fixture.py)

MAC_A = "00:00:00:00:00:01"
MAC_B = "00:00:00:00:00:02"


class Trace:
    def __init__(self):
        self.pkts = []
        self.sport = 40000

    def _pkt(self, t, src, dst, l4):
        p = Ether(src=MAC_A, dst=MAC_B) / IP(src=src, dst=dst, ttl=64) / l4
        p.time = t
        self.pkts.append(p)

    def next_sport(self):
        self.sport += 1
        if self.sport > 65000:
            self.sport = 40001
        return self.sport

    def knock(self, t, src, dst, dport, reply="rst"):
        """One scan probe. reply: 'rst' (closed port on a live host -> REJ),
        'none' (no answer -> S0)."""
        sp = self.next_sport()
        self._pkt(t, src, dst, TCP(sport=sp, dport=dport, flags="S", seq=1000))
        if reply == "rst":
            self._pkt(t + 0.01, dst, src,
                      TCP(sport=dport, dport=sp, flags="RA", seq=0, ack=1001))

    def session(self, t, client, server, dport, nbytes=200, req=None, resp=None):
        """A complete, successful TCP session with data both ways (SF).
        req/resp: optional application payloads (default: filler bytes)."""
        sp = self.next_sport()
        c, s = 5000, 9000
        q = req if req is not None else b"q" * 20
        r = resp if resp is not None else b"r" * nbytes
        nq, nr = len(q), len(r)
        P = self._pkt
        P(t, client, server, TCP(sport=sp, dport=dport, flags="S", seq=c))
        P(t + .01, server, client, TCP(sport=dport, dport=sp, flags="SA", seq=s, ack=c + 1))
        P(t + .02, client, server, TCP(sport=sp, dport=dport, flags="A", seq=c + 1, ack=s + 1))
        P(t + .03, client, server, TCP(sport=sp, dport=dport, flags="PA", seq=c + 1, ack=s + 1) / Raw(q))
        P(t + .04, server, client, TCP(sport=dport, dport=sp, flags="PA", seq=s + 1, ack=c + 1 + nq) / Raw(r))
        P(t + .05, client, server, TCP(sport=sp, dport=dport, flags="FA", seq=c + 1 + nq, ack=s + 1 + nr))
        P(t + .06, server, client, TCP(sport=dport, dport=sp, flags="FA", seq=s + 1 + nr, ack=c + 2 + nq))
        P(t + .07, client, server, TCP(sport=sp, dport=dport, flags="A", seq=c + 2 + nq, ack=s + 2 + nr))

    def backscatter(self, t, victim, dst, sport, dport):
        """A reflection from a DoS victim: an unsolicited RST from its service
        port to one of our addresses (the spoofed source of the attack)."""
        self._pkt(t, victim, dst, TCP(sport=sport, dport=dport, flags="R", seq=7))

    def heartbeat(self, t_from, t_to, step):
        """Local->local UDP to advance packet time (scan-ng ignores local origins)."""
        t = t_from
        while t <= t_to:
            self._pkt(t, "192.168.1.53", "192.168.1.54", UDP(sport=5353, dport=5353) / Raw(b"hb"))
            t += step

    def write(self, path):
        self.pkts.sort(key=lambda p: float(p.time))
        wrpcap(path, self.pkts)
        return len(self.pkts)


def summary():
    """synth-summary: scan_summary accuracy.

    A = 10.14.102.254 (CN): 30 probes to 192.168.200.1-30 port 2323, one every
        2 s from T0; targets answer RST (REJ).
        Truth: start_ts=T0, end_ts=T0+58, total_conn=30, total_hosts_scanned=30.
    B = 10.2.36.85 (GB): 15 probes to 192.168.201.1-15 port 5555, one every
        3 s from T0+100; no answer (S0).
        Truth: start_ts=T0+100, end_ts=T0+142, total_conn=15, total_hosts=15.
    Each is alone on its port (flux density <= 2 -> HIGH threshold), so each is
    detected by KnockKnockScan on its 12th distinct host.
    Heartbeat to T0+2h so the 10-min worker flush and the 60-min summary
    UPDATE both happen.
    """
    tr = Trace()
    for i in range(30):
        tr.knock(T0 + 2 * i, "10.14.102.254", f"192.168.200.{i + 1}", 2323, "rst")
    for i in range(15):
        tr.knock(T0 + 100 + 3 * i, "10.2.36.85", f"192.168.201.{i + 1}", 5555, "none")
    tr.heartbeat(T0, T0 + 7300, 20)
    return tr


def spike():
    """synth-spike: Scan::Spike counting and window reset.

    Every scanner probes 13 distinct hosts on 2323/tcp (always enough to be
    detected) with RST replies; scanners run one after another so detection
    order == list order.
      phase 1a  T0        : FAR[0..8]   ( 9 scanners -> no spike yet)
      phase 1b  T0 + 9 h  : FAR[9..11]  (10th scanner FAR[9] -> Spike n=10)
      phase 2   T0 + 11 h : FAR[12..21] (port_spikes window, created at T0,
                                         expired at T0+10h; 10 new scanners ->
                                         Spike n=10 again, src=FAR[21])
    Truth: exactly two Spike notices, both 2323/tcp n=10, src FAR[9] then
    FAR[21]. No n=20 (the windows never hold 20).
    """
    tr = Trace()

    def run(start, scanners):
        t = start
        for s_i, src in enumerate(scanners):
            idx = FAR.index(src)
            for h in range(13):
                tr.knock(t + h * 0.5, src, f"192.168.{100 + idx}.{h + 1}", 2323, "rst")
            t += 30
    run(T0, FAR[0:9])
    run(T0 + 9 * 3600, FAR[9:12])
    run(T0 + 11 * 3600, FAR[12:22])
    tr.heartbeat(T0, T0 + 11 * 3600 + 1800, 30)
    return tr


def boundary():
    """synth-boundary: KnockKnock threshold boundaries.

    Ports 7001/7002 are each probed by a single far scanner (flux <= 2 -> HIGH=12):
      FAR[0] -> 11 hosts on 7001 : NOT detected (one below HIGH)
      FAR[1] -> 12 hosts on 7002 : detected, "scanned a total of 12 hosts"
    Port 7010 is first warmed up by FAR[2..7] (6 scanners x 12 hosts, all
    detected) so its flux density exceeds 5 and the LOW threshold (3) applies:
      FAR[8] ->  3 hosts : detected, "scanned a total of 3 hosts"
      FAR[9] ->  2 hosts : NOT detected (one below LOW)
      NEAR   -> 11 hosts : NOT detected (within COMMUTE_DISTANCE -> HIGH=12)
    """
    tr = Trace()
    t = T0
    for h in range(11):
        tr.knock(t + h, FAR[0], f"192.168.170.{h + 1}", 7001)
    for h in range(12):
        tr.knock(t + 20 + h, FAR[1], f"192.168.171.{h + 1}", 7002)
    t = T0 + 100
    for w in range(2, 8):
        for h in range(12):
            tr.knock(t + h * 0.5, FAR[w], f"192.168.{170 + w}.{h + 1}", 7010)
        t += 20
    for h in range(3):
        tr.knock(t + h, FAR[8], f"192.168.180.{h + 1}", 7010)
    t += 20
    for h in range(2):
        tr.knock(t + h, FAR[9], f"192.168.181.{h + 1}", 7010)
    t += 20
    for h in range(11):
        tr.knock(t + h, NEAR, f"192.168.182.{h + 1}", 7010)
    tr.heartbeat(T0, t + 1200, 20)
    return tr


def benign():
    """synth-benign: traffic that must produce NO scan notices.

      FAR[19] completes SF sessions with 20 local servers on 443/tcp
              (many hosts, but every connection succeeds).
      FAR[24] makes 40 SF sessions to one local server on 22/tcp.
      192.168.5.5 (local) probes 30 external hosts on 23/tcp
              (outbound -- not an inbound scanner).
    host_open_ports.log truth: exactly 21 rows -- 192.168.220.1-20 443/tcp and
    192.168.221.1 22/tcp, each once (the 40 repeat sessions are deduplicated;
    the outbound probes never establish).
    """
    tr = Trace()
    for i in range(20):
        tr.session(T0 + i * 2, FAR[19], f"192.168.220.{i + 1}", 443)
    for i in range(40):
        tr.session(T0 + 100 + i * 3, FAR[24], "192.168.221.1", 22)
    for i in range(30):
        tr.knock(T0 + 300 + i, "192.168.5.5", f"203.0.113.{i + 1}", 23, "none")
    tr.heartbeat(T0, T0 + 900, 20)
    return tr


def profiled():
    """synth-profiled: host-profiling suppresses probes to real services.

    FAR[24] first completes an SF session with 192.168.230.1:9443, so scan-ng
    learns that host really serves 9443/tcp (Site::host_profiles). Port 9443
    (deliberately NOT in the site's knock_high/medium_threshold_ports -- 8443
    is, which would pin it to HIGH=12) is
    then warmed up by FAR[2..7] (6 scanners x 12 hosts in 192.168.17x.0/24) so
    its flux density exceeds 5 and the LOW threshold (3 hosts) applies -- small
    enough that counting is exact.
      FAR[8] probes 192.168.230.1, .2, .3 : one of the three is the known
             server, so only 2 closed doors count -> NOT detected.
      FAR[9] probes 192.168.231.1, .2, .3 : 3 closed doors -> detected (control).
    """
    tr = Trace()
    tr.session(T0, FAR[24], "192.168.230.1", 9443)
    t = T0 + 60
    for w in range(2, 8):
        for h in range(12):
            tr.knock(t + h * 0.5, FAR[w], f"192.168.{170 + w}.{h + 1}", 9443)
        t += 20
    for h in range(3):
        tr.knock(t + h, FAR[8], f"192.168.230.{h + 1}", 9443)
    t += 20
    for h in range(3):
        tr.knock(t + h, FAR[9], f"192.168.231.{h + 1}", 9443)
    tr.heartbeat(T0, t + 1200, 20)
    return tr


def _backscatter(victim_port):
    tr = Trace()
    for h in range(12):
        tr.backscatter(T0 + h, FAR[15], f"192.168.240.{h + 1}", victim_port, 30000 + h * 7)
    tr.heartbeat(T0, T0 + 1200, 20)
    return tr


def backscatter():
    """synth-backscatter: a DoS victim's reflections must be classified as
    Backscatter and NOT registered as a scanner.

    Victim FAR[15] sends unsolicited RSTs from its game-server port 27015/tcp to
    12 distinct local addresses, each to a different high port (so KnockKnock,
    which keys on destination port, never accumulates). Truth: one
    Scan::Backscatter for FAR[15] on 27015/tcp; no KnockKnock / AddressScan /
    HotSubnet / Spike, no scan_summary row, victim not in known_scanners.
    """
    return _backscatter(27015)


def backscatter_web():
    """synth-backscatter-web: the same reflections, but from the victim's web
    server port 80/tcp -- the most common real-world backscatter. Zeek treats
    80/tcp as a likely server port and flips these connections (history ^r), so
    the local host becomes the originator. Truth is unchanged: one
    Scan::Backscatter for FAR[15] on 80/tcp.
    """
    return _backscatter(80)


def hotsubnet():
    """synth-hotsubnet: HotSubnet + SubnetKnock ("guilt by subnet").

    Ten scanners from one /24 (198.51.100.0/24 is not used -- we need
    geolocatable sources, so 10.16.125.11-20, GB) each probe 12 hosts on
    2323/tcp and are detected by KnockKnock; the 10th makes the /24 hot.
    Then 10.16.125.99, never seen before, sends ONE probe -> SubnetKnock.
    Truth: 10 KnockKnockScan, 1 HotSubnet (10.16.125.0/24, 10 scanners),
    1 SubnetKnock for 10.16.125.99.
    """
    tr = Trace()
    t = T0
    for k in range(10):
        src = f"10.16.125.{11 + k}"
        for h in range(12):
            tr.knock(t + h * 0.5, src, f"192.168.{150 + k}.{h + 1}", 2323)
        t += 20
    tr.knock(t + 30, "10.16.125.99", "192.168.160.1", 3389)
    tr.heartbeat(T0, t + 1200, 20)
    return tr


def lowport():
    """synth-lowport: LowPortTrolling boundaries (priv_scan_trigger = 5 distinct
    privileged ports, troll_skip_service excluded -- the package's list plus
    the site's 110/143/587/636/993), each against ONE host with RST replies:
      FAR[11] -> 23,111,135,139,445                 : 5 counted -> LowPortTrolling at 445
      FAR[12] -> 23,111,135,139                     : 4 counted -> no
      FAR[13] -> 21,22,25,80,443,110,143,23,111,135 : 7 skip-listed + 3 counted -> no
      FAR[14] -> 1024,2000,3000,4000,5000,6000      : none privileged -> no
    """
    tr = Trace()
    plan = [
        (FAR[11], "192.168.190.1", [23, 111, 135, 139, 445]),
        (FAR[12], "192.168.190.2", [23, 111, 135, 139]),
        (FAR[13], "192.168.190.3", [21, 22, 25, 80, 443, 110, 143, 23, 111, 135]),
        (FAR[14], "192.168.190.4", [1024, 2000, 3000, 4000, 5000, 6000]),
    ]
    t = T0
    for src, dst, ports in plan:
        for i, p in enumerate(ports):
            tr.knock(t + i, src, dst, p)
        t += 30
    tr.heartbeat(T0, t + 600, 20)
    return tr


HTTP_OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok"


def webspider():
    """synth-webspider: well-behaved crawlers are whitelisted.

      FAR[20] fetches /robots.txt from 192.168.250.1:80, then probes 13 hosts
              on 2323/tcp -> one WebCrawler notice, NOT a scanner.
      FAR[22] fetches / with a "Googlebot" User-Agent, then probes 13 hosts on
              2323/tcp -> one WebCrawler notice, NOT a scanner.
      FAR[21] probes 13 hosts on 2323/tcp with no crawling -> KnockKnockScan
              (control).
    """
    tr = Trace()
    tr.session(T0, FAR[20], "192.168.250.1", 80,
               req=b"GET /robots.txt HTTP/1.1\r\nHost: www.example.org\r\nUser-Agent: curl/8\r\n\r\n",
               resp=HTTP_OK)
    tr.session(T0 + 5, FAR[22], "192.168.250.1", 80,
               req=b"GET / HTTP/1.1\r\nHost: www.example.org\r\nUser-Agent: Mozilla/5.0 (compatible; Googlebot/2.1)\r\n\r\n",
               resp=HTTP_OK)
    for k, src in enumerate([FAR[20], FAR[22], FAR[21]]):
        for h in range(13):
            tr.knock(T0 + 60 + k * 30 + h, src, f"192.168.{251 + k}.{h + 1}", 2323)
    tr.heartbeat(T0, T0 + 900, 20)
    return tr


TRACES = {
    "synth-summary": summary,
    "synth-spike": spike,
    "synth-boundary": boundary,
    "synth-benign": benign,
    "synth-profiled": profiled,
    "synth-backscatter": backscatter,
    "synth-backscatter-web": backscatter_web,
    "synth-hotsubnet": hotsubnet,
    "synth-lowport": lowport,
    "synth-webspider": webspider,
}

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    only = sys.argv[2:] or list(TRACES)
    for name in only:
        n = TRACES[name]().write(os.path.join(out, name + ".pcap"))
        print(f"{name}.pcap: {n} packets")
