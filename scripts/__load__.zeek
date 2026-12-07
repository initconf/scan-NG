##! scan-NG: scan and scanner detection for Zeek.
##!
##! This loads the detection suite. It contains no site-specific
##! configuration: before use, tell Zeek which address space is yours,
##!
##!     redef Site::local_nets += { 192.0.2.0/24, [2001:db8::]/32 };
##!
##! in your local.zeek. scripts/site-policy.zeek.example lists the whitelist,
##! tolerated-service and never-drop settings most sites end up needing.
##!
##! scan-NG detects and logs; it never blocks. For active response load
##! scripts/scan-policy-drop.zeek as well.

#redef exit_only_after_terminate=T ;

redef global_hash_seed = "bloomhash";
#redef Log::print_to_log = Log::REDIRECT_STDOUT;

# What the package needs from Zeek's base scripts (so that it also loads
# with zeek -b).
@load base/frameworks/notice
@load base/frameworks/cluster
@load base/frameworks/input
@load base/frameworks/config
@load base/frameworks/reporter
@load base/frameworks/netcontrol
@load base/protocols/conn
@load base/protocols/http
@load base/utils/site
@load base/utils/geoip-distance

# Defines Notice::ACTION_DROP so that the optional drop policy can refer to it.
# Loading it does not itself drop anything.
@load policy/frameworks/notice/actions/drop

@load ./debug
@load ./site-subnets
@load ./host-profiling
@load ./port-flux-density

@load ./stats

@load ./scan-base
@load ./expire-known-scanners.zeek
@load ./ss.zeek
@load ./conn-history

#@load ./scan-inputs
@load ./skip-services
@load ./blocked-nets.zeek
@load ./hotsubnets.zeek
@load ./scan-spikes

@load ./identify-web-spiders

@load ./check-knock
@load ./check-knocksubnet.zeek
@load ./check-backscatter
@load ./check-addressscan
@load ./check-lowporttroll
# PortScan heuristics removed; see docs/DETECTORS.md.
@load ./trw
@load ./check-landmine

@load ./check-scan-impl
@load ./check-scan
@load ./scan-config
# Interests/Conflict detection extracted to the standalone `interests-ng` package
# (redesigned to count distinct external sources per host:service, not per /24).

#@load ./netcontrol-scan-rules
#@load ./check-port-knock

# Site settings, when present (not part of public releases). The tests set
# SCAN_NG_SKIP_SITE so that their results do not depend on this file.
@if ( file_size(fmt("%s/site.zeek", @DIR)) >= 0 && getenv("SCAN_NG_SKIP_SITE") == "" )
@load ./site.zeek
@endif
