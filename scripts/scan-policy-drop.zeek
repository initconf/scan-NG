##! Optional drop policy: adds Notice::ACTION_DROP to the scan notices of
##! external sources, unless the source is in Scan::never_drop_nets or the
##! port is in Scan::skip_services, and Notice::ACTION_EMAIL for local sources
##! that are not in Scan::scan_hosts. Not loaded by the package: load it from
##! local.zeek if you want it. Scan::enable_drop_policy switches it off again.

module Scan;

export {
	global Scan::skip_drop_for_blocked_ports: function(orig: addr, service: port): bool;
}

function Scan::skip_drop_for_blocked_ports(orig: addr, service: port): bool
{
	local outbound = Site::is_local_addr(orig);
	if ( service in Scan::skip_services
	    && ! outbound ) { #log_reporter(fmt("II - orig: %s, Service is %s", service, orig), 10); 
		return T;
	}

	return F;
}

hook Notice::policy(n: Notice::Info)
{
	if ( ! Scan::enable_drop_policy )
		return;

	if ( n$note == Scan::KnockKnockScan && n$src in blocked_nets ) {
		add n$actions[Notice::ACTION_DROP];
	} else if ( n$note == Scan::KnockKnockScan
	    && n$src !in Site::local_nets
	    && n$src !in Scan::never_drop_nets
	    && n$p !in Scan::skip_services ) {
		add n$actions[Notice::ACTION_DROP];
	} else if ( n$note == Scan::KnockKnockScan
	    && n$src in Site::local_nets
	    && n$src !in Scan::scan_hosts ) {
		add n$actions[Notice::ACTION_EMAIL];
	}

	if ( n$note == Scan::LandMine && n$src in blocked_nets ) {
		add n$actions[Notice::ACTION_DROP];
	} else if ( n$note == Scan::LandMine
	    && n$src !in Site::local_nets
	    && n$src !in Scan::never_drop_nets
	    && n$p !in Scan::skip_services ) {
		add n$actions[Notice::ACTION_DROP];
	} else if ( n$note == Scan::LandMine
	    && n$src in Site::local_nets
	    && n$src !in Scan::scan_hosts ) {
		add n$actions[Notice::ACTION_EMAIL];
	}

	if ( n$note == Scan::AddressScan && n$src in blocked_nets ) {
		add n$actions[Notice::ACTION_DROP];
	} else if ( n$note == Scan::AddressScan
	    && n$src !in Site::local_nets
	    && n$src !in Scan::never_drop_nets
	    && n$p !in Scan::skip_services ) {
		add n$actions[Notice::ACTION_DROP];
	} else if ( n$note == Scan::AddressScan
	    && n$src in Site::local_nets
	    && n$src !in Scan::scan_hosts ) {
		add n$actions[Notice::ACTION_EMAIL];
	}

	if ( n$note == Scan::ShutdownThresh && n$src in blocked_nets ) {
		add n$actions[Notice::ACTION_DROP];
	} else if ( n$note == Scan::ShutdownThresh
	    && n$src !in Site::local_nets
	    && n$src !in Scan::never_drop_nets
	    && n$p !in Scan::skip_services ) {
		add n$actions[Notice::ACTION_DROP];
	} else if ( n$note == Scan::ShutdownThresh
	    && n$src in Site::local_nets
	    && n$src !in Scan::scan_hosts ) {
		add n$actions[Notice::ACTION_EMAIL];
	}

	if ( n$note == Scan::LowPortTrolling && n$src in blocked_nets ) {
		add n$actions[Notice::ACTION_DROP];
	} else if ( n$note == Scan::LowPortTrolling
	    && n$src !in Site::local_nets
	    && n$src !in Scan::never_drop_nets
	    && n$p !in Scan::skip_services ) {
		add n$actions[Notice::ACTION_DROP];
	} else if ( n$note == Scan::LowPortTrolling
	    && n$src in Site::local_nets
	    && n$src !in Scan::scan_hosts ) {
		add n$actions[Notice::ACTION_EMAIL];
	}


	if ( n$note == Scan::SubnetKnock && n$src in blocked_nets ) {
                add n$actions[Notice::ACTION_DROP];
        } else if ( n$note == Scan::SubnetKnock
            && n$src !in Site::local_nets
            && n$src !in Scan::never_drop_nets
            && n$p !in Scan::skip_services ) {
                add n$actions[Notice::ACTION_DROP];
        } else if ( n$note == Scan::SubnetKnock
            && n$src in Site::local_nets
            && n$src !in Scan::scan_hosts ) {
                add n$actions[Notice::ACTION_EMAIL];
        }
}
