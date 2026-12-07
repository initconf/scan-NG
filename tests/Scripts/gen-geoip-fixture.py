#!/usr/bin/env python3
"""Build tests/Files/GeoIP/test-city.mmdb: an invented GeoIP database for the tests.

Why: scan-NG's decisions depend on GeoIP, not only its log text. KnockKnock
raises its threshold when the scanner is within COMMUTE_DISTANCE of the target,
so the GeoIP database of the test host must not decide which notices fire. The
tests load this file instead (Files/testing-config.zeek sets mmdb_dir).

Nothing in it comes from a real GeoIP database. The synthetic traces use
private addresses only (Scripts/gen-synthetic-traces.py): the site is
192.168.0.0/16 and every scanner lives in its own 10.N.x.0/24. This script
gives each of those networks a place:

  the site    a point in the middle of the United States
  NEAR        39 miles north of the site (inside COMMUTE_DISTANCE)
  FAR         a capital city more than 1000 miles away

Usage:  python3 gen-geoip-fixture.py <out.mmdb>     (needs: pip install mmdb-writer netaddr)
"""
import sys

from mmdb_writer import MMDBWriter
from netaddr import IPSet

PLACES = {          # country, region, city, latitude, longitude
    "SITE": ("US", "KS", "Site", 39.8300, -98.5800),
    "NEAR": ("US", "KS", "Near", 40.3945, -98.5800),
    "US": ("US", "NY", "New York", 40.7100, -74.0100),
    "GB": ("GB", "ENG", "London", 51.5100, -0.1300),
    "FR": ("FR", "IDF", "Paris", 48.8600, 2.3500),
    "RU": ("RU", "MOW", "Moscow", 55.7600, 37.6200),
    "CN": ("CN", "BJ", "Beijing", 39.9000, 116.4000),
    "KR": ("KR", "11", "Seoul", 37.5700, 126.9800),
    "IN": ("IN", "DL", "Delhi", 28.6100, 77.2100),
    "SG": ("SG", "01", "Singapore", 1.3500, 103.8200),
}

NETWORKS = {
    "192.168.0.0/16": "SITE",
    "10.1.135.0/24": "RU", "10.2.36.0/24": "GB", "10.3.135.0/24": "US",
    "10.4.128.0/24": "CN", "10.5.186.0/24": "US", "10.6.32.0/24": "FR",
    "10.7.199.0/24": "IN", "10.8.107.0/24": "SG", "10.9.40.0/24": "US",
    "10.9.69.0/24": "NEAR", "10.9.89.0/24": "GB", "10.9.163.0/24": "US",
    "10.10.32.0/24": "US", "10.10.233.0/24": "US", "10.11.197.0/24": "US",
    "10.11.220.0/24": "US", "10.12.1.0/24": "US", "10.12.59.0/24": "US",
    "10.13.76.0/24": "GB", "10.14.102.0/24": "CN", "10.15.151.0/24": "GB",
    "10.16.125.0/24": "GB", "10.17.111.0/24": "FR", "10.18.51.0/24": "KR",
    "10.19.220.0/24": "KR", "10.20.254.0/24": "CN",
}


def record(place):
    cc, region, city, lat, lon = PLACES[place]
    return {"country": {"iso_code": cc},
            "subdivisions": [{"iso_code": region}],
            "city": {"names": {"en": city}},
            "location": {"latitude": lat, "longitude": lon}}


def main():
    out = sys.argv[1]
    w = MMDBWriter(ip_version=4, database_type="GeoLite2-City",
                   description={"en": "scan-NG test fixture: invented locations for private addresses"})
    for net, place in NETWORKS.items():
        w.insert_network(IPSet([net]), record(place))
    w.to_db_file(out)
    print(out, len(NETWORKS), "networks")


if __name__ == "__main__":
    main()
