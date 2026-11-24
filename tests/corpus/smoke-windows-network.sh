#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"

"$mae_binary" windows-network "$windows7_image" --max-results 5000 --json | python3 -c '
import collections,json,sys
r=json.load(sys.stdin)
assert r["selected_layout"] == "Windows 6.1.7601 x64", r["selected_layout"]
assert r["status"] == "found", r["status"]
assert r["active_tcp_table_status"] == "not_applicable", r["active_tcp_table_status"]
assert r["active_socket_table_status"] == "not_applicable", r["active_socket_table_status"]
assert len(r["endpoints"]) == 95, len(r["endpoints"])
counts=collections.Counter(e["protocol"] for e in r["endpoints"])
assert counts == {"TCPv4":59,"TCPv6":8,"UDPv4":19,"UDPv6":9}, counts
assert not r["truncated"]
assert any(e["object_physical_address"] == 0x53f2010 and e["protocol"] == "TCPv4" and e["local_address"] == "127.0.0.1" and e["local_port"] == 49171 and e["foreign_address"] == "127.0.0.1" and e["foreign_port"] == 49170 and e["state"] == "ESTABLISHED" and e["pid"] == 2968 and e["process_name"] == "firefox.exe" for e in r["endpoints"])
assert any(e["pool_tag"] == "UdpA" and e["protocol"] == "UDPv4" and e["local_port"] == 5353 and e["pid"] == 2124 and e["process_name"] == "chrome.exe" for e in r["endpoints"])
print("Windows 7 network smoke passed: {} endpoints ({})".format(len(r["endpoints"]), ", ".join(f"{n} {p}" for p,n in sorted(counts.items()))))
'

"$mae_binary" analyze "$windows7_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
s=next(x for x in r["artifact_summaries"] if x["extractor"] == "windows_network")
assert s["status"] == "found", s
assert s["count"] == 95, s["count"]
assert s["partial_count"] == 0, s["partial_count"]
print("General Windows analysis includes all 95 network endpoints")
'

xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
"$mae_binary" windows-network "$xp_image" --max-results 5000 --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["selected_layout"] == "Windows XP SP3 x86", r["selected_layout"]
assert "XP PAE/non-PAE mode was selected by validating the KPCR self pointer" in r["completed_checks"], r
assert r["strategy"] == "windows_xp_x86_pool_tag_scan", r["strategy"]
assert r["status"] == "found", r["status"]
assert r["active_tcp_table_status"] == "found", (r["active_tcp_table_status"],r["active_tcp_table_detail"])
assert r["active_socket_table_status"] == "found", (r["active_socket_table_status"],r["active_socket_table_detail"])
assert len(r["endpoints"]) == 16, len(r["endpoints"])
by_offset={x["object_physical_address"]:x for x in r["endpoints"]}
expected={
  0x01fd7618:("TCPA","UDPv4","172.16.112.128",1900,"*",0,1220),
  0x01fdb780:("TCPA","UDPv4","0.0.0.0",500,"*",0,664),
  0x0203f460:("TCPA","UDPv4","172.16.112.128",138,"*",0,4),
  0x02076620:("TCPA","UDPv4","127.0.0.1",123,"*",0,1004),
  0x02087620:("TCPT","TCPv4","172.16.112.128",1038,"41.168.5.140",8080,1484),
  0x020c23b0:("TCPA","TCPv4","0.0.0.0",135,"*",0,908),
  0x02325610:("TCPA","TCPv4","127.0.0.1",1028,"*",0,788),
  0x02372c50:("TCPA","UDPv4","0.0.0.0",4500,"*",0,664),
  0x0239cc08:("TCPA","TCPv4","0.0.0.0",445,"*",0,4),
  0x023a8008:("TCPT","TCPv4","172.16.112.128",1037,"125.19.103.198",8080,1484),
  0x023f0630:("TCPA","UDPv4","172.16.112.128",123,"*",0,1004),
  0x023f0d00:("TCPA","UDPv4","0.0.0.0",445,"*",0,4),
  0x02440d08:("TCPA","TCPv4","0.0.0.0",1038,"*",0,1484),
  0x02476878:("TCPA","TCPv4","172.16.112.128",139,"*",0,4),
  0x02477460:("TCPA","UDPv4","172.16.112.128",137,"*",0,4),
  0x024cd2b0:("TCPA","UDPv4","127.0.0.1",1900,"*",0,1220),
}
assert set(by_offset) == set(expected), (by_offset.keys(),expected.keys())
assert by_offset[0x02087620]["active_table_member"] is True
assert by_offset[0x023a8008]["active_table_member"] is False
assert all(e["active_table_member"] is True for e in r["endpoints"] if e["pool_tag"] == "TCPA")
for offset, record in expected.items():
    e=by_offset[offset]
    actual=(e["pool_tag"],e["protocol"],e["local_address"],e["local_port"],e["foreign_address"],e["foreign_port"],e["pid"])
    assert actual == record, (hex(offset),actual,record)
assert all(x["state"] is None for x in r["endpoints"])
print("Windows XP legacy network smoke passed: connscan, sockscan, connections, and sockets membership match")
'

"$mae_binary" analyze "$xp_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
s=next(x for x in r["artifact_summaries"] if x["extractor"] == "windows_network")
assert s["status"] == "found", s
assert s["count"] == 16, s["count"]
assert s["partial_count"] == 0, s["partial_count"]
assert any("active_table_member=true" in example for example in s["examples"]), s["examples"]
assert any("active TCP control-block table was traversed" in check for check in r["completed_checks"]), r["completed_checks"]
assert any("active address-object table was traversed" in check for check in r["completed_checks"]), r["completed_checks"]
print("General XP analysis includes 2 legacy TCP connections and 14 local TCP/UDP sockets")
'
