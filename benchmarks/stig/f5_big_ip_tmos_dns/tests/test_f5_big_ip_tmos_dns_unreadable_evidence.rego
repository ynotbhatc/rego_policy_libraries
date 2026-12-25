package stig.f5_big_ip_tmos_dns_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"bigip": {"dns": {"dnssec_keys": {"/Common/ksk_example": {"algorithm": "rsasha256", "key_type": "ksk", "signature_validity_period": 604800}, "/Common/zsk_example": {"algorithm": "rsasha256", "key_type": "zsk", "signature_validity_period": 604800}}, "dnssec_zones": {"example.com": {"key_signing_keys": ["/Common/ksk_example"], "zone_signing_keys": ["/Common/zsk_example"]}}, "listeners": {"/Common/dns_listener": {"profile": "/Common/dns_auth"}}, "nameservers": {"/Common/ns_secondary": {"tsig_key": "/Common/tsig_xfr"}}, "profiles": {"/Common/dns_auth": {"enable_cache": "no", "enable_dnssec": "yes", "use_local_bind": "no"}}, "zonerunner_zones": ["example.com"], "zones": {"example.com": {"server_tsig_key": "/Common/tsig_xfr", "transfer_clients": ["/Common/ns_secondary"]}}}, "dos": {"device_protection": {"dns": {"dynamic_signatures": "enabled", "vectors": {"tcp-syn-flood": {"state": "mitigate"}, "udp-flood": {"state": "mitigate"}}}}}, "ltm": {"virtual_servers": {"/Common/dns_listener_vs": {"ip_protocol": "udp", "port": 53}}}}, "collection_status": {"virtual_servers": "ok", "zonerunner_zones": "ok"}, "site": {"approved_zone_transfer_clients": ["/Common/ns_secondary"], "authoritative_listeners": ["/Common/dns_listener"], "custom_root_hints": true, "roles": {"authoritative_dns": true, "dns_recursion": true}, "zone_transfer_from_non_bigip": true}}

_core_cases := [
	{"at": "bigip.dns.dnssec_zones[].key_signing_keys[]", "damage": "blank", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "add", "path": "/bigip/dns/dnssec_zones/example.com/key_signing_keys/-", "value": ""}]},
	{"at": "bigip.dns.dnssec_zones[].key_signing_keys[]", "damage": "blank rows", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "replace", "path": "/bigip/dns/dnssec_zones/example.com/key_signing_keys/0", "value": ""}]},
	{"at": "bigip.dns.dnssec_zones[].key_signing_keys[]", "damage": "empty object", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "add", "path": "/bigip/dns/dnssec_zones/example.com/key_signing_keys/-", "value": {}}]},
	{"at": "bigip.dns.dnssec_zones[].key_signing_keys[]", "damage": "in a list", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "replace", "path": "/bigip/dns/dnssec_zones/example.com/key_signing_keys/0", "value": ["/Common/ksk_example"]}]},
	{"at": "bigip.dns.dnssec_zones[].key_signing_keys[]", "damage": "null", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "add", "path": "/bigip/dns/dnssec_zones/example.com/key_signing_keys/-", "value": null}]},
	{"at": "bigip.dns.dnssec_zones[].key_signing_keys[]", "damage": "number", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "add", "path": "/bigip/dns/dnssec_zones/example.com/key_signing_keys/-", "value": 7}]},
	{"at": "bigip.dns.dnssec_zones[].key_signing_keys[]", "damage": "object", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "add", "path": "/bigip/dns/dnssec_zones/example.com/key_signing_keys/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "bigip.dns.dnssec_zones[].zone_signing_keys[]", "damage": "blank", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "add", "path": "/bigip/dns/dnssec_zones/example.com/zone_signing_keys/-", "value": ""}]},
	{"at": "bigip.dns.dnssec_zones[].zone_signing_keys[]", "damage": "blank rows", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "replace", "path": "/bigip/dns/dnssec_zones/example.com/zone_signing_keys/0", "value": ""}]},
	{"at": "bigip.dns.dnssec_zones[].zone_signing_keys[]", "damage": "empty object", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "add", "path": "/bigip/dns/dnssec_zones/example.com/zone_signing_keys/-", "value": {}}]},
	{"at": "bigip.dns.dnssec_zones[].zone_signing_keys[]", "damage": "in a list", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "replace", "path": "/bigip/dns/dnssec_zones/example.com/zone_signing_keys/0", "value": ["/Common/zsk_example"]}]},
	{"at": "bigip.dns.dnssec_zones[].zone_signing_keys[]", "damage": "null", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "add", "path": "/bigip/dns/dnssec_zones/example.com/zone_signing_keys/-", "value": null}]},
	{"at": "bigip.dns.dnssec_zones[].zone_signing_keys[]", "damage": "number", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "add", "path": "/bigip/dns/dnssec_zones/example.com/zone_signing_keys/-", "value": 7}]},
	{"at": "bigip.dns.dnssec_zones[].zone_signing_keys[]", "damage": "object", "rule": "F5BI-DN-300013", "finding": "finding_r_f5bi_dn_300013", "patch": [{"op": "add", "path": "/bigip/dns/dnssec_zones/example.com/zone_signing_keys/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "bigip.dns.listeners[]", "damage": "blank", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "add", "path": "/bigip/dns/listeners/zz_unreadable", "value": ""}]},
	{"at": "bigip.dns.listeners[]", "damage": "empty object", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "add", "path": "/bigip/dns/listeners/zz_unreadable", "value": {}}]},
	{"at": "bigip.dns.listeners[]", "damage": "null", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "add", "path": "/bigip/dns/listeners/zz_unreadable", "value": null}]},
	{"at": "bigip.dns.listeners[]", "damage": "number", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "add", "path": "/bigip/dns/listeners/zz_unreadable", "value": 7}]},
	{"at": "bigip.dns.listeners[]", "damage": "text", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "add", "path": "/bigip/dns/listeners/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.dns.profiles[]", "damage": "blank", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "add", "path": "/bigip/dns/profiles/zz_unreadable", "value": ""}]},
	{"at": "bigip.dns.profiles[]", "damage": "empty object", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "add", "path": "/bigip/dns/profiles/zz_unreadable", "value": {}}]},
	{"at": "bigip.dns.profiles[]", "damage": "null", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "add", "path": "/bigip/dns/profiles/zz_unreadable", "value": null}]},
	{"at": "bigip.dns.profiles[]", "damage": "number", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "add", "path": "/bigip/dns/profiles/zz_unreadable", "value": 7}]},
	{"at": "bigip.dns.profiles[]", "damage": "text", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "add", "path": "/bigip/dns/profiles/zz_unreadable", "value": "unreadable"}]},
	{"at": "bigip.dns.root_hints_ns", "damage": "as an object", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": {"0": "a.root.example.com"}}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.root_hints_ns", "damage": "null", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": null}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.root_hints_ns", "damage": "number", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": 7}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.root_hints_ns", "damage": "text", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": "unreadable"}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.root_hints_ns[]", "damage": "blank", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": ["a.root.example.com", ""]}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.root_hints_ns[]", "damage": "empty object", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": ["a.root.example.com", {}]}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.root_hints_ns[]", "damage": "in a list", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": [["a.root.example.com"]]}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.root_hints_ns[]", "damage": "in an object", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": [{"name": "a.root.example.com"}]}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.root_hints_ns[]", "damage": "null", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": ["a.root.example.com", null]}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.root_hints_ns[]", "damage": "number", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": ["a.root.example.com", 7]}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.root_hints_ns[]", "damage": "object", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/root_hints_ns", "value": ["a.root.example.com", {"name": "zz_unreadable"}]}, {"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": "."}, {"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": "example.com"}, {"op": "replace", "path": "/site/custom_root_hints", "value": false}]},
	{"at": "bigip.dns.zonerunner_zones[]", "damage": "blank", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": ""}]},
	{"at": "bigip.dns.zonerunner_zones[]", "damage": "empty object", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": {}}]},
	{"at": "bigip.dns.zonerunner_zones[]", "damage": "in a list", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "replace", "path": "/bigip/dns/zonerunner_zones/0", "value": ["example.com"]}]},
	{"at": "bigip.dns.zonerunner_zones[]", "damage": "null", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": null}]},
	{"at": "bigip.dns.zonerunner_zones[]", "damage": "number", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": 7}]},
	{"at": "bigip.dns.zonerunner_zones[]", "damage": "object", "rule": "F5BI-DN-300015", "finding": "finding_r_f5bi_dn_300015", "patch": [{"op": "add", "path": "/bigip/dns/zonerunner_zones/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "site.approved_zone_transfer_clients", "damage": "as an object", "rule": "F5BI-DN-300014", "finding": "finding_r_f5bi_dn_300014", "patch": [{"op": "replace", "path": "/site/approved_zone_transfer_clients", "value": {"0": "/Common/ns_secondary"}}]},
	{"at": "site.approved_zone_transfer_clients[]", "damage": "blank", "rule": "F5BI-DN-300014", "finding": "finding_r_f5bi_dn_300014", "patch": [{"op": "add", "path": "/site/approved_zone_transfer_clients/-", "value": ""}]},
	{"at": "site.approved_zone_transfer_clients[]", "damage": "empty object", "rule": "F5BI-DN-300014", "finding": "finding_r_f5bi_dn_300014", "patch": [{"op": "add", "path": "/site/approved_zone_transfer_clients/-", "value": {}}]},
	{"at": "site.approved_zone_transfer_clients[]", "damage": "null", "rule": "F5BI-DN-300014", "finding": "finding_r_f5bi_dn_300014", "patch": [{"op": "add", "path": "/site/approved_zone_transfer_clients/-", "value": null}]},
	{"at": "site.approved_zone_transfer_clients[]", "damage": "number", "rule": "F5BI-DN-300014", "finding": "finding_r_f5bi_dn_300014", "patch": [{"op": "add", "path": "/site/approved_zone_transfer_clients/-", "value": 7}]},
	{"at": "site.approved_zone_transfer_clients[]", "damage": "object", "rule": "F5BI-DN-300014", "finding": "finding_r_f5bi_dn_300014", "patch": [{"op": "add", "path": "/site/approved_zone_transfer_clients/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "site.authoritative_listeners[]", "damage": "in a list", "rule": "F5BI-DN-300011", "finding": "finding_r_f5bi_dn_300011", "patch": [{"op": "replace", "path": "/site/authoritative_listeners/0", "value": ["/Common/dns_listener"]}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.f5_big_ip_tmos_dns.core._judged(data.stig.f5_big_ip_tmos_dns.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		f := data.stig.f5_big_ip_tmos_dns.core._judged(data.stig.f5_big_ip_tmos_dns.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_3 if {
	every c in array.slice(_core_cases, 30, 45) {
		f := data.stig.f5_big_ip_tmos_dns.core._judged(data.stig.f5_big_ip_tmos_dns.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_4 if {
	every c in array.slice(_core_cases, 45, 60) {
		f := data.stig.f5_big_ip_tmos_dns.core._judged(data.stig.f5_big_ip_tmos_dns.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
