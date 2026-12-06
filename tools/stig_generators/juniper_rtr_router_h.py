"""Juniper Router RTR V3R2, part H: alternative-syntax / bypass probes found in self-review (no rules)."""
from gen_juniper_lib import D, Fx, S, seq
from juniper_rtr_common import decl

N = [None]
INTIF = "interfaces.interface.ge-0/1/0.unit.0.family.inet"


def _ins(fname, term, at=0, fam="inet"):
    return Fx(lambda c: [f for f in c["firewall"]["family"][fam]["filter"] if f["name"] == fname][0]["term"].insert(at, term))


ANY4 = {"name": "ANY", "from": {"source-address": [{"name": "0.0.0.0/0"}]}, "then": {"accept": N}}
ICMP1 = {"name": "ICMP1", "from": {"protocol": ["1"]}, "then": {"accept": N}}

RULES = {}

PROBES = [
    # a permit on source 0.0.0.0/0 matches everything: not a specific permit
    ("JUNI-RT-000130", _ins("PROTECT_RE", ANY4), "Open"),
    ("JUNI-RT-000240", _ins("EXT_IN", ANY4), "Open"),
    ("JUNI-RT-000240", _ins("EXT_IN6", {"name": "ANY6", "from": {"source-address": [{"name": "::/0"}]}, "then": {"accept": N}},
                            fam="inet6"), "Open"),
    ("JUNI-RT-000310", seq(D(f"{INTIF}.rpf-check"), _ins("INT_IN", ANY4)), "Open"),
    ("JUNI-RT-000240", _ins("EXT_IN", {"name": "EXCEPT", "from": {"source-address": [{"name": "0.0.0.0/0"},
                                                                                       {"name": "198.18.0.0/15", "except": N}]},
                                       "then": {"accept": N}}), "Not_a_Finding"),
    # protocol numbers: an ICMP permit written "protocol 1" ahead of the fragment / mask-request drops
    ("JUNI-RT-000140", _ins("PROTECT_RE", ICMP1), "Open"),
    ("JUNI-RT-000180", _ins("PROTECT_RE", ICMP1), "Open"),
    ("JUNI-RT-000460", _ins("EXT_IN", {"name": "TCP6", "from": {"protocol": ["6"]}, "then": {"accept": N}}), "Open"),
    # instance types other than vrf/vpls are VPN instances too (unknown types fail closed)
    ("JUNI-RT-000610", Fx(lambda c: c["routing-instances"]["instance"].append(
        {"name": "EVPN1", "instance-type": "mac-vrf", "interface": [{"name": "ge-0/8/0.0"}]})), "Open"),
    ("JUNI-RT-000610", Fx(lambda c: c["routing-instances"]["instance"].append({"name": "FBF", "instance-type": "forwarding"})),
     "Not_a_Finding"),
    # a declared external interface that is not configured
    ("JUNI-RT-000382", decl(external_interfaces=["ge-0/0/0.0", "ge-5/5/5.0"]), "Open"),
]
