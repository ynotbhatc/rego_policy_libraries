# SLSA v1.2 (build track) mapped onto the supply-chain substrate.
#
# SLSA v1.2 (2025-11-24) keeps the v1.0 Build track unchanged: the same three
# levels and the same requirements (provenance exists / authentic /
# unforgeable, hosted, isolated). v1.1 and v1.2 only reworded them and added a
# RECOMMENDED (not required) signing method that eases key-compromise
# detection, such as transparency logs or time stamping. v1.2 adds a separate
# Source track (L1-L4), which this overlay does not map.
#
# The point of this file is the mapping, not new logic: SLSA's build-track
# levels are expressed entirely in terms of substrate rules the baseline and
# other frameworks also use. `reuses_substrate` names the shared rules — the
# overlap that makes the collapse visible.
#
#   L1  Provenance exists                 -> provenance present
#   L2  Signed by a hosted build platform -> substrate.provenance_ok + signing_ok
#   L3  Hardened, isolated builds         -> + substrate.build_hardening_ok

# This package is the overlay only. The governance gate in enforcement/supply_chain/slsa_governance.rego used to
# share `package supply_chain.slsa`; it is `package supply_chain.slsa_governance` now. The two read different fact
# names (substrate contract here, governance contract there), and
# enforcement/supply_chain/tests/test_slsa_bool_facts.rego requires them to report the same build level for a
# document that carries both contracts' facts.

# METADATA
# title: "SLSA v1.2 (build track) mapped onto the supply-chain substrate"
# custom:
#   class: security
#   framework: supply_chain_slsa
#   source: openssf
#   domains: [supply-chain, cicd]
#   coverage:
#     checks: 0
#     cited: 0
#     density: overlay
#     basis: role
#     tested: true
#     entrypoint: report
#     guard: n/a
#     as_of: v2.4.2
package supply_chain.slsa

import rego.v1

import data.supply_chain.substrate

build_l1 if input.provenance.present == true

build_l2 if {
	substrate.provenance_ok
	substrate.signing_ok
}

build_l3 if {
	build_l2
	substrate.build_hardening_ok
}

level := 3 if build_l3

else := 2 if build_l2

else := 1 if build_l1

else := 0

reuses_substrate := ["provenance", "signing", "build_hardening"]

report := {
	"framework": "SLSA v1.2 (build track)",
	"build_level": level,
	"reuses_substrate": reuses_substrate,
}
