# Rego Policy Libraries — Makefile
# Requires: opa (CI tests 1.10.0 and 1.23.2), curl

OPA ?= opa

.PHONY: dev test test-module lint metadata check count mutation wasm wasm-classes wasm-all coverage check-no-data check-no-library-tests check-bad-input check-test-floor check-boolean-rule check-generated check-bundle check-coverage check-coverage-static check-per-file-load check-spine-releases schemas oscal crosswalk xccdf check-converters check-cis-verbatim check-standards standards-releases golden policy-documents policy-documents-docx load-security load-compliance load-ot help

help:
	@echo "Targets:"
	@echo "  make dev           Contributor setup: .venv with OPA and the script dependencies, then one module's tests (no sudo)"
	@echo "  make test          Run the full opa test suite (same as CI)"
	@echo "  make test-module MODULE=<dir>  Test one module directory with the packages it reads"
	@echo "  make lint          Check syntax of all .rego files"
	@echo "  make metadata      Verify every package carries a conforming METADATA block"
	@echo "  make check         lint + test + metadata"
	@echo "  make check-standards  Verify standards.yaml covers every framework key and matches the module text, the registry and docs/FRAMEWORKS.md (offline)"
	@echo "  make check-spine-releases  The STIG release the 800-53 spine was joined from is the release each module implements (offline)"
	@echo "  make standards-releases  Check upstream sources for releases newer than standards.yaml (network)"
	@echo "  make mutation MODULE=<dir> [ARGS=...]  Mutation-test one module directory (slow; not run in CI)"
	@echo "  make check-bad-input  Empty / null / string-typed input, string and null facts, and mutated fixtures never pass (known failures listed, accepted cases carry a reason)"
	@echo "  make check-boolean-rule  Yes/no helper copies match their templates; six named modules stay non-compliant on string facts"
	@echo "  make check-no-library-tests  No policy file defines a test_* rule (opa test would run it)"
	@echo "  make check-test-floor  A policy package that has tests keeps them (scripts/test_floor_baseline.txt; --update to rebaseline)"
	@echo "  make schemas       Regenerate the input schemas (schemas/input/<key>/schema.json); check-generated fails when stale"
	@echo "  make check-per-file-load  Upload every policy file one at a time into a throwaway OPA server, as the product does"
	@echo "  make golden        Stamp the shared blocks of golden/ and regenerate golden/index.json and its README table; check-generated fails when they are stale"
	@echo "  make policy-documents  Regenerate the traceability appendices, README table and index.json of policy_documents/; check-generated fails when they are stale"
	@echo "  make policy-documents-docx  Convert the reference policies to Word files in dist/policy_documents/ (needs pandoc; not committed)"
	@echo "  make load-security    Load benchmarks into opa-security (:8181)"
	@echo "  make load-compliance  Load frameworks into opa-compliance (:8182)"
	@echo "  make load-ot          Load OT policies into opa-ot (:8183)"
	@echo "  make load-all         Load all three containers"

dev:
	@./scripts/dev_setup.sh

lint:
	@echo "=== Checking syntax of all .rego files ==="
	@RC=0; \
	for f in $$(find . -name "*.rego" -not -path "./.git/*" | sort); do \
	  if $(OPA) check "$$f" 2>&1; then \
	    echo "  OK: $$f"; \
	  else \
	    echo "  FAIL: $$f"; \
	    RC=1; \
	  fi; \
	done; \
	exit $$RC

# Same suite CI runs. The previous recipe only globbed *_test.rego, which
# skipped the test_*.rego files this repo actually uses.
test:
	@echo "=== Running OPA tests (same suite as .github/workflows/opa-test.yml) ==="
	$(OPA) test . --ignore .github --ignore converters --timeout 30s

# One module directory, with the directories of the packages its rules and tests refer to.
test-module:
	@test -n "$(MODULE)" || { echo 'usage: make test-module MODULE=<module dir>'; exit 2; }
	@OPA=$(OPA) python3 scripts/test_module.py $(MODULE)

# Mutation testing of one module directory (#306): flips comparisons and booleans, drops a `not` or a body
# line, and reports which changes the module's own tests did not notice. Slow, so not part of CI.
#   make mutation MODULE=frameworks/financial/pci_dss/access_control
#   make mutation MODULE=benchmarks/cis/rhel_9 ARGS="--file ssh_validation.rego --json /tmp/m.json"
mutation:
	@test -n "$(MODULE)" || { echo 'usage: make mutation MODULE=<module dir> [ARGS="--file <glob> --ops eq,bool --json out.json"]'; exit 2; }
	@python3 scripts/mutation_test.py $(MODULE) $(ARGS)

count:
	@echo "=== Control-level check count (scripts/count_controls.py) — also restamps docs/metrics.json ==="
	@python3 scripts/count_controls.py --write-json

# One bundle per OPA class (opa-security, opa-compliance, opa-ot): what a release publishes and what the product
# loads, one per container. `make wasm` and `make wasm-classes` are the same build; both names are kept because the
# release workflow calls the first and pull-request CI the second.
wasm:
	@python3 converters/packaging/wasm/build.py --no-all

wasm-classes:
	@python3 converters/packaging/wasm/build.py --no-all

# Per-class bundles plus one bundle of the whole library. Not built in CI: the combined build already peaked near
# the 16 GB of a GitHub-hosted runner at v2.5.0. Run it on a machine with 32 GB or more.
wasm-all:
	@python3 converters/packaging/wasm/build.py

oscal:
	@python3 converters/exports/oscal/build.py
	@python3 converters/exports/oscal/build_profiles.py
	@python3 converters/exports/oscal/build_baseline_coverage.py
	@python3 converters/exports/oscal/build_component.py

crosswalk:
	@python3 converters/exports/crosswalk_csv/build.py

xccdf:
	@python3 converters/exports/xccdf_ids/build.py

check-converters:
	@bash converters/packaging/wasm/test/roundtrip.sh
	@bash converters/packaging/gatekeeper/test/roundtrip.sh
	@bash converters/packaging/kubewarden/test/roundtrip.sh
	@bash converters/packaging/iac_scanners/test/roundtrip.sh
	@bash converters/packaging/terraform_platforms/test/roundtrip.sh
	@bash converters/exports/oscal/test/roundtrip.sh
	@bash converters/exports/sarif/test/roundtrip.sh
	@bash converters/exports/_lib/test/roundtrip.sh
	@bash converters/exports/ocsf/test/roundtrip.sh
	@bash converters/exports/crosswalk_csv/test/roundtrip.sh
	@bash converters/exports/xccdf_ids/test/roundtrip.sh
	@git diff --exit-code -- converters/packaging/gatekeeper/dist >/dev/null || { echo 'gatekeeper dist/ is stale: run build.py and commit'; exit 1; }
	@python3 converters/exports/oscal/build.py >/dev/null && python3 converters/exports/oscal/build_profiles.py >/dev/null && python3 converters/exports/oscal/build_baseline_coverage.py >/dev/null && python3 converters/exports/oscal/build_component.py >/dev/null && git diff --exit-code -- converters/exports/oscal/dist >/dev/null || { echo 'oscal dist/ is stale: run make oscal and commit'; exit 1; }
	@python3 converters/exports/crosswalk_csv/build.py >/dev/null && git diff --exit-code -- converters/exports/crosswalk_csv/dist >/dev/null || { echo 'crosswalk_csv dist/ is stale: run make crosswalk and commit'; exit 1; }
	@python3 converters/exports/xccdf_ids/build.py >/dev/null && git diff --exit-code -- converters/exports/xccdf_ids/dist >/dev/null || { echo 'xccdf_ids dist/ is stale: run make xccdf and commit'; exit 1; }

coverage:
	@echo "=== Stamping custom.coverage into every module's METADATA + docs/COVERAGE_SCAN.md ==="
	@OPA=$(OPA) python3 scripts/coverage_stamp.py --report docs/COVERAGE_SCAN.md

# no data never passes: the generated test must list every compliance_report entrypoint
check-no-data:
	@python3 scripts/check_no_data_fails.py --check-test

# no policy (non-test) file defines a rule named test_*: `opa test` executes it and the library publishes it.
# Run by check-coverage, so by `make check` and by CI.
check-no-library-tests:
	@python3 scripts/check_no_library_test_rules.py

# bad input never passes (#301): empty / missing / null / string-typed input, every input path the module's
# sources read set to "false" / "true" / "no" / null (no fixture needed), and all-pass fixtures damaged at every depth,
# for every framework entrypoint, every section package with compliance_report / report / compliant, and every rule
# that only returns a decision (allow, approved, valid ...); fails on a failure
# not in scripts/bad_input_known_failures.txt or scripts/bad_input_section_known_failures.txt (to fix) and not
# accepted with a reason in scripts/bad_input_accepted.txt (reviewed and right), and on a listed or accepted
# entry that no longer fails (the lists only shrink).
# CONTRIBUTING.md, "Bad input never passes". The unit tests of the check scripts (scripts/tests/) run first.
# SHARD=2/8 runs one of eight parts, as CI does side by side; the unit tests run with the first part only.
check-bad-input:
ifeq ($(filter-out 1,$(firstword $(subst /, ,$(SHARD)))),)
	@OPA=$(OPA) python3 -m unittest discover -s scripts/tests -q
endif
	@OPA=$(OPA) python3 scripts/check_bad_input_fails.py --check $(if $(SHARD),--shard $(SHARD))

# a policy package that has unit tests keeps them (committed baseline; --update after a deliberate removal). Static.
check-test-floor:
	@python3 scripts/check_test_floor.py --check

# the yes/no evidence rule does not drift: every local copy of the helper matches its reviewed template
# (scripts/boolean_rule_templates/), no helper-named rule is unregistered, and HITRUST, CSA CCM, CCPA, SWIFT CSP,
# NYDFS and the EU CRA stay non-compliant, keep every finding boolean false produces and name the problem when every
# yes/no fact is the string "false" / "true" / "no" or null. CONTRIBUTING.md, "Yes/no facts". Run by check-coverage.
check-boolean-rule:
	@OPA=$(OPA) python3 -m unittest scripts/tests/test_boolean_rule.py -q
	@OPA=$(OPA) python3 scripts/check_boolean_rule.py --check
	@OPA=$(OPA) python3 scripts/check_boolean_probe.py

# Build the bundle exactly as the publish workflow does (scripts/build_bundle.sh) and check what is in it:
# the crosswalk data ships, no test module ships, and fedramp reads benchmark results from the bundle.
# The bundle is built in a temporary directory outside the tree and removed afterwards: a bundle left in the
# repository would be loaded by `opa test .` and collide with the crosswalk data it carries.
check-bundle:
	@D=$$(mktemp -d) && { OPA=$(OPA) bash scripts/build_bundle.sh "$$D/bundle.tar.gz" check && OPA=$(OPA) python3 scripts/check_bundle.py "$$D/bundle.tar.gz"; RC=$$?; rm -rf "$$D"; exit $$RC; }

check-coverage:
	@$(MAKE) --no-print-directory check-coverage-static
	@$(MAKE) --no-print-directory check-bad-input

# check-coverage without the bad-input harness. CI runs the two halves side by side (the harness is the
# longest single gate); `make check-coverage` runs both, so the local command is unchanged.
check-coverage-static:
	@$(MAKE) --no-print-directory check-bundle
	@$(MAKE) --no-print-directory check-no-library-tests
	@python3 scripts/check_duplicate_test_names.py
	@OPA=$(OPA) python3 scripts/coverage_stamp.py --check
	@python3 scripts/check_numeric_guards.py --check
	@OPA=$(OPA) python3 scripts/check_undefined_negation.py --check
	@python3 scripts/coverage_report.py --check
	@$(MAKE) --no-print-directory check-generated
	@$(MAKE) --no-print-directory check-boolean-rule

# generated files that CI must see current: the no-data test lists every entrypoint; the NIST 800-53 index
# matches the module and the OSCAL baseline profiles; the PCI DSS evidence_spec blocks match their rule bodies;
# the Linux STIG collector contract matches the rule tables; every STIG aggregator carries the current
# control_results block and its tests (tools/stig_generators/control_results.py); the Linux STIG modules match gen_rhel9.py (skipped,
# with the reason on stderr, where the DISA catalogs are not in the checkout); standards.yaml matches the module versions;
# the input schemas (schemas/input/) match their sources and pass their self-tests; the site catalog's sections
# hold every policy file once and add up to the README policy count; the crosswalk framework maps match the
# FedRAMP profiles, the GovRAMP and TX-RAMP maps and indexes match scripts/govramp_baselines.json and
# scripts/txramp_baselines.json, the OWASP ASVS index matches scripts/owasp_asvs_requirements.json, the ISO/IEC 27701 index matches scripts/iso27701_2025_index.json, and, for the
# scripts/txramp_baselines.json, the OWASP ASVS index matches scripts/owasp_asvs_requirements.json, the ISO/IEC 27017 and
# 27018 (2019 and 2025) indexes match scripts/iso_cloud_controls.json, and, for the
# NIST-published maps,
# their recorded map hash and pinned sources (no network)
check-generated: check-no-data check-standards check-spine-releases
	@OPA=$(OPA) python3 scripts/policy_lookup.py build --check --verify
	@OPA=$(OPA) python3 scripts/gen_nist_800_53_index.py --check
	@echo "NIST 800-53 index current; the evaluated-id count stated in the module header and docs matches"
	@python3 scripts/gen_pci_dss_evidence_spec.py --check
	@python3 tools/stig_generators/gen_collector_contract.py --check
	@python3 tools/stig_generators/control_results.py --check
	@OPA=$(OPA) python3 tools/stig_generators/check_linux_generated.py
	@OPA=$(OPA) python3 scripts/gen_input_schemas.py --check
	@python3 scripts/gen_pages_catalog.py --check
	@python3 scripts/gen_fedramp_framework_maps.py --check
	@OPA=$(OPA) python3 scripts/gen_govramp_framework_maps.py --check
	@OPA=$(OPA) python3 scripts/gen_txramp_framework_maps.py --check
	@python3 scripts/gen_irs_1075_framework_map.py --check
	@python3 scripts/gen_mars_e_framework_map.py --check
	@OPA=$(OPA) python3 scripts/gen_owasp_asvs_index.py --check
	@OPA=$(OPA) python3 scripts/gen_ens_index.py --check
	@OPA=$(OPA) python3 scripts/gen_iso_cloud_index.py --check
	@python3 scripts/gen_nist_framework_maps.py --check
	@OPA=$(OPA) python3 scripts/gen_iso27701_index.py --check
	@python3 scripts/gen_policy_traceability.py --check
	@OPA=$(OPA) python3 scripts/gen_golden_index.py --check
	@OPA=$(OPA) python3 scripts/gen_golden_index.py --self-test

# the golden benchmark (golden/): stamp the shared blocks, write golden/index.json and the README table
golden:
	@OPA=$(OPA) python3 scripts/gen_golden_index.py --write

# the reference policies of policy_documents/: statements, spine ids, Moderate-baseline coverage, parameters and the
# generated appendices (scripts/gen_policy_traceability.py)
policy-documents:
	@python3 scripts/gen_policy_traceability.py --write

# Word files for customers; pandoc is required and nothing under dist/ is committed
policy-documents-docx:
	@command -v pandoc >/dev/null 2>&1 || { echo "pandoc is not installed: install it (for example 'dnf install pandoc') to build the Word files" >&2; exit 1; }
	@python3 scripts/gen_policy_traceability.py --docx dist/policy_documents

# one JSON Schema per framework key for the facts its module reads, generated from the rule tables, the collector
# manifests and the sources (docs/INPUT_SCHEMAS.md); validate a document with scripts/validate_input.py
schemas:
	@OPA=$(OPA) python3 scripts/gen_input_schemas.py

# standards.yaml must list every custom.framework key and each version must match literal module text (no network)
check-standards:
	@python3 scripts/check_standard_releases.py --offline --quiet

check-spine-releases:
	@python3 scripts/check_spine_releases.py

# network: upstream releases newer than what standards.yaml records (monthly job); exit 1 = something to review
standards-releases:
	@python3 scripts/check_standard_releases.py --json standards-report.json

# The product loads this library with one PUT /v1/policies per file into an empty
# server; a module that only compiles next to its siblings is rejected there even
# though `opa check <dir>` and `opa test` pass. OPA_IMAGE=docker.io/openpolicyagent/opa:latest
# runs the server from a container with podman instead of the local binary.
check-per-file-load:
	@echo "=== Per-file load into a throwaway OPA server (scripts/check_per_file_load.py) ==="
	@python3 scripts/check_per_file_load.py --quiet $(if $(OPA_IMAGE),--podman-image $(OPA_IMAGE),--opa $(OPA))

metadata:
	@echo "=== Checking policy METADATA annotations ==="
	@python3 scripts/check_metadata.py

check-cis-verbatim:
	@python3 scripts/check_cis_verbatim.py benchmarks/cis

check: lint test metadata check-no-data check-coverage check-per-file-load check-cis-verbatim check-test-floor

OPA_SECURITY_URL  ?= http://localhost:8181
OPA_COMPLIANCE_URL ?= http://localhost:8182
OPA_OT_URL        ?= http://localhost:8183

load-security:
	@echo "=== Loading benchmarks into opa-security ($(OPA_SECURITY_URL)) ==="
	@find benchmarks golden -name "*.rego" | while read f; do \
	  id=$$(echo $$f | tr '/' '_' | sed 's/\.rego$$//'); \
	  curl -s -X PUT --data-binary @"$$f" \
	    "$(OPA_SECURITY_URL)/v1/policies/$$id" | python3 -c "import sys,json; r=json.load(sys.stdin); print('  OK' if not r.get('code') else '  ERR: '+str(r))"; \
	done
	@echo "=== Loading the golden benchmark's parameters (data.golden.parameters) ==="
	@for d in golden/parameters/*/; do \
	  p=$$(basename $$d); \
	  curl -s -o /dev/null -w "  $$p: HTTP %{http_code}\n" -X PUT -H 'Content-Type: application/json' --data-binary @"$${d}data.json" \
	    "$(OPA_SECURITY_URL)/v1/data/golden/parameters/$$p"; \
	done
	@echo "Loaded. Policy count:"
	@curl -s $(OPA_SECURITY_URL)/v1/policies | python3 -c "import sys,json; r=json.load(sys.stdin); print('  ',len(r.get('result',[])), 'policies')"

load-compliance:
	@echo "=== Loading frameworks into opa-compliance ($(OPA_COMPLIANCE_URL)) ==="
	@for dir in frameworks/management frameworks/financial frameworks/federal \
	             frameworks/privacy frameworks/sovereignty enforcement governance; do \
	  find $$dir -name "*.rego" 2>/dev/null | while read f; do \
	    id=$$(echo $$f | tr '/' '_' | sed 's/\.rego$$//'); \
	    curl -s -X PUT --data-binary @"$$f" \
	      "$(OPA_COMPLIANCE_URL)/v1/policies/$$id" | python3 -c "import sys,json; r=json.load(sys.stdin); print('  OK' if not r.get('code') else '  ERR: '+str(r))"; \
	  done; \
	done
	@echo "Loaded. Policy count:"
	@curl -s $(OPA_COMPLIANCE_URL)/v1/policies | python3 -c "import sys,json; r=json.load(sys.stdin); print('  ',len(r.get('result',[])), 'policies')"

load-ot:
	@echo "=== Loading OT policies into opa-ot ($(OPA_OT_URL)) ==="
	@for dir in frameworks/critical_infrastructure governance threat_detection; do \
	  find $$dir -name "*.rego" 2>/dev/null | while read f; do \
	    id=$$(echo $$f | tr '/' '_' | sed 's/\.rego$$//'); \
	    curl -s -X PUT --data-binary @"$$f" \
	      "$(OPA_OT_URL)/v1/policies/$$id" | python3 -c "import sys,json; r=json.load(sys.stdin); print('  OK' if not r.get('code') else '  ERR: '+str(r))"; \
	  done; \
	done
	@echo "Loaded. Policy count:"
	@curl -s $(OPA_OT_URL)/v1/policies | python3 -c "import sys,json; r=json.load(sys.stdin); print('  ',len(r.get('result',[])), 'policies')"

load-all: load-security load-compliance load-ot
	@echo "=== All containers loaded ==="
