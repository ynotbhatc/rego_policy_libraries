#!/usr/bin/env bash
# One-command contributor setup. No sudo; nothing is written outside this clone.
#
#   ./scripts/dev_setup.sh          # or: make dev
#
# Creates .venv/ with the Python packages the repository's scripts import, and puts the OPA
# version CI tests pull requests with in .venv/bin/. Safe to run again.
set -euo pipefail

cd "$(dirname "$0")/.."
OPA_VERSION="${OPA_VERSION:-1.23.2}"     # the pull-request leg of .github/workflows/opa-test.yml
PYTHON="${PYTHON:-python3}"

"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
  || { echo "Python 3.9 or newer is required (found: $("$PYTHON" --version 2>&1))." >&2; exit 1; }

echo "1/3  Python environment in .venv/"
[ -d .venv ] || "$PYTHON" -m venv .venv
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet pyyaml jsonschema openpyxl

echo "2/3  OPA ${OPA_VERSION} in .venv/bin/"
if ! .venv/bin/opa version 2>/dev/null | grep -q "^Version: ${OPA_VERSION}$"; then
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "$(uname -m)" in
    x86_64|amd64)  arch="amd64" ;;
    arm64|aarch64) arch="arm64" ;;
    *) echo "No OPA build for $(uname -m); install OPA ${OPA_VERSION} yourself and put it on PATH." >&2; exit 1 ;;
  esac
  suffix=""
  [ "$os" = "linux" ] && suffix="_static"
  url="https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa_${os}_${arch}${suffix}"
  curl --fail --silent --show-error --location --output .venv/bin/opa.download "$url"
  # The release publishes a checksum next to every binary; a download that does not match is not installed.
  expected="$(curl --fail --silent --show-error --location "${url}.sha256" | awk '{print $1}')"
  if command -v sha256sum >/dev/null 2>&1; then actual="$(sha256sum .venv/bin/opa.download | awk '{print $1}')"
  else actual="$(shasum -a 256 .venv/bin/opa.download | awk '{print $1}')"; fi
  if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    rm -f .venv/bin/opa.download
    echo "OPA download did not match its published checksum; nothing was installed." >&2; exit 1
  fi
  chmod +x .venv/bin/opa.download && mv .venv/bin/opa.download .venv/bin/opa
fi

echo "3/3  Tests of one module directory (benchmarks/cis/rhel_9), to show the setup works"
.venv/bin/opa test benchmarks/cis/rhel_9

cat <<'DONE'

Ready. Next:
  source .venv/bin/activate
  opa eval -d benchmarks/cis/rhel_9 -i examples/rhel9/facts.json -f pretty 'data.cis_rhel9.main.compliance_report'
  opa test benchmarks/cis/rhel_9 -v          # the tests of ONE module directory

Test the directory you changed, not the whole tree: `make test` loads every policy at once and
needs several gigabytes of memory. CI runs the whole suite on your pull request.
DONE
