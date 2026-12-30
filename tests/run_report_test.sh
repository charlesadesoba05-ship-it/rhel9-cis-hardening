#!/usr/bin/env bash
# Test the cis_report callback on any Linux machine. No RHEL host needed.
set -euo pipefail

cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export CIS_TEST_DIR="$work/files"
export CIS_REPORT_DIR="$work/reports"
export ANSIBLE_CONFIG="$PWD/ansible.cfg"
export ANSIBLE_ROLES_PATH="$PWD/tests/roles"

echo "== check mode run"
ansible-playbook -i localhost, tests/report_test.yml --check --diff
python3 tests/check_report.py "$CIS_REPORT_DIR/localhost/latest.json" check

echo "== apply run"
ansible-playbook -i localhost, tests/report_test.yml --diff
python3 tests/check_report.py "$CIS_REPORT_DIR/localhost/latest.json" apply

test -s "$CIS_REPORT_DIR/localhost/latest.md"
echo "All report tests passed."
