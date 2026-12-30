#!/usr/bin/env bash
# Run as a regular Linux user with PostgreSQL 16 and the test tools in PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --workspace --all-features --all-targets --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo build --workspace --locked
python3 -B scripts/test_delivery.py
python3 -B scripts/test_ops.py
python3 -B scripts/test_teleport_audit.py
python3 -B scripts/test_teleport_policy.py
python3 -B scripts/ops.py doctor
haproxy -c -f deploy/ha/haproxy.cfg
promtool check rules deploy/platform-alerts.yml
OPS_TEST_MFA=1 python3 scripts/demo.py --check-contracts
OPS_TEST_MFA=patrol OPS_TEST_PATROL_API=duty python3 scripts/demo.py --preview --check-contracts
OPS_TEST_MFA=messages OPS_TEST_PATROL_API=messages python3 scripts/demo.py --preview --check-contracts
python3 scripts/demo.py --stage4 --check-contracts
python3 scripts/demo.py --stage5 --check-contracts
OPS_TEST_PROXY=1 python3 scripts/demo.py --stage6 --check-contracts
