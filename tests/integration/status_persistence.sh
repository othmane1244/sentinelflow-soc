#!/usr/bin/env bash
# P0.5 : statuts posés, API redémarrée, statuts vérifiés.
set -euo pipefail
cd "$(dirname "$0")/../.."
run() { docker compose --profile tests run --rm -T -e SOC_TOKEN="${SOC_TOKEN:-}" tester python tests/integration/test_status_persistence.py "$@"; }
run --phase set
docker compose restart api
run --phase check
