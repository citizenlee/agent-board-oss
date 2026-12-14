#!/bin/bash
# Supply-chain and code checks plus the test suites. Uses uvx (no install into the app venv).
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== pip-audit (requirements.lock)"; uvx pip-audit -r requirements.lock --require-hashes --strict
echo "== bandit";                        uvx bandit -r agent_board -q
echo "== tests";                         ./venv/bin/python tests/test_e2e.py && ./venv/bin/python tests/test_security.py && ./venv/bin/python tests/test_dispatcher.py && ./venv/bin/python tests/test_job_notice.py && ./venv/bin/python tests/test_jobs.py && ./venv/bin/python tests/test_scope.py && ./venv/bin/python tests/test_cli.py
