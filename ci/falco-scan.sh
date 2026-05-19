#!/usr/bin/env bash
set -euo pipefail

# CI entrypoint — can be called from any CI system (GitHub Actions, GitLab CI, etc.)
# Installs Falco, runs the app, triggers test cases, analyzes results.

echo "=== CI: Falco Security Scan ==="

# 1. Install Falco if not present
if ! command -v falco &>/dev/null; then
    echo "Installing Falco..."
    curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | \
        gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg
    echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] \
        https://download.falco.org/packages/deb stable main" > \
        /etc/apt/sources.list.d/falcosecurity.list
    apt-get update -qq && apt-get install -y -qq falco jq
fi

# 2. Run the scan
bash scripts/run-tests.sh

# 3. Analyze results
python3 scripts/analyze-results.py
