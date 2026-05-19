# Falco Runtime Security — Sample App CI Demo

```
project 11/
├── app/
│   ├── app.py              # Vulnerable Flask app (intentional issues)
│   ├── app-fixed.py        # Remediated version
│   ├── requirements.txt
│   ├── Dockerfile
│   └── Dockerfile.fixed
├── falco-rules/
│   └── vuln-app-rules.yaml # Custom Falco rules for app-specific threats
├── scripts/
│   ├── run-tests.sh        # Run vulnerable app + trigger issues + capture alerts
│   ├── clean-scan-test.sh  # Run fixed app + verify zero alerts
│   └── analyze-results.py  # Parse JSON output, fail on CRITICAL/HIGH
├── ci/
│   └── falco-scan.sh       # CI entrypoint (install → scan → analyze)
├── .github/workflows/
│   └── falco-scan.yml      # GitHub Actions pipeline
├── ANALYSIS.md             # Prioritized findings & remediation
└── README.md
```

## Quick Start

### 1. Prerequisites
```bash
# Install Falco (or skip if already installed — version 0.43.1 ready)
curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | \
  sudo gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] \
  https://download.falco.org/packages/deb stable main" | \
  sudo tee /etc/apt/sources.list.d/falcosecurity.list
sudo apt-get update && sudo apt-get install -y falco jq
```

### 2. Run vulnerability scan
```bash
pip install -r app/requirements.txt
bash scripts/run-tests.sh
python3 scripts/analyze-results.py
```

### 3. Verify clean scan after fixes
```bash
bash scripts/clean-scan-test.sh
```

## CI
Push to GitHub. The `.github/workflows/falco-scan.yml` workflow:
1. Installs Falco on `ubuntu-24.04`
2. Runs the app and triggers test cases
3. Analyzes alerts — fails the build on `CRITICAL` or `HIGH` severity
4. Uploads `falco-results.json` as an artifact
