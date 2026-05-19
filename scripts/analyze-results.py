#!/usr/bin/env python3
import json
import os
import sys

RESULTS_FILE = os.environ.get("FALCO_RESULTS_FILE", "falco-results.json")
SARIF_FILE = os.environ.get("FALCO_SARIF_FILE", "falco-results.sarif")
FAIL_ON_SEVERITIES = os.environ.get(
    "FALCO_FAIL_ON", "CRITICAL,HIGH"
).upper().split(",")
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "WARNING": 2, "NOTICE": 3, "INFO": 4, "DEBUG": 5}

try:
    with open(RESULTS_FILE) as f:
        alerts = json.load(f)
except (FileNotFoundError, json.JSONDecodeError):
    print(f"ERROR: Could not read {RESULTS_FILE}")
    sys.exit(1)

if not alerts:
    print("No alerts captured — driver may not be available in this environment")
    sys.exit(0)

alerts.sort(key=lambda a: SEVERITY_ORDER.get(a.get("priority", "INFO"), 99))

print("=" * 120)
print(f"{'PRIORITY':<10} {'RULE':<45} {'OUTPUT':<65}")
print("=" * 120)
for a in alerts:
    prio = a.get("priority", "INFO")
    rule = a.get("rule", "unknown")[:45]
    output = a.get("output", "")[:65]
    print(f"{prio:<10} {rule:<45} {output:<65}")

print("\n--- Summary by severity ---")
counts = {}
tags = {}
for a in alerts:
    p = a.get("priority", "INFO")
    counts[p] = counts.get(p, 0) + 1
    for t in a.get("tags", []):
        tags[t] = tags.get(t, 0) + 1
for level in SEVERITY_ORDER:
    c = counts.get(level, 0)
    print(f"  {level:<10}: {c}")
if tags:
    print("\n--- Tags breakdown ---")
    for t, c in sorted(tags.items(), key=lambda x: -x[1]):
        print(f"  {t:<30}: {c}")

total = len(alerts)
critical = sum(1 for a in alerts if a.get("priority") == "CRITICAL")
high = sum(1 for a in alerts if a.get("priority") == "HIGH")
warning = sum(1 for a in alerts if a.get("priority") == "WARNING")

if "GITHUB_OUTPUT" in os.environ:
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        f.write(f"alert_count={total}\n")
        f.write(f"critical_count={critical}\n")
        f.write(f"high_count={high}\n")
        f.write(f"warning_count={warning}\n")

exit_code = 0
gated = {p for p in FAIL_ON_SEVERITIES if p in SEVERITY_ORDER}
for a in alerts:
    if a.get("priority") in gated:
        print(f"\nGATE FAILED: {a['priority']} — {a['rule']}")
        exit_code = 1

if exit_code == 0:
    print(f"\nAll gates passed (fail-on: {', '.join(FAIL_ON_SEVERITIES)})")
    print(f"Total alerts: {total} | Critical: {critical} | High: {high} | Warning: {warning}")
else:
    print(f"\nPipeline BLOCKED — {total} total alerts, {critical} critical, {high} high")

sys.exit(exit_code)
