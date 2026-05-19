#!/usr/bin/env python3
import json
import sys
import uuid
from datetime import datetime, timezone

SEVERITY_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "WARNING": "warning",
    "NOTICE": "note",
    "INFO": "note",
    "DEBUG": "none",
}

def convert(alerts, repo_uri=""):
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Falco",
                        "version": "0.43.1",
                        "informationUri": "https://falco.org",
                        "rules": [],
                    }
                },
                "results": [],
            }
        ],
    }

    rules_map = {}
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]

    for a in alerts:
        rule_id = a.get("rule", "unknown")
        if rule_id not in rules_map:
            idx = len(driver["rules"])
            rules_map[rule_id] = idx
            driver["rules"].append(
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": a.get("rule", "")},
                    "fullDescription": {"text": a.get("desc", a.get("output", ""))},
                    "defaultConfiguration": {
                        "level": SEVERITY_MAP.get(a.get("priority", "INFO"), "note")
                    },
                    "properties": {
                        "tags": a.get("tags", []),
                        "priority": a.get("priority", "INFO"),
                        "source": a.get("source", "syscall"),
                    },
                }
            )

        output_fields = a.get("output_fields", {})
        locations = []
        if "proc.cmdline" in output_fields:
            locations.append(
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "app/app.py"},
                        "region": {
                            "startLine": 1,
                            "snippet": {"text": output_fields["proc.cmdline"]},
                        },
                    },
                    "logicalLocations": [
                        {
                            "name": output_fields.get("proc.name", ""),
                            "kind": "process",
                        }
                    ],
                }
            )

        result = {
            "ruleId": rule_id,
            "ruleIndex": rules_map[rule_id],
            "level": SEVERITY_MAP.get(a.get("priority", "INFO"), "note"),
            "message": {"text": a.get("output", "")},
            "properties": {
                "priority": a.get("priority", "INFO"),
                "timestamp": a.get("time", ""),
                "hostname": output_fields.get("evt.hostname", ""),
                "container": output_fields.get("container.info", ""),
            },
        }
        if locations:
            result["locations"] = locations
        if output_fields:
            result["properties"]["fields"] = output_fields

        run["results"].append(result)

    return sarif


if __name__ == "__main__":
    input_file = sys.argv[1] if len(sys.argv) > 1 else "falco-results.json"
    output_file = sys.argv[2] if len(sys.argv) > 2 else "falco-results.sarif"
    repo_uri = sys.argv[3] if len(sys.argv) > 3 else ""

    alerts = []
    try:
        with open(input_file) as f:
            alerts = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        print(f"WARNING: Could not read {input_file} — generating empty SARIF")

    sarif = convert(alerts, repo_uri)
    with open(output_file, "w") as f:
        json.dump(sarif, f, indent=2)
    rule_count = len(sarif["runs"][0]["tool"]["driver"]["rules"])
    result_count = len(sarif["runs"][0]["results"])
    print(f"SARIF written to {output_file}: {rule_count} rules, {result_count} results")
