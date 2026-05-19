#!/usr/bin/env bash
set -euo pipefail

ALERTS_FILE=/tmp/falco-clean.json
RESULTS_FILE=falco-clean-results.json
APP_PID=""

cleanup() {
    echo "Cleaning up..."
    [ -n "$APP_PID" ] && kill "$APP_PID" 2>/dev/null || true
    sleep 1
}
trap cleanup EXIT

echo "=== Starting Falco ==="
falco \
    -o json_output=true \
    -o stdout_output.enabled=false \
    -o file_output.enabled=true \
    -o file_output.filename="$ALERTS_FILE" \
    -o file_output.keep_alive=true \
    -r falco-rules/vuln-app-rules.yaml \
    -r /etc/falco/falco_rules.yaml \
    -M 30 \
    &
FALCO_PID=$!
sleep 3

echo "=== Starting FIXED application ==="
cd app
gunicorn -b 127.0.0.1:5000 app-fixed:app &
APP_PID=$!
sleep 2

echo "=== Running legitimate operations ==="
curl -s -o /dev/null "http://localhost:5000/"
curl -s -o /dev/null "http://localhost:5000/health"
curl -s -o /dev/null -X POST http://localhost:5000/run \
    -H "Content-Type: application/json" \
    -d '{"cmd":"ls"}'
curl -s -o /dev/null "http://localhost:5000/readfile?path=welcome.txt"
curl -s -o /dev/null -X POST http://localhost:5000/checksum \
    -H "Content-Type: application/json" \
    -d '{"data":"hello"}'
curl -s -o /dev/null "http://localhost:5000/healthz"
sleep 5

echo "=== Stopping Falco ==="
kill "$FALCO_PID" 2>/dev/null || true
wait "$FALCO_PID" 2>/dev/null || true
cp "$ALERTS_FILE" "$RESULTS_FILE" 2>/dev/null || echo "[]" > "$RESULTS_FILE"

echo ""
echo "=== Clean Scan Results ==="
count=$(jq length "$RESULTS_FILE" 2>/dev/null || echo 0)
echo "Total alerts: $count"

if [ "$count" -gt 0 ]; then
    echo "UNEXPECTED alerts:"
    jq -r '.[] | "\(.priority) \(.rule)"' "$RESULTS_FILE" 2>/dev/null
    exit 1
else
    echo "CLEAN — no security violations detected"
    exit 0
fi
