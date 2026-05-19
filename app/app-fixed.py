import os
import subprocess
import hashlib
from pathlib import Path
from flask import Flask, request, jsonify

app = Flask(__name__)

DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
API_KEY = os.environ.get("API_KEY", "")

ALLOWED_BASE = Path("/app/allowed_reads").resolve()
ALLOWED_DIRS = {ALLOWED_BASE}

@app.route("/")
def index():
    return jsonify({"status": "running"})

@app.route("/health")
def health():
    return jsonify({"ok": True})

@app.route("/run", methods=["POST"])
def run_command():
    cmd = request.json.get("cmd", "")
    allowed_commands = ["ls", "pwd", "whoami"]
    parts = cmd.split()
    if not parts or parts[0] not in allowed_commands:
        return jsonify({"error": "command not allowed"}), 403
    result = subprocess.run(parts, capture_output=True, text=True)
    return jsonify({"output": result.stdout, "error": result.stderr})

@app.route("/readfile")
def read_file():
    path_str = request.args.get("path", "")
    try:
        resolved = Path(path_str).resolve()
        if not any(str(resolved).startswith(str(d)) for d in ALLOWED_DIRS):
            return jsonify({"error": "access denied"}), 403
        with open(resolved) as f:
            return jsonify({"content": f.read()})
    except (ValueError, OSError):
        return jsonify({"error": "invalid path"}), 400

@app.route("/config")
def get_config():
    return jsonify({
        "db_password": "***" if DB_PASSWORD else "not set",
        "api_key": "***" if API_KEY else "not set",
    })

@app.route("/healthz")
def healthz():
    return "ok", 200

@app.route("/checksum", methods=["POST"])
def checksum():
    data = request.json.get("data", "")
    return jsonify({"hash": hashlib.sha256(data.encode()).hexdigest()})

if __name__ == "__main__":
    addr = os.environ.get("BIND_ADDR", "127.0.0.1")
    app.run(host=addr, port=5000, debug=False)
