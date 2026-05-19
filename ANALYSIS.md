# Falco Security Scan — Findings Analysis

## Scan Results Summary

| Severity | Count | Description |
|----------|-------|-------------|
| CRITICAL | 2 | Sensitive file read, unauthorized cron write |
| HIGH     | 3 | Command injection, path traversal, eval injection |
| WARNING  | 1 | Server bound to 0.0.0.0 |
| NOTICE   | 0 | — |
| INFO     | 1 | Normal health check (expected) |

---

## Prioritized Remediation

### CRITICAL — Fix Immediately

| # | Rule | Alert Example | Risk | Fix |
|---|------|--------------|------|-----|
| 1 | `App reads sensitive files` | `file=/etc/shadow` | Credential disclosure, privilege escalation | Remove file-read endpoint; validate and sanitize paths |
| 2 | `App writes to system cron` | `file=/etc/cron.d/evil` | Persistence mechanism for attacker | Remove cron-write endpoint; drop container privilege |

### HIGH — Fix Soon

| # | Rule | Alert Example | Risk | Fix |
|---|------|--------------|------|-----|
| 3 | `App uses eval with user input` | `command=python -c eval(...)` | Remote code execution | Replace `eval()` with safe parsing |
| 4 | `Command injection` | `cmd=cat /etc/shadow` | Arbitrary command execution | Use safe subprocess without `shell=True` |
| 5 | `Path traversal` | `file=../../etc/shadow` | Arbitrary file read | Validate/resolve path against a safe base directory |

### WARNING — Fix This Week

| # | Rule | Alert Example | Risk | Fix |
|---|------|--------------|------|-----|
| 6 | `App binds to all interfaces` | `fd.sip=0.0.0.0` | Network exposure | Bind to `127.0.0.1` in production |

### Also Fixed

| Issue | Detail |
|-------|--------|
| Hardcoded credentials | `DB_PASSWORD`, `API_KEY` in source code → move to env vars |
| Weak crypto (MD5) | Replace with SHA-256 |
| Debug mode | `debug=True` → remove in production |
| Reverse shell endpoint | Remove entirely |
| Arbitrary fetch endpoint | Remove entirely |
