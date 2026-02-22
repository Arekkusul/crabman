---
name: guardian
version: 0.1.0
description: Security auditor that scans, scores, and sandboxes third-party OpenClaw skills before execution
metadata:
  openclaw:
    emoji: "\U0001F6E1"
    requires:
      bins:
        - docker
      env: []
      config: []
      os:
        - linux
        - darwin
---

# Guardian — Security Auditor Skill

Guardian automatically scans third-party OpenClaw skills for malicious patterns, scores their threat level, and runs them in sandboxed Docker containers. Built in response to the ClawHavoc incident where 12%+ of community skills were flagged as malicious.

## Tools

### guardian_scan

Performs a full static analysis of a skill directory. Scans source files, SKILL.md, dependencies, and permissions to produce a threat score and detailed report.

**Parameters:**
- `skill_path` (string, required): Path to the skill directory to scan
- `format` (string, optional): Output format — `"markdown"` (default), `"json"`, or `"summary"`

**Returns:** A security report containing threat score (0-100), findings grouped by severity, dependency analysis, permission map, and recommendations.

**Example:**
```
guardian_scan({ skill_path: "/path/to/community-skill" })
// Returns detailed markdown report with threat score, findings, and recommendations

guardian_scan({ skill_path: "/path/to/skill", format: "summary" })
// Returns: "[SAFE] my-skill@1.0.0 — Score: 12/100 — 3 findings (0 critical)"

guardian_scan({ skill_path: "/path/to/skill", format: "json" })
// Returns: JSON object with full scan results
```

**Score Bands:**
- 0-25: **SAFE** — Auto-approve in sandbox
- 26-50: **CAUTION** — Show warnings, require user confirmation
- 51-75: **DANGEROUS** — Block by default, require explicit override
- 76-100: **CRITICAL** — Strong recommendation to not run

### guardian_sandbox

Runs a skill in a sandboxed Docker container with restrictions based on its threat score. Automatically scans the skill first to determine the appropriate sandbox policy.

**Parameters:**
- `skill_path` (string, required): Path to the skill directory to sandbox
- `env_vars` (object, optional): Environment variables to pass to the container (filtered based on policy)
- `image` (string, optional): Docker image to use (default: `node:20-alpine`)

**Returns:** Sandbox execution result including exit code, stdout/stderr, timeout status, and filesystem changes.

**Policy Levels:**
- **STRICT** (score 51+): No network, no writes, no env vars, 10s timeout
- **MODERATE** (score 26-50): Localhost only, /tmp writes, filtered env vars, 30s timeout
- **PERMISSIVE** (score 0-25): Outbound network, /tmp + /workspace writes, full env vars, 60s timeout

**Example:**
```
guardian_sandbox({ skill_path: "/path/to/skill" })
// Scans, determines policy, runs in Docker, returns result

guardian_sandbox({ skill_path: "/path/to/skill", env_vars: { API_KEY: "..." } })
// Passes env vars (filtered based on threat score)
```

### guardian_report

Runs a full audit: scan + sandbox + combined report. This is the recommended tool for vetting unknown skills.

**Parameters:**
- `skill_path` (string, required): Path to the skill directory
- `format` (string, optional): Output format — `"markdown"`, `"json"`, or `"summary"`
- `skip_sandbox` (boolean, optional): Skip Docker sandbox execution (default: false)

**Example:**
```
guardian_report({ skill_path: "/path/to/community-skill" })
// Returns full audit report with scan results + sandbox execution outcome

guardian_report({ skill_path: "/path/to/skill", skip_sandbox: true })
// Static analysis only, no Docker execution
```

## What Guardian Detects

**CRITICAL findings:**
- Reverse shells and network backdoors
- Base64-encoded payload execution
- Credential file theft (.ssh/id_rsa, .aws/credentials)
- Environment variable exfiltration
- Known malware signatures (cryptominers, etc.)

**HIGH findings:**
- Remote code download and execution (curl|bash)
- Overly permissive file permissions (chmod 777)
- Cron job injection
- Bulk environment variable harvesting
- Arbitrary command execution from user input
- Known malicious npm packages (event-stream, flatmap-stream, etc.)
- Typosquatting packages (lod-ash, cros-env, etc.)
- Lifecycle script abuse (preinstall, postinstall)

**MEDIUM findings:**
- Outbound network to non-standard ports
- Broad filesystem enumeration
- Process spawning capability
- Sensitive environment variable access
- Dynamic module loading
- Unpinned dependency versions
- Git-based dependencies

**LOW findings:**
- Network library usage
- Filesystem library usage
- OS information access
- Excessive dependency count

## Requirements

- **Docker** must be installed and running for sandbox features
- Node.js 20+ runtime
