# Guardian — Security Auditor Skill

Scans, scores, and sandboxes third-party OpenClaw skills before execution. Built in response to the ClawHavoc incident where 12%+ of community skills were flagged as malicious.

## Install

```bash
npm install @crabman/security-auditor
```

## CLI Usage

```bash
# Static analysis + threat scoring
guardian scan ./my-skill

# JSON output with strict threshold
guardian scan ./my-skill -f json -t CAUTION

# Full audit: scan + sandbox + report
guardian report ./my-skill

# Skip Docker sandbox
guardian report ./my-skill --skip-sandbox

# Run in sandboxed Docker container
guardian sandbox ./my-skill -e API_KEY=abc
```

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Passed — score below threshold |
| 1 | Failed — score meets or exceeds threshold |
| 2 | Error — invalid args, missing path, etc. |

## Library Usage

```typescript
import { scan, scanRaw, sandbox, fullAudit } from "@crabman/security-auditor";

// Formatted report string
const report = await scan("./path/to/skill", { format: "markdown" });

// Raw ScanReport object
const raw = await scanRaw("./path/to/skill");
console.log(raw.threatScore.band); // "SAFE" | "CAUTION" | "DANGEROUS" | "CRITICAL"

// Sandboxed execution
const result = await sandbox("./path/to/skill", {
  envVars: { API_KEY: "..." },
  image: "node:20-slim",
});

// Full audit: scan + sandbox + combined report
const full = await fullAudit("./path/to/skill", { format: "json" });
```

## Threat Scoring

| Score | Band | Action |
|-------|------|--------|
| 0-25 | SAFE | Auto-approve in sandbox |
| 26-50 | CAUTION | Show warnings, require confirmation |
| 51-75 | DANGEROUS | Block by default |
| 76-100 | CRITICAL | Strong block with detailed findings |

## What It Detects

- Reverse shells, network backdoors, credential theft
- Base64/hex-encoded payload execution
- Prototype pollution, VM escapes, indirect eval
- Known-malicious npm packages, typosquatting
- Lifecycle script abuse (preinstall/postinstall)
- Obfuscated code patterns
- Overly permissive file permissions, cron injection
- Transitive dependency analysis via lockfiles

## Requirements

- Node.js 20+
- Docker (optional — required for sandbox features)

## License

MIT
