# Crabman

High-impact skills for [OpenClaw](https://github.com/openclaw/openclaw), the open-source AI assistant platform. Crabman targets the critical gaps in the OpenClaw ecosystem: **trust**, **reliability**, **governance**, and **hardware integration**.

## Why Crabman?

The OpenClaw ecosystem has 5,700+ community skills on ClawHub — but trust is broken. The [ClawHavoc incident](https://docs.openclaw.ai/security/clawhavoc) revealed that **12%+ of community skills were flagged as malicious**, executing supply-chain attacks through obfuscated code, dependency hijacking, and secret exfiltration. Meanwhile, agents routinely hallucinate — claiming tasks completed when they haven't — and there's no multi-agent governance or direct hardware access.

Crabman provides four skills to fix this:

| # | Skill | Codename | What It Does | Status |
|---|-------|----------|-------------|--------|
| 1 | [Security Auditor](#security-auditor-guardian) | Guardian | Scans and sandboxes third-party skills before execution | Complete |
| 2 | [Validator](#validator-verifier) | Verifier | Proves agent actions actually happened with evidence | Complete |
| 3 | [Team Memory](#team-memory-hive) | Hive | Multi-agent shared memory with RBAC | Planned |
| 4 | [Physical Bridge](#physical-bridge-wire) | Wire | Direct USB/Bluetooth/serial hardware control | Planned |

## Quick Start

### Requirements

- **Node.js 20+** (uses native `fetch`, modern ES2022 features)
- **Docker** (for Guardian's sandbox execution — optional but recommended)

### Install

```bash
git clone https://github.com/arekkusul/crabman.git
cd crabman
npm install
```

### Build & Test

```bash
# Build all skills
npm run build

# Run all tests (482 tests across both skills)
npm run test

# Lint (type-check without emitting)
npm run lint

# Test a specific skill
npm run test --workspace=@crabman/security-auditor
npm run test --workspace=@crabman/validator
```

## Project Structure

```
crabman/
├── package.json              # Workspace root (npm workspaces)
├── tsconfig.json             # Shared TypeScript config (ES2022, strict)
├── CLAUDE.md                 # AI assistant project context
├── outline.md                # Original design specifications
├── implementation.md         # Progress tracker and session log
└── skills/
    ├── security-auditor/     # Skill 1: Guardian
    │   ├── SKILL.md
    │   ├── package.json
    │   ├── src/
    │   │   ├── index.ts                # scan(), sandbox(), fullAudit()
    │   │   ├── types.ts
    │   │   ├── scanner/
    │   │   │   ├── static-analyzer.ts  # AST pattern matching
    │   │   │   ├── dependency-checker.ts # CVE + typosquat detection
    │   │   │   └── permission-mapper.ts  # SKILL.md permission extraction
    │   │   ├── sandbox/
    │   │   │   ├── docker-wrapper.ts   # Container lifecycle
    │   │   │   └── policy-engine.ts    # STRICT/MODERATE/PERMISSIVE policies
    │   │   ├── scoring/
    │   │   │   └── threat-scorer.ts    # 0-100 composite scoring
    │   │   └── reporting/
    │   │       └── report-generator.ts # Markdown/JSON/summary output
    │   ├── tests/                      # 8 files, 220 tests
    │   └── fixtures/                   # safe-skill/, suspicious-skill/, malicious-skill/
    │
    └── validator/            # Skill 2: Verifier
        ├── SKILL.md
        ├── package.json
        ├── src/
        │   ├── index.ts                      # verify(), verifyBatch(), getAuditTrail()
        │   ├── types.ts
        │   ├── checks/
        │   │   ├── file-verifier.ts          # Existence, content, hash, size
        │   │   ├── api-verifier.ts           # HTTP status, body, JSON path
        │   │   ├── command-verifier.ts       # Exit code, stdout matching
        │   │   ├── state-verifier.ts         # Custom predicates
        │   │   └── composite-verifier.ts     # Chain checks (all/any)
        │   ├── engine/
        │   │   ├── verification-engine.ts    # Orchestration and dispatch
        │   │   ├── retry-handler.ts          # Exponential backoff
        │   │   └── evidence-collector.ts     # SHA-256 hashes, snapshots
        │   ├── audit/
        │   │   └── audit-trail.ts            # Append-only log
        │   └── reporting/
        │       └── status-reporter.ts        # Report generation
        ├── tests/                            # 11 files, 173 tests
        └── fixtures/                         # sample-files/, mock-responses/
```

---

## Security Auditor (Guardian)

**Package:** `@crabman/security-auditor`
**Dependencies:** `dockerode`, `yaml`, `glob`

Guardian is a mandatory security middleware that intercepts third-party skill execution. It scans source code for malicious patterns, checks dependencies against known-bad lists, maps permissions, scores threats, and optionally sandboxes execution in Docker.

### API

```typescript
import { scan, sandbox, fullAudit } from "@crabman/security-auditor";

// Static analysis + threat scoring
const report = await scan("./path/to/skill", { format: "markdown" });

// Execute in sandboxed Docker container
const result = await sandbox("./path/to/skill", {
  envVars: { API_KEY: "..." },
  image: "node:20-slim",
});

// Full audit: scan + sandbox + combined report
const fullReport = await fullAudit("./path/to/skill", {
  format: "json",
  skipSandbox: false,
});
```

### Threat Scoring

Every scanned skill receives a composite score from 0-100:

| Score | Level | Action |
|-------|-------|--------|
| 0-25 | SAFE | Auto-approve in sandbox |
| 26-50 | CAUTION | Show warnings, require user confirmation |
| 51-75 | DANGEROUS | Block by default, require manual override |
| 76-100 | CRITICAL | Strong block with detailed findings |

### What It Detects

**Static Analysis:**
- `eval()`, `exec()`, `os.system()` calls
- Base64-encoded strings (common in obfuscated payloads)
- Outbound network calls to unknown domains
- File system access outside skill directory
- Environment variable / secret harvesting

**Dependency Scanning:**
- Known vulnerable versions (CVE matching)
- Typosquatting detection (Levenshtein distance from popular packages)
- Reputation scoring (download count, age, maintainer history)

**Permission Mapping:**
- Tools the skill registers
- System resources it requests (network, filesystem, env vars)
- Execution context (sandbox, host, node)

### Sandbox Policies

Guardian enforces three policy levels based on threat score:

- **STRICT** — Read-only filesystem, no network, no env vars, 30s timeout
- **MODERATE** — Limited network (whitelisted domains), read-only mount, 60s timeout
- **PERMISSIVE** — Full network, read-write mount, 120s timeout

---

## Validator (Verifier)

**Package:** `@crabman/validator`
**Dependencies:** None (zero runtime dependencies — Node.js built-ins only)

Verifier eliminates agent hallucination by providing secondary, evidence-based verification that actions actually completed. Every check collects cryptographic evidence, supports configurable retries with exponential backoff, and logs to an append-only audit trail.

### API

```typescript
import { verify, verifyBatch, getAuditTrail } from "@crabman/validator";

// Single verification
const report = await verify({
  id: "v-1",
  action: "Deploy config update",
  check: {
    type: "file",
    path: "/app/config.json",
    contentMatch: /"status":\s*"on"/,
  },
  retries: 3,
  retryDelayMs: 1000,
}, { format: "markdown" });

// Batch verification
const batchReport = await verifyBatch([
  {
    id: "v-1",
    action: "Config file updated",
    check: { type: "file", path: "/app/config.json", contentMatch: '"enabled": true' },
  },
  {
    id: "v-2",
    action: "API returns 200",
    check: { type: "api", url: "https://api.example.com/health", expectedStatus: 200 },
  },
  {
    id: "v-3",
    action: "Service is running",
    check: { type: "command", command: "systemctl", args: ["is-active", "nginx"] },
  },
], { format: "json" });

// Export audit trail
const trail = getAuditTrail("json"); // or "csv"
```

### Check Types

#### File Check
Verify file existence, content, SHA-256 hash, and size bounds.

```typescript
{
  type: "file",
  path: "/app/config.json",
  shouldExist: true,           // default: true
  contentMatch: "enabled",     // string or RegExp
  hash: "a1b2c3...",          // expected SHA-256
  minSize: 1,                  // bytes
  maxSize: 10000,              // bytes
}
```

#### API Check
Verify HTTP response status, body content, and JSON values at arbitrary paths.

```typescript
{
  type: "api",
  url: "https://api.example.com/users/1",
  method: "GET",                      // default: GET
  headers: { Authorization: "Bearer ..." },
  expectedStatus: [200, 201],         // number or number[]
  bodyMatch: /\"created\":\s*true/,   // string or RegExp
  jsonPath: "data.items[0].id",       // dot-notation with array indices
  expectedValue: 42,                  // deep equality check
}
```

#### Command Check
Verify process exit code and stdout content. Uses `execFile` when `args` are provided (safe from shell injection), falls back to `exec` for shell syntax.

```typescript
{
  type: "command",
  command: "git",
  args: ["status", "--porcelain"],   // optional: uses execFile (no shell)
  expectedExitCode: 0,               // default: 0
  outputMatch: /^$/,                 // string or RegExp against stdout
  timeoutMs: 5000,                   // default: 10000
}
```

#### State Check
Verify arbitrary state with a sync or async predicate function.

```typescript
{
  type: "state",
  description: "database connection is alive",
  fn: async () => {
    const result = await db.ping();
    return result.ok;
  },
}
```

#### Composite Check
Chain multiple checks with AND (`all`) or OR (`any`) logic. Short-circuits on first failure/success respectively.

```typescript
{
  type: "composite",
  mode: "all",   // or "any"
  checks: [
    { type: "file", path: "/app/config.json" },
    { type: "command", command: "systemctl", args: ["is-active", "nginx"] },
    { type: "api", url: "https://localhost:8080/health", expectedStatus: 200 },
  ],
}
```

### Retry Behavior

When `retries > 0`, failed checks are retried with exponential backoff:

```
delay = baseDelayMs * 2^attempt [+ jitter(0-50%)]

Attempt 1: immediate
Attempt 2: 1000ms delay
Attempt 3: 2000ms delay
Attempt 4: 4000ms delay
```

Every attempt is recorded in the audit trail with timestamp, duration, and error details.

### Evidence Collection

Every verification collects:

| Field | Description |
|-------|-------------|
| **Timestamp** | ISO 8601 when evidence was captured |
| **Method** | Which verifier type produced the evidence |
| **Snapshot** | First 1024 characters of content (file body, stdout, API response) |
| **Hash** | SHA-256 of verified content |
| **Metadata** | Type-specific data (file size, HTTP status, exit code, timing) |

### Audit Trail

Append-only log recording every action, verification, retry, and failure. Persists for the session lifetime.

```typescript
// Export as JSON
const json = getAuditTrail("json");

// Export as CSV
const csv = getAuditTrail("csv");
// → id,timestamp,type,action,detail,verificationId,result
```

### Report Formats

**Markdown** — Full table with ID, action, status, attempts, duration, and evidence hash:

```markdown
# Verification Report

| ID | Action | Status | Attempts | Duration | Evidence |
|---|---|---|---|---|---|
| v-1 | Config updated | PASS | 1 | 12ms | hash: a1b2c3d4... |
| v-2 | API healthy | FAIL | 3 | 4521ms | api |

## Summary
- **Total:** 2
- **Passed:** 1
- **Failed:** 1
- **Pass rate:** 50%
```

**JSON** — Machine-readable with full result objects and pass rate.

**Summary** — One-liner: `1/2 passed (50% pass rate)`

---

## Team Memory (Hive)

> Status: **Planned** — P1 priority

Shared context pool with RBAC for multi-agent collaboration. Agents share memory but with strict access controls, encrypted key vaults, and audit logging.

**Planned features:**
- Shared USER.md management across agent instances
- Role-based key access (admin, finance, social-media, support, developer)
- AES-256-GCM encrypted memory pools
- Pluggable transport: file-based, SQLite, Redis
- PII scrubbing before shared storage
- Conflict resolution for concurrent writes

---

## Physical Bridge (Wire)

> Status: **Planned** — P1 priority

Direct USB/Bluetooth/serial hardware control without cloud middleware. Designed for edge AI, IoT, and industrial automation.

**Planned features:**
- USB HID device enumeration and communication
- Bluetooth LE scanning and GATT operations
- Serial/UART port management and data transfer
- Modbus protocol for industrial devices
- Safety layer: rate limiting, permission guard, watchdog timer
- Native bindings via Rust/N-API

---

## Technical Details

### TypeScript Configuration

- **Target:** ES2022
- **Module:** Node16 (ESM-compatible)
- **Strict mode** enabled
- Source maps and declaration files generated
- Each skill extends the root `tsconfig.json`

### Testing

All skills use [Vitest](https://vitest.dev) with a 10-second test timeout.

| Skill | Test Files | Tests | Status |
|-------|-----------|-------|--------|
| Security Auditor | 10 | 309 | Passing |
| Validator | 11 | 173 | Passing |
| **Total** | **21** | **482** | **Passing** |

Test strategies:
- **File verifier:** Real fixture files with known content/hashes
- **API verifier:** `vi.stubGlobal("fetch", mockFn)` with cleanup
- **Command verifier:** Real commands (`echo`, `true`, `false`)
- **State verifier:** Controlled sync/async predicates
- **Composite verifier:** Mock dispatcher returning controlled outcomes
- **Retry handler:** `vi.useFakeTimers()` for exponential backoff without real delays
- **Integration:** Full `verify()` / `verifyBatch()` / `getAuditTrail()` against real fixtures

### Monorepo

Crabman uses npm workspaces. Each skill is an independent package under `skills/`:

```json
{
  "workspaces": ["skills/*"]
}
```

Skills are independently buildable, testable, and publishable to ClawHub.

---

## Development

```bash
# Install all dependencies
npm install

# Run tests for a specific skill
npm run test --workspace=@crabman/security-auditor
npm run test --workspace=@crabman/validator

# Build all skills
npm run build

# Type-check without emitting
npm run lint

# Package for ClawHub distribution
npm run package --workspace=@crabman/security-auditor
```

---

## Security Notice

Crabman was born from the ClawHavoc crisis. Every dependency is vetted. The Validator skill has **zero runtime dependencies**. All skills must pass Guardian's own security audit before publishing. When contributing, never commit secrets, and always verify dependencies against known-bad lists.

---

## License

MIT
