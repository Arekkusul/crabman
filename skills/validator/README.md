# Verifier — State Verification Skill

Eliminates agent hallucination by providing evidence-based verification that actions actually completed. Every check collects cryptographic evidence (SHA-256 hashes, timestamps, snapshots) and logs to an append-only audit trail.

Zero runtime dependencies — uses only Node.js built-ins.

## Install

```bash
npm install @crabman/validator
```

## Usage

```typescript
import { verify, verifyBatch, getAuditTrail } from "@crabman/validator";

// Single verification
const report = await verify({
  id: "v-1",
  action: "Config file updated",
  check: {
    type: "file",
    path: "/app/config.json",
    contentMatch: '"enabled": true',
  },
  retries: 3,
  retryDelayMs: 1000,
}, { format: "markdown" });

// Batch verification
const batch = await verifyBatch([
  { id: "v-1", action: "File exists", check: { type: "file", path: "/app/config.json" } },
  { id: "v-2", action: "API healthy", check: { type: "api", url: "https://api.example.com/health", expectedStatus: 200 } },
  { id: "v-3", action: "Service running", check: { type: "command", command: "systemctl", args: ["is-active", "nginx"] } },
], { format: "json" });

// Export audit trail
const trail = getAuditTrail("json"); // or "csv"
```

## Check Types

### File
Verify existence, content, SHA-256 hash, and size bounds.

```typescript
{ type: "file", path: "/app/config.json", shouldExist: true, contentMatch: /enabled/, hash: "a1b2c3...", minSize: 1, maxSize: 10000 }
```

### API
Verify HTTP status, body content, and JSON values at arbitrary paths.

```typescript
{ type: "api", url: "https://api.example.com/users/1", expectedStatus: [200, 201], jsonPath: "data.items[0].id", expectedValue: 42 }
```

### Command
Verify exit code and stdout. Uses `execFile` when `args` are provided (safe from shell injection).

```typescript
{ type: "command", command: "git", args: ["status", "--porcelain"], expectedExitCode: 0, outputMatch: /^$/ }
```

### State
Verify arbitrary state with sync or async predicates.

```typescript
{ type: "state", description: "db is alive", fn: async () => (await db.ping()).ok }
```

### Composite
Chain checks with AND (`all`) or OR (`any`) logic. Short-circuits.

```typescript
{ type: "composite", mode: "all", checks: [
  { type: "file", path: "/app/config.json" },
  { type: "command", command: "systemctl", args: ["is-active", "nginx"] },
] }
```

## Retry Behavior

Failed checks retry with exponential backoff: `delay = baseDelayMs * 2^attempt` with optional 0-50% jitter. Every attempt is recorded in the audit trail.

## Evidence Collection

Every verification collects: ISO 8601 timestamp, verifier method, content snapshot (first 1024 chars), SHA-256 hash, and type-specific metadata.

## Audit Trail

Append-only log of every action, verification, retry, and failure. Exportable as JSON or CSV.

## Requirements

- Node.js 20+

## License

MIT
