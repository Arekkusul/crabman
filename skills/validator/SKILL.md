---
name: verifier
version: 0.1.0
description: State verification & truth-checking — confirms agent actions actually occurred
metadata:
  openclaw:
    emoji: "\u2705"
    requires:
      bins: []
      env: []
      config: []
      os:
        - linux
        - darwin
        - win32
---

# Verifier

Eliminates agent hallucination by providing secondary, evidence-based verification that actions actually completed. Every verification collects evidence (hashes, snapshots, timing), supports configurable retries with exponential backoff, and logs to an append-only audit trail.

## Tools

### verify

Run a single verification check and return a formatted report.

**Parameters:**
- `request` (VerificationRequest) — The verification to run
  - `id` (string) — Unique identifier
  - `action` (string) — Human-readable description of what is being verified
  - `check` (CheckConfig) — The check to perform (see Check Types below)
  - `retries` (number, optional) — Max retry attempts (default: 0)
  - `retryDelayMs` (number, optional) — Base delay between retries in ms (default: 1000)
- `options` (object, optional)
  - `format` ("markdown" | "json" | "summary") — Report format (default: "markdown")

**Returns:** Formatted verification report string.

### verifyBatch

Run multiple verification checks sequentially and return a combined report.

**Parameters:**
- `requests` (VerificationRequest[]) — Array of verifications to run
- `options` (object, optional) — Same as `verify`

**Returns:** Combined formatted report string.

### getAuditTrail

Export the session's audit trail.

**Parameters:**
- `format` ("json" | "csv") — Export format (default: "json")

**Returns:** Serialized audit trail.

## Check Types

### file
Verify file existence, content, hash, and size.
```json
{
  "type": "file",
  "path": "/path/to/file",
  "shouldExist": true,
  "contentMatch": "expected content or /regex/",
  "hash": "sha256-hex-string",
  "minSize": 1,
  "maxSize": 10000
}
```

### api
Verify HTTP response status, body, and JSON values.
```json
{
  "type": "api",
  "url": "https://api.example.com/resource",
  "method": "GET",
  "headers": { "Authorization": "Bearer ..." },
  "expectedStatus": 200,
  "bodyMatch": "Success",
  "jsonPath": "data.items[0].id",
  "expectedValue": 1
}
```

### command
Verify command exit code and output.
```json
{
  "type": "command",
  "command": "git",
  "args": ["status", "--porcelain"],
  "expectedExitCode": 0,
  "outputMatch": "",
  "timeoutMs": 5000
}
```

### state
Verify arbitrary state with a predicate function.
```json
{
  "type": "state",
  "description": "database connection is alive",
  "fn": "() => db.ping()"
}
```

### composite
Chain multiple checks with all (AND) or any (OR) logic.
```json
{
  "type": "composite",
  "mode": "all",
  "checks": [
    { "type": "file", "path": "/app/config.json" },
    { "type": "command", "command": "systemctl", "args": ["is-active", "nginx"] }
  ]
}
```

## Evidence Collection

Every verification collects:
- **Timestamp** — ISO 8601 when evidence was captured
- **Method** — Which verifier type produced the evidence
- **Snapshot** — First 1024 characters of content (file body, stdout, API response)
- **Hash** — SHA-256 of verified content
- **Metadata** — Type-specific data (file size, HTTP status, exit code, timing)

## Retry Behavior

When `retries > 0`, failed checks are retried with exponential backoff:
- Delay = `baseDelayMs * 2^attempt`
- Optional jitter adds 0-50% randomness to prevent thundering herd
- Each attempt is recorded in the audit trail
- Maximum 3 retries recommended (per outline.md spec)

## Audit Trail

Append-only log recording:
- Every action started
- Every verification result (passed/failed)
- Every retry attempt
- Every final failure

Exportable as JSON or CSV for compliance and debugging.
