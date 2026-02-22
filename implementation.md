# Implementation Tracker

> Last updated: 2026-02-22
> Session: Guardian CLI + CI Pipeline + Publishing

---

## Overall Progress

| # | Skill | Codename | Status | Priority |
|---|-------|----------|--------|----------|
| 1 | Security Auditor | Guardian | **Complete** | P0 - Critical |
| 2 | Validator | Verifier | **Complete** | P0 - Critical |
| 3 | Team Memory | Hive | **Not Started** | P1 - High |
| 4 | Physical Bridge | Wire | **Not Started** | P1 - High |

---

## Session Log

### Session 1 — 2026-02-18 (Project Bootstrap)

**What was done:**
- Created project directory structure plan
- Created CLAUDE.md with full project context
- Created this implementation tracker
- Researched OpenClaw ecosystem: 5,700+ skills on ClawHub, 53 bundled skills
- Identified critical gaps: Agent-to-Agent (18 skills), Security trust crisis (12% malicious), no hardware skills

**Decisions made:**
- TypeScript as primary language, Rust for WASM components
- Each skill gets its own directory under `skills/`
- Skills will be published to ClawHub
- Security Auditor is P0 because trust is the #1 ecosystem crisis

**Next steps:**
- [x] Initialize npm project with shared tooling
- [x] Scaffold directory structure for all 4 skills
- [x] Begin Skill 1: Security Auditor implementation
- [ ] Research OpenClaw's Docker sandbox API and WASM runtime capabilities

### Session 2 — 2026-02-22 (Validator "Verifier" Implementation)

**What was done:**
- Full implementation of Skill 2: Validator (codename Verifier)
- Scaffolded `skills/validator/` with package.json, tsconfig.json, vitest.config.ts
- Zero runtime dependencies — uses only Node.js built-ins (fs, crypto, child_process, global fetch)
- Implemented `src/types.ts` with all interfaces per plan (CheckConfig union, VerificationRequest/Result, AuditEntry, RetryOptions, etc.)
- Created test fixtures: sample-files (hello.txt, data.json, empty.txt) and mock-responses (success-200.json, error-404.json, api-list.json)
- Implemented 5 verifiers:
  - `file-verifier.ts` — existence, content match (string/regex), SHA-256 hash, size bounds
  - `api-verifier.ts` — HTTP status (single/array), body match, JSON path resolution (dot notation + array indices)
  - `command-verifier.ts` — exit code check, output match, timeout, execFile (with args) vs exec (shell) modes
  - `state-verifier.ts` — sync/async predicates, truthy/falsy evaluation
  - `composite-verifier.ts` — all/any modes with short-circuit evaluation, injected dispatcher
- Implemented engine layer:
  - `evidence-collector.ts` — SHA-256 hashing, snapshot truncation, evidence assembly
  - `retry-handler.ts` — exponential backoff (baseDelayMs * 2^attempt), optional jitter (0-50%), generic withRetry<T>
  - `verification-engine.ts` — type-based dispatch, retry-wrapped execution, audit recording, sequential batch
- Implemented `audit-trail.ts` — AuditTrail class with record(), getEntries(filter), getSummary(), export(json/csv), clear()
- Implemented `status-reporter.ts` — markdown (table + summary), JSON (results + passRate), summary (one-liner)
- Implemented `index.ts` — verify(), verifyBatch(), getAuditTrail(), resetAuditTrail() + full re-exports
- Created SKILL.md with tool usage documentation per OpenClaw spec
- **173 tests across 11 test files, all passing**
- TypeScript compiles cleanly with `tsc --noEmit` and `tsc`

**Architecture decisions:**
- Followed Guardian's conventions: workspace package, extends root tsconfig, vitest runner
- Only one stateful class (AuditTrail) — justified because audit trail accumulates entries; everything else is pure functions
- Composite verifier takes dispatcher as parameter to avoid circular dependencies with engine
- Engine records "verification" type for all results (pass/fail) so getSummary() counts correctly; separate "failure" entry logged for diagnostics
- Module-level AuditTrail instance in index.ts persists for session lifetime (matches outline.md's append-only log requirement)
- Retry entries logged for failed attempts followed by another attempt (not the final failure itself)

**Alignment with outline.md:**
- Pre-Action → Action → Post-Action lifecycle: verify() runs after agent actions to confirm completion
- Evidence Sources: FS (checksums, size), Web (status codes, JSON path), Logs (stdout parsing) — all implemented
- Retry: Exponential backoff, max 3 retries recommended, configurable per request
- Audit: Append-only log, exportable as JSON/CSV
- < 500ms target: all verifier checks are lightweight; composite checks short-circuit

**Test breakdown:**
| Test file | Tests |
|-----------|-------|
| evidence-collector.test.ts | 12 |
| retry-handler.test.ts | 13 |
| file-verifier.test.ts | 18 |
| api-verifier.test.ts | 22 |
| command-verifier.test.ts | 14 |
| state-verifier.test.ts | 13 |
| composite-verifier.test.ts | 14 |
| audit-trail.test.ts | 19 |
| verification-engine.test.ts | 13 |
| status-reporter.test.ts | 17 |
| integration.test.ts | 18 |
| **Total** | **173** |

**Next steps:**
- [x] Harden Guardian (Session 3)
- [ ] Skill 3: Team Memory (Hive) implementation
- [ ] Skill 4: Physical Bridge (Wire) implementation
- [ ] ClawHub packaging for both Guardian and Verifier
- [ ] Cross-skill meta-verification (run Verifier against Guardian's output)

### Session 3 — 2026-02-22 (Guardian Hardening & Pattern Expansion)

**What was done:**
- Comprehensive hardening of Skill 1: Security Auditor (Guardian) — bug fixes, pattern expansion, sandbox hardening, scoring tightening, report improvements
- Zero new dependencies added
- 42 new tests added (220 → 262 total), all passing
- TypeScript compiles cleanly (`tsc --noEmit` + `tsc`)

**Bug fixes:**
- Fixed Docker stderr capture — `container.logs()` returns multiplexed stream with 8-byte frame headers; added `demuxLogs()` to properly separate stdout/stderr (previously all stderr was silently discarded)
- Fixed silent error swallowing — replaced empty `catch {}` in sandbox execution with error capture to `report.sandboxError`
- Added `validateSkillPath()` — input validation for non-empty string, path existence, is-directory check with descriptive error messages

**Static analyzer — 9 new attack patterns:**
- 4 CRITICAL: prototype-pollution, vm-escape, indirect-eval (Function constructor), hex-encoded payloads
- 3 HIGH: obfuscated-require (string concatenation), require.resolve deep traversal, path traversal (__dirname escapes)
- 2 MEDIUM: obfuscated code (var _0x patterns), WebAssembly execution
- Added ReDoS protection: `MAX_LINE_LENGTH = 10_000` guard skips regex on long lines
- Fixed outbound-network regex: `[\s\S]*?` → `[^}]*?` to prevent catastrophic backtracking

**Sandbox policy engine hardening:**
- Changed localhost policy from `network: "host"` to `network: "bridge"` (host mode defeats restriction purpose)
- Added Docker security flags per policy level:
  - STRICT: `CapDrop: ["ALL"]`, `SecurityOpt: ["no-new-privileges:true"]`, `User: "65534:65534"` (nobody)
  - MODERATE: targeted cap drops (NET_RAW, SYS_ADMIN, SYS_PTRACE, MKNOD) + no-new-privileges
  - PERMISSIVE: minimal cap drops (SYS_ADMIN, SYS_PTRACE) + no-new-privileges
- Expanded env filtering: added STRIPE_, TWILIO_, SLACK_, SENDGRID_, SUPABASE_, FIREBASE_, DATABASE_URL, REDIS_URL, MONGODB_URI, POSTGRES_, *_DSN, *CREDENTIAL

**Dependency checker improvements:**
- Added `analyzeLockfile()` — scans package-lock.json (v2/v3), yarn.lock, pnpm-lock.yaml for blocklisted transitive dependencies
- Proportional typosquat threshold: names ≤5 chars → max distance 1, names ≥6 chars → max distance 2 (reduces false positives)
- Expanded blocklist with ~30 more known-malicious packages (getcookies, mongose, discordi.js, crossenv, d3.js, jquery.js, etc.)
- Fixed requirements.txt parsing: handles extras syntax (`[security]`), conditional markers (`;`), inline comments

**Threat scorer tightening:**
- Bonus capping: bonuses cannot reduce score by more than 30% of raw (pre-bonus) score
- Finding chain amplifiers: reverse-shell + credential-theft → +10, known-malicious + lifecycle-script → +10, encoded-execution + remote-code-execution → +5
- Added `chainBonus` to score breakdown

**Report generator improvements:**
- Attestation footer: `*Scanned by guardian v0.1.0 on ... (Node v20.x, linux-x64, 42ms)*`
- Truncation indicator: `... (truncated, N chars omitted)` for stdout/stderr > 2000 chars
- Stderr section: `**Stderr:**` block when stderr is non-empty (now possible after demux fix)
- Sandbox error section: renders `sandboxError` when present
- New recommendations: prototype pollution, VM escape, obfuscated code, coordinated attack chains, sandbox failures

**New fixture — evasive-skill:**
- `SKILL.md` — valid frontmatter (clean)
- `package.json` — clean direct dep (zod) + `package-lock.json` with transitive `getcookies` (blocklisted)
- `index.ts` — prototype pollution, VM escape, Function constructor, hex payload, obfuscated require, path traversal, obfuscated code, WebAssembly

**Test breakdown (42 new tests):**
| Test file | New tests |
|-----------|-----------|
| static-analyzer.test.ts | 10 (9 patterns + ReDoS guard) |
| policy-engine.test.ts | 6 (cap-drop, seccomp, user, env filtering) |
| dependency-checker.test.ts | 2 (lockfile analysis, proportional typosquat) |
| threat-scorer.test.ts | 5 (bonus capping, 4 chain amplifiers) |
| docker-wrapper.test.ts | 2 (multiplexed demux, plain text fallback) |
| report-generator.test.ts | 8 (attestation, truncation, stderr, sandbox error, recommendations) |
| integration.test.ts | 7 (evasive-skill pipeline, input validation) |
| **Total** | **42** |

**Issues encountered and resolved:**
- Policy engine test expected `"host"` but got `"bridge"` — intentional change, updated test
- Threat scorer bonus tests failed due to new 30% capping — adjusted test expectations with comments
- Missing `chainBonus` field in test helpers — added to makeScore/makeReport helpers
- Obfuscated-require regex didn't match fixture `require('' + ...)` — fixed regex to handle complete string literal before `+`

**Next steps:**
- [x] Guardian CLI + CI pipeline + publishing (Session 4)
- [ ] Skill 3: Team Memory (Hive) implementation
- [ ] Skill 4: Physical Bridge (Wire) implementation
- [ ] ClawHub packaging for Verifier
- [ ] Cross-skill meta-verification

### Session 4 — 2026-02-22 (Guardian CLI + CI Pipeline + Publishing)

**What was done:**
- Added `guardian` CLI binary with full command-line interface
- Zero new runtime dependencies — uses `node:util` parseArgs (stable in Node 18.11+)
- Refactored `index.ts`: extracted `scanRaw()` and `fullAuditRaw()` returning `ScanReport` objects; existing `scan()` and `fullAudit()` become thin wrappers (non-breaking)
- Created `src/cli-args.ts`: argument parsing with validation, `BAND_ORDER` for threshold comparison, `parseEnvFlags()` for KEY=VALUE splitting
- Created `src/cli-format.ts`: ANSI color helpers respecting `NO_COLOR`/`FORCE_COLOR`/TTY, help text, version text, error formatting, `bandExceedsThreshold()` for exit code logic
- Created `src/cli.ts`: shebang entry point dispatching scan/sandbox/report commands with proper exit codes (0=pass, 1=fail, 2=error)
- Updated `package.json`: added `bin`, `files`, `exports`, `postbuild` (chmod +x), `self-scan`, `package` scripts
- 47 new tests (262 → 309 total), all passing
- TypeScript compiles cleanly (`tsc --noEmit` + `tsc`)
- `npm run package` produces `.tgz` tarball (39.7 kB)

**CLI exit codes:**
- `0` — passed: band severity below threshold
- `1` — failed: band severity meets or exceeds threshold
- `2` — error: invalid args, missing path, Docker unavailable, etc.

**New files:**
| File | Purpose |
|------|---------|
| `src/cli-args.ts` | Arg parsing with `node:util` parseArgs, validation |
| `src/cli-format.ts` | ANSI colors, help/version/error text, threshold logic |
| `src/cli.ts` | CLI entry point — wires args, library, exit codes |
| `tests/cli-args.test.ts` | 28 tests for arg parsing |
| `tests/cli-format.test.ts` | 19 tests for formatting and threshold logic |

**Verified:**
- `guardian --help` — shows help text
- `guardian --version` — shows `guardian v0.1.0`
- `guardian scan fixtures/safe-skill` — SAFE band, exit 0
- `guardian scan fixtures/malicious-skill` — CRITICAL band, exit 1
- `guardian scan fixtures/safe-skill -f json` — valid JSON output
- `guardian scan fixtures/safe-skill -t SAFE` — exit 1 (SAFE >= SAFE)
- `npm run package` — produces `.tgz` tarball

**Design note:** `self-scan` is a standalone script (not chained into `package`) because the development directory includes intentionally malicious test fixtures that correctly trigger findings. Self-scan is useful for CI when pointed at other skill directories.

**Next steps:**
- [ ] Skill 3: Team Memory (Hive) implementation
- [ ] Skill 4: Physical Bridge (Wire) implementation
- [ ] ClawHub packaging for Verifier
- [ ] Cross-skill meta-verification

---

## Skill 1: Security Auditor ("Guardian")

### Architecture

```
security-auditor/
├── SKILL.md                    # OpenClaw skill definition
├── src/
│   ├── index.ts                # Skill entry point, scanRaw/fullAuditRaw, attestation
│   ├── types.ts                # All interfaces (ScanReport, DockerRunFlags, etc.)
│   ├── cli.ts                  # CLI entry point (shebang, exit codes)
│   ├── cli-args.ts             # Arg parsing with node:util parseArgs
│   ├── cli-format.ts           # ANSI colors, help/version text, threshold logic
│   ├── scanner/
│   │   ├── static-analyzer.ts  # 22 attack patterns + ReDoS guard
│   │   ├── dependency-checker.ts # Blocklist, typosquat, lockfile analysis
│   │   └── permission-mapper.ts # Maps what permissions a skill requests
│   ├── sandbox/
│   │   ├── docker-wrapper.ts   # Docker sandbox + demuxLogs + security flags
│   │   ├── wasm-wrapper.ts     # WASM sandbox execution (fallback)
│   │   └── policy-engine.ts    # Policy levels with cap-drop/seccomp/user
│   ├── scoring/
│   │   └── threat-scorer.ts    # 0-100 scoring, bonus cap, chain amplifiers
│   └── reporting/
│       └── report-generator.ts # Markdown/JSON/summary + attestation
├── tests/                      # 309 tests across 10 test files
│   ├── static-analyzer.test.ts
│   ├── dependency-checker.test.ts
│   ├── permission-mapper.test.ts
│   ├── docker-wrapper.test.ts
│   ├── policy-engine.test.ts
│   ├── threat-scorer.test.ts
│   ├── report-generator.test.ts
│   ├── integration.test.ts
│   ├── cli-args.test.ts
│   └── cli-format.test.ts
└── fixtures/
    ├── safe-skill/             # Known-good skill for testing
    ├── suspicious-skill/       # Medium-risk skill for testing
    ├── malicious-skill/        # Known-bad skill for testing
    └── evasive-skill/          # Modern evasion techniques for testing
```

### Core Features (MVP)

1. **Static Analysis** — Parse SKILL.md and source files for:
   - Outbound network calls to unknown domains
   - File system access outside skill directory
   - Environment variable / secret harvesting
   - Obfuscated code patterns
   - Known malicious signatures (from ClawHavoc database)

2. **Dependency Scanning** — Check package.json / requirements.txt against:
   - Known vulnerable versions (CVE databases)
   - Typosquatting detection (Levenshtein distance from popular packages)
   - Reputation scoring (download count, age, maintainer history)

3. **Permission Mapping** — Extract and display:
   - What tools the skill registers
   - What system resources it requests (network, filesystem, env vars)
   - What execution context it targets (sandbox, host, node)

4. **Threat Scoring** — Composite score (0-100):
   - 0-30: Safe (auto-approve in sandbox)
   - 31-60: Caution (show warnings, require user confirmation)
   - 61-100: Dangerous (block by default, require manual override)

5. **Sandbox Wrapping** — If score is acceptable:
   - Spin up ephemeral Docker container with minimal permissions
   - Mount skill in read-only mode
   - Capture all network/filesystem activity
   - Kill container on policy violation

### Implementation Status

- [x] Project scaffolding
- [x] SKILL.md definition
- [x] Static analyzer — pattern matching engine
- [x] Static analyzer — SKILL.md parser
- [x] Dependency checker — CVE lookup
- [x] Dependency checker — typosquat detection
- [x] Permission mapper
- [x] Threat scorer — scoring algorithm
- [x] Docker wrapper — container lifecycle
- [x] Docker wrapper — policy enforcement
- [ ] WASM wrapper (stretch goal)
- [x] Report generator
- [x] Unit tests (309 total)
- [x] Integration tests with fixture skills (4 fixtures)
- [x] Hardening pass: bugs, patterns, sandbox, scoring, reporting (Session 3)
- [x] CLI binary with CI exit codes (Session 4)
- [x] npm packaging — bin, files, exports, tarball (Session 4)

---

## Skill 2: Validator ("Verifier")

### Architecture

```
validator/
├── SKILL.md
├── package.json
├── tsconfig.json
├── vitest.config.ts
├── src/
│   ├── index.ts                      # verify(), verifyBatch(), getAuditTrail()
│   ├── types.ts                      # All interfaces
│   ├── checks/
│   │   ├── file-verifier.ts          # File existence, content, hash, size
│   │   ├── api-verifier.ts           # HTTP status, body, JSON path matching
│   │   ├── command-verifier.ts       # Exit code, stdout matching
│   │   ├── state-verifier.ts         # Custom predicate functions
│   │   └── composite-verifier.ts     # Chain checks (all/any mode)
│   ├── engine/
│   │   ├── verification-engine.ts    # Core orchestration, dispatch
│   │   ├── retry-handler.ts          # Exponential backoff retry
│   │   └── evidence-collector.ts     # Timestamps, hashes, snapshots
│   ├── audit/
│   │   └── audit-trail.ts            # Append-only log
│   └── reporting/
│       └── status-reporter.ts        # Markdown/JSON/summary reports
├── tests/                            # 11 test files, 173 tests
└── fixtures/
    ├── sample-files/
    └── mock-responses/
```

### Core Features (MVP)

1. **Post-Action Verification** — After any agent action, trigger a check:
   - Email: Check sent folder, verify recipient, confirm attachments
   - Files: Verify file exists, check contents match expectations
   - API: Confirm response status codes, verify state changes
   - Database: Query to confirm writes succeeded

2. **Evidence Collection** — For each verified action, capture:
   - Timestamp of verification
   - Method used to verify
   - Screenshot/snapshot of state (where applicable)
   - Hash of verified content

3. **Retry Logic** — When verification fails:
   - Configurable retry count (default: 3)
   - Exponential backoff
   - Alternative action paths
   - User notification on final failure

4. **Audit Trail** — Append-only log:
   - Every action attempted
   - Every verification result
   - Every retry attempt
   - Exportable as JSON/CSV

### Implementation Status

- [x] Project scaffolding (package.json, tsconfig.json, vitest.config.ts)
- [x] SKILL.md definition
- [x] Types — all interfaces (types.ts)
- [x] Fixtures — sample-files/ and mock-responses/
- [x] Evidence collector — hashContent, truncateSnapshot, collectEvidence
- [x] Retry handler — withRetry with exponential backoff + jitter
- [x] File verifier — existence, content match, hash, size bounds
- [x] API verifier — status codes, body match, JSON path resolution
- [x] Command verifier — exit code, output match, timeout, execFile/exec modes
- [x] State verifier — sync/async predicates, truthy/falsy evaluation
- [x] Composite verifier — all/any modes with short-circuit
- [x] Audit trail — AuditTrail class with record, filter, summary, export (JSON/CSV)
- [x] Verification engine — dispatchCheck, runVerification, runBatch
- [x] Status reporter — markdown, JSON, summary formats
- [x] Entry point — verify(), verifyBatch(), getAuditTrail() exports
- [x] Unit tests — 155 tests across 10 test files
- [x] Integration tests — 18 tests covering full workflows
- [x] Build verification — tsc --noEmit + tsc compile + all 173 tests passing
- [ ] ClawHub packaging

---

## Skill 3: Team Memory ("Hive")

### Architecture

```
team-memory/
├── SKILL.md
├── src/
│   ├── index.ts
│   ├── memory/
│   │   ├── shared-pool.ts       # Shared memory pool management
│   │   ├── memory-sync.ts       # Sync between agent instances
│   │   └── conflict-resolver.ts # Handle concurrent writes
│   ├── auth/
│   │   ├── rbac-engine.ts       # Role-based access control
│   │   ├── role-definitions.ts  # Predefined roles (finance, social, admin)
│   │   └── key-vault.ts         # Encrypted secrets per role
│   ├── governance/
│   │   ├── policy-enforcer.ts   # Access policy enforcement
│   │   └── audit-logger.ts      # Who accessed what and when
│   └── transport/
│       ├── file-transport.ts    # File-based sync (local)
│       ├── redis-transport.ts   # Redis-based sync (networked)
│       └── sqlite-transport.ts  # SQLite-based sync (single machine)
├── tests/
└── fixtures/
```

### Core Features (MVP)

1. **Shared Memory Pool** — Unified context store:
   - Merged USER.md management across agents
   - Key-value store for shared state
   - Namespaced sections (per-agent vs shared)
   - Conflict resolution for concurrent writes (last-write-wins or merge)

2. **RBAC (Role-Based Access Control)**:
   - Predefined roles: admin, finance, social-media, support, developer
   - Custom role definitions
   - Per-key access policies (read/write/deny)
   - API key isolation (Finance Agent can't see Social Media API keys)

3. **Encrypted Key Vault**:
   - AES-256 encryption at rest
   - Role-scoped decryption
   - Key rotation support
   - Audit trail for all key access

4. **Transport Layer** (pluggable):
   - File-based: Simple, works out of the box, single machine
   - SQLite: Better concurrency, still single machine
   - Redis: Networked, real-time sync across machines

### Implementation Status

- [ ] Project scaffolding
- [ ] SKILL.md definition
- [ ] Shared memory pool — data model
- [ ] Shared memory pool — read/write operations
- [ ] Memory sync — file transport
- [ ] Memory sync — SQLite transport
- [ ] RBAC engine — role definitions
- [ ] RBAC engine — access control checks
- [ ] Key vault — encryption/decryption
- [ ] Policy enforcer
- [ ] Audit logger
- [ ] Redis transport (stretch goal)
- [ ] Conflict resolution
- [ ] Unit tests
- [ ] Integration tests
- [ ] ClawHub packaging

---

## Skill 4: Physical Bridge ("Wire")

### Architecture

```
physical-bridge/
├── SKILL.md
├── src/
│   ├── index.ts
│   ├── protocols/
│   │   ├── usb-hid.ts          # USB HID device communication
│   │   ├── bluetooth-le.ts     # Bluetooth Low Energy scanning & commands
│   │   ├── serial-uart.ts      # Serial/UART communication
│   │   └── modbus.ts           # Modbus protocol (industrial)
│   ├── devices/
│   │   ├── device-registry.ts  # Discovered device catalog
│   │   ├── device-driver.ts    # Abstract driver interface
│   │   └── auto-detect.ts      # Auto-detection of connected devices
│   ├── sensors/
│   │   ├── sensor-reader.ts    # Generic sensor data ingestion
│   │   ├── thermal-camera.ts   # Thermal camera integration
│   │   └── environmental.ts    # Temp, humidity, pressure sensors
│   └── safety/
│       ├── rate-limiter.ts     # Prevent command flooding
│       ├── permission-guard.ts # Explicit user consent for hardware access
│       └── watchdog.ts         # Kill switch for runaway commands
├── native/                     # Native bindings (Rust/C via N-API)
│   ├── usb-binding/
│   └── bluetooth-binding/
├── tests/
└── fixtures/
```

### Core Features (MVP)

1. **USB HID Communication**:
   - Enumerate connected USB devices
   - Send/receive HID reports
   - Support for common device classes (keyboards, mice, custom HID)
   - Raw USB bulk transfer for custom protocols

2. **Bluetooth LE**:
   - Scan for nearby BLE devices
   - Connect and discover services/characteristics
   - Read/write GATT characteristics
   - Subscribe to notifications

3. **Serial/UART**:
   - List available serial ports
   - Configure baud rate, parity, stop bits
   - Send/receive data
   - Line-based and raw binary modes

4. **Safety Layer** (critical for hardware):
   - Explicit user consent before any hardware command
   - Rate limiting to prevent command flooding
   - Watchdog timer — auto-disconnect on timeout
   - Hardware-specific limits (max voltage, current, etc.)

### Implementation Status

- [ ] Project scaffolding
- [ ] SKILL.md definition
- [ ] Device registry — enumeration
- [ ] USB HID — native binding
- [ ] USB HID — TypeScript wrapper
- [ ] Serial/UART — port management
- [ ] Serial/UART — data transfer
- [ ] Bluetooth LE — scanning
- [ ] Bluetooth LE — GATT operations
- [ ] Safety layer — permission guard
- [ ] Safety layer — rate limiter
- [ ] Safety layer — watchdog
- [ ] Sensor reader — generic interface
- [ ] Modbus protocol (stretch goal)
- [ ] Unit tests
- [ ] Integration tests (requires hardware)
- [ ] ClawHub packaging

---

## Dependencies & Shared Libraries

### Planned shared packages

- `@crabman/common` — Shared types, utilities, logging
- `@crabman/testing` — Test helpers, mock OpenClaw environment

### External dependencies (vetted)

| Package | Purpose | Used by |
|---------|---------|---------|
| dockerode | Docker API client | Security Auditor |
| node-hid | USB HID access | Physical Bridge |
| noble/bleno | BLE communication | Physical Bridge |
| serialport | Serial port access | Physical Bridge |
| better-sqlite3 | SQLite for memory pools | Team Memory |
| ioredis | Redis client | Team Memory |

---

## Risks & Mitigations

| Risk | Mitigation |
|------|-----------|
| Docker not installed on user machine | Fall back to WASM sandbox; clear error messages |
| Hardware permissions (Linux udev rules) | Include setup scripts and documentation |
| RBAC bypass via direct file access | Encrypt memory pool at rest |
| BLE scanning requires root on Linux | Document capability requirements, provide udev rules |
| ClawHub rejection due to native deps | Provide pure-JS fallbacks where possible |

---

## Notes for Future Sessions

- Start with Security Auditor — it's the highest impact and builds trust for our other skills
- The Validator can be tested against the Security Auditor (meta-verification)
- Team Memory's file transport should work first before adding Redis/SQLite
- Physical Bridge requires actual hardware for integration testing; plan for CI mocking
