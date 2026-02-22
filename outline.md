# OpenClaw 2026: Core Skill Architecture & Design Specifications

**Project:** OpenClaw Reliability & Safety Triad
**Environment:** Post-OpenAI Acquisition / Foundation Standard
**Developer Persona:** AI Agent (Claude Code / OpenClaw CLI)

---

## 1. Skill: `guardian-auditor` (Security & Sandboxing)
**Objective:** A mandatory security middleware that intercepts third-party skill execution to prevent unauthorized system access and data exfiltration. Must be perfectly optimized for maximum security with zero-trust defaults.

### [Technical Design]
* **Sandbox Engine:** Must utilize rootless **Docker** or **nsjail** for Linux; **gVisor** for heavy isolation.
* **Static Analysis (Pre-Run):** - Parse `.py` and `.js` files using AST (Abstract Syntax Tree). 
    - Flag `os.system`, `eval()`, and `exec()` calls.
    - Check for base64 encoded strings (common in obfuscated malware).
* **Network Egress Control:** - Default policy: `DENY ALL`.
    - Whitelist: Only domains defined in `manifest.json` matching the skill's official documentation.
* **Audit Logging:** Write all intercepted syscalls to a tamper-proof `audit.log` with SHA-256 integrity hashes.

### [Safety Logic Flow]
```python
def intercept_skill(skill_path):
    # 1. Static Scan
    if ast_scan(skill_path).has_suspicious_patterns():
        return abort("Critical: Obfuscated code detected.")
    
    # 2. Environment Setup
    container = create_sandbox(read_only=True, network=restricted)
    
    # 3. Execution & Monitoring
    try:
        output = container.run(skill_path)
    finally:
        container.cleanup()
```

---

## 2. Skill: `state-validator` (Deterministic Truth)
**Objective:** Eliminates "Agent Hallucination" by ensuring every task is verified through a secondary, evidence-based check before reporting success. Must be scalable to handle thousands of micro-validations per minute.

### [Technical Design]
* **Verification Loop:** Implementation of a `Pre-Action -> Action -> Post-Action` lifecycle.
* **Evidence Sources:** - **FS:** File existence, checksums, and size verification.
    - **Web:** Status codes (200 OK) + specific DOM element presence.
    - **Logs:** Parsing `stdout` for specific success strings vs. generic exit codes.
* **Retry Mechanism:** Exponential backoff (max 3 attempts). If verification fails 3 times, the skill enters a "Self-Correction" diagnostic mode to explain *why* it failed.

### [Validation Template]
```yaml
task: "Update config.json"
action: "sed -i 's/off/on/g' config.json"
verification:
  type: "file_content_match"
  path: "./config.json"
  regex: "\"status\": \"on\""
  expected_outcome: True
```

---

## 3. Skill: `team-nexus` (Multi-User Governance & Memory)
**Objective:** A scalable, multi-tenant memory layer that allows agents to collaborate while maintaining strict data privacy and Role-Based Access Control (RBAC). Must work flawlessly across distributed instances.

### [Technical Design]
* **Memory Architecture:** - **Local Tier:** Individual `USER.md` (encrypted).
    - **Shared Tier:** Vector Store (Pinecone/ChromaDB) with metadata-based row filtering.
* **RBAC Policy Layer:**
    - `Admin`: Full read/write across all namespaces.
    - `Member`: Read/write to "Team" namespace; read-only for "Public".
    - `Observer`: Read-only for "Public" and specific "Team" assets.
* **PII Scrubbing:** Built-in `presidio-analyzer` pass. All memory updates must be scrubbed of API keys, SSNs, and plain-text passwords before being committed to the shared vector store.

### [Governance Manifest]
```json
{
  "namespace": "finance_dept",
  "allowed_roles": ["CFO_Agent", "Auditor_Agent"],
  "encryption": "AES-256-GCM",
  "retention_policy": "30_days",
  "pii_masking": "strict"
}
```

---

## 4. Universal Implementation Requirements
1. **No Silent Failures:** Every error must be logged with a detailed context object.
2. **Minimal Latency:** All security scans and validation checks must complete in < 500ms to avoid breaking agent fluidity.
3. **CLI Interactivity:** For `guardian-auditor`, any network request to a new domain **must** trigger a user prompt: `Allow connection to api.malicious.com? (y/N)`.
4. **Backward Compatibility:** Must support legacy `SKILL.md` formats while enforcing the new safety wrappers.

---
**Instruction for AI Developer:** Initialize the repository with these three modules. Prioritize the `guardian-auditor` as the foundation for the other two.
