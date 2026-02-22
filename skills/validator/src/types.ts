// ── Status ────────────────────────────────────────────────────────────

export type VerificationStatus =
  | "pending"
  | "passed"
  | "failed"
  | "retrying"
  | "skipped";

// ── Check Configs ────────────────────────────────────────────────────

export interface FileCheck {
  type: "file";
  path: string;
  shouldExist?: boolean;
  contentMatch?: string | RegExp;
  hash?: string;
  minSize?: number;
  maxSize?: number;
}

export interface ApiCheck {
  type: "api";
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  expectedStatus?: number | number[];
  bodyMatch?: string | RegExp;
  jsonPath?: string;
  expectedValue?: unknown;
}

export interface CommandCheck {
  type: "command";
  command: string;
  args?: string[];
  expectedExitCode?: number;
  outputMatch?: string | RegExp;
  timeoutMs?: number;
}

export interface StateCheck {
  type: "state";
  description: string;
  fn: () => boolean | Promise<boolean>;
}

export interface CompositeCheck {
  type: "composite";
  mode: "all" | "any";
  checks: CheckConfig[];
}

export type CheckConfig =
  | FileCheck
  | ApiCheck
  | CommandCheck
  | StateCheck
  | CompositeCheck;

// ── Verification Request / Result ────────────────────────────────────

export interface VerificationRequest {
  id: string;
  action: string;
  check: CheckConfig;
  retries?: number;
  retryDelayMs?: number;
  timeoutMs?: number;
}

export interface VerificationOutcome {
  passed: boolean;
  detail: string;
  error?: string;
  snapshot?: string;
  hash?: string;
  metadata?: Record<string, unknown>;
}

export interface VerificationResult {
  id: string;
  action: string;
  status: VerificationStatus;
  attempts: AttemptRecord[];
  evidence: Evidence;
  startedAt: string;
  completedAt: string;
  duration: number;
}

export interface AttemptRecord {
  attemptNumber: number;
  status: "passed" | "failed";
  timestamp: string;
  duration: number;
  error?: string;
  detail?: string;
}

// ── Evidence ─────────────────────────────────────────────────────────

export interface Evidence {
  timestamp: string;
  method: string;
  snapshot?: string;
  hash?: string;
  metadata?: Record<string, unknown>;
}

// ── Audit ────────────────────────────────────────────────────────────

export type AuditEntryType =
  | "action"
  | "verification"
  | "retry"
  | "failure";

export interface AuditEntry {
  id: string;
  timestamp: string;
  type: AuditEntryType;
  action: string;
  detail: string;
  verificationId?: string;
  result?: VerificationStatus;
}

export interface AuditSummary {
  total: number;
  passed: number;
  failed: number;
  retried: number;
}

// ── Retry ────────────────────────────────────────────────────────────

export interface RetryOptions {
  maxRetries: number;
  baseDelayMs: number;
  jitter?: boolean;
}

export interface RetryResult<T> {
  value?: T;
  success: boolean;
  attempts: AttemptRecord[];
  totalDuration: number;
}

// ── Reporting ────────────────────────────────────────────────────────

export type ReportFormat = "markdown" | "json" | "summary";

// ── Dispatcher (used by composite-verifier to avoid circular deps) ──

export type CheckDispatcher = (
  check: CheckConfig,
) => Promise<VerificationOutcome>;
