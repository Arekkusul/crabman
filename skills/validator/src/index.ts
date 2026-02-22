import { AuditTrail } from "./audit/audit-trail.js";
import {
  runVerification,
  runBatch,
} from "./engine/verification-engine.js";
import { generateReport } from "./reporting/status-reporter.js";
import type {
  ReportFormat,
  VerificationRequest,
} from "./types.js";

// Module-level audit trail persists for session lifetime
const auditTrail = new AuditTrail();

export interface VerifyOptions {
  format?: ReportFormat;
}

/**
 * Run a single verification and return a formatted report.
 */
export async function verify(
  request: VerificationRequest,
  options: VerifyOptions = {},
): Promise<string> {
  const format = options.format || "markdown";
  const result = await runVerification(request, auditTrail);
  const summary = auditTrail.getSummary();
  return generateReport([result], summary, format);
}

/**
 * Run multiple verifications and return a combined report.
 */
export async function verifyBatch(
  requests: VerificationRequest[],
  options: VerifyOptions = {},
): Promise<string> {
  const format = options.format || "markdown";
  const results = await runBatch(requests, auditTrail);
  const summary = auditTrail.getSummary();
  return generateReport(results, summary, format);
}

/**
 * Export the session audit trail as JSON or CSV.
 */
export function getAuditTrail(format: "json" | "csv" = "json"): string {
  return auditTrail.export(format);
}

/**
 * Reset the audit trail (useful for testing).
 */
export function resetAuditTrail(): void {
  auditTrail.clear();
}

// Re-export types and modules for direct access
export type {
  VerificationStatus,
  FileCheck,
  ApiCheck,
  CommandCheck,
  StateCheck,
  CompositeCheck,
  CheckConfig,
  VerificationRequest,
  VerificationOutcome,
  VerificationResult,
  AttemptRecord,
  Evidence,
  AuditEntry,
  AuditEntryType,
  AuditSummary,
  RetryOptions,
  RetryResult,
  ReportFormat,
  CheckDispatcher,
} from "./types.js";
export { verifyFile } from "./checks/file-verifier.js";
export { verifyApi, resolveJsonPath } from "./checks/api-verifier.js";
export { verifyCommand } from "./checks/command-verifier.js";
export { verifyState } from "./checks/state-verifier.js";
export { verifyComposite } from "./checks/composite-verifier.js";
export { dispatchCheck, runVerification, runBatch } from "./engine/verification-engine.js";
export { withRetry, computeDelay } from "./engine/retry-handler.js";
export { collectEvidence, hashContent, truncateSnapshot } from "./engine/evidence-collector.js";
export { AuditTrail } from "./audit/audit-trail.js";
export { generateReport } from "./reporting/status-reporter.js";
