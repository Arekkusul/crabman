import { verifyFile } from "../checks/file-verifier.js";
import { verifyApi } from "../checks/api-verifier.js";
import { verifyCommand } from "../checks/command-verifier.js";
import { verifyState } from "../checks/state-verifier.js";
import { verifyComposite } from "../checks/composite-verifier.js";
import { collectEvidence } from "./evidence-collector.js";
import { withRetry } from "./retry-handler.js";
import { AuditTrail } from "../audit/audit-trail.js";
import type {
  CheckConfig,
  VerificationOutcome,
  VerificationRequest,
  VerificationResult,
} from "../types.js";

export function dispatchCheck(
  check: CheckConfig,
): Promise<VerificationOutcome> {
  switch (check.type) {
    case "file":
      return verifyFile(check);
    case "api":
      return verifyApi(check);
    case "command":
      return verifyCommand(check);
    case "state":
      return verifyState(check);
    case "composite":
      return verifyComposite(check, dispatchCheck);
    default: {
      const _exhaustive: never = check;
      throw new Error(`Unknown check type: ${(check as { type: string }).type}`);
    }
  }
}

export async function runVerification(
  request: VerificationRequest,
  audit: AuditTrail,
): Promise<VerificationResult> {
  const startedAt = new Date().toISOString();
  const startTime = Date.now();

  audit.record("action", request.action, `Starting verification ${request.id}`, request.id);

  const retryResult = await withRetry(
    () => dispatchCheck(request.check),
    (outcome) => outcome.passed,
    {
      maxRetries: request.retries ?? 0,
      baseDelayMs: request.retryDelayMs ?? 1000,
    },
  );

  // Record retry entries for each failed attempt that was followed by another
  for (let i = 0; i < retryResult.attempts.length - 1; i++) {
    const attempt = retryResult.attempts[i];
    if (attempt.status === "failed") {
      audit.record(
        "retry",
        request.action,
        `Retry after attempt ${attempt.attemptNumber}: ${attempt.error || "failed"}`,
        request.id,
      );
    }
  }

  const completedAt = new Date().toISOString();
  const status = retryResult.success ? "passed" : "failed";

  // Collect evidence from the last attempt's outcome
  const lastOutcome = retryResult.value ?? {
    passed: false,
    detail: "All attempts failed",
    error: retryResult.attempts[retryResult.attempts.length - 1]?.error,
  };
  const evidence = collectEvidence(request.check.type, lastOutcome);

  // Always record as "verification" so getSummary() counts all results
  audit.record(
    "verification",
    request.action,
    lastOutcome.detail,
    request.id,
    status,
  );

  if (!retryResult.success) {
    audit.record(
      "failure",
      request.action,
      `Verification ${request.id} failed after ${retryResult.attempts.length} attempt(s)`,
      request.id,
      status,
    );
  }

  return {
    id: request.id,
    action: request.action,
    status,
    attempts: retryResult.attempts,
    evidence,
    startedAt,
    completedAt,
    duration: Date.now() - startTime,
  };
}

export async function runBatch(
  requests: VerificationRequest[],
  audit: AuditTrail,
): Promise<VerificationResult[]> {
  const results: VerificationResult[] = [];
  for (const request of requests) {
    results.push(await runVerification(request, audit));
  }
  return results;
}
