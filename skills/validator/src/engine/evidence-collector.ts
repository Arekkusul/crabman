import { createHash } from "node:crypto";
import type { Evidence, VerificationOutcome } from "../types.js";

export function hashContent(content: string): string {
  return createHash("sha256").update(content).digest("hex");
}

export function truncateSnapshot(
  content: string,
  maxLength: number = 1024,
): string {
  if (content.length <= maxLength) return content;
  return content.slice(0, maxLength) + "...[truncated]";
}

export function collectEvidence(
  method: string,
  outcome: VerificationOutcome,
): Evidence {
  return {
    timestamp: new Date().toISOString(),
    method,
    snapshot: outcome.snapshot,
    hash: outcome.hash,
    metadata: outcome.metadata,
  };
}
