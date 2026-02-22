import { describe, it, expect } from "vitest";
import { generateReport } from "../src/reporting/status-reporter.js";
import type { AuditSummary, VerificationResult } from "../src/types.js";

function makeResult(
  id: string,
  status: "passed" | "failed",
  attempts: number = 1,
): VerificationResult {
  return {
    id,
    action: `action-${id}`,
    status,
    attempts: Array.from({ length: attempts }, (_, i) => ({
      attemptNumber: i + 1,
      status: i < attempts - 1 ? ("failed" as const) : status,
      timestamp: new Date().toISOString(),
      duration: 10,
    })),
    evidence: {
      timestamp: new Date().toISOString(),
      method: "state",
      hash: "abc123def456",
    },
    startedAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
    duration: 50,
  };
}

const mixedResults: VerificationResult[] = [
  makeResult("v-1", "passed"),
  makeResult("v-2", "failed", 3),
  makeResult("v-3", "passed", 2),
];

const mixedSummary: AuditSummary = {
  total: 3,
  passed: 2,
  failed: 1,
  retried: 3,
};

describe("generateReport", () => {
  describe("markdown format", () => {
    it("includes header", () => {
      const report = generateReport(mixedResults, mixedSummary, "markdown");
      expect(report).toContain("# Verification Report");
    });

    it("includes results table", () => {
      const report = generateReport(mixedResults, mixedSummary, "markdown");
      expect(report).toContain("| ID | Action | Status |");
      expect(report).toContain("| v-1 |");
      expect(report).toContain("| v-2 |");
    });

    it("shows PASS/FAIL status", () => {
      const report = generateReport(mixedResults, mixedSummary, "markdown");
      expect(report).toContain("PASS");
      expect(report).toContain("FAIL");
    });

    it("shows attempt counts", () => {
      const report = generateReport(mixedResults, mixedSummary, "markdown");
      expect(report).toContain("| 1 |"); // v-1: 1 attempt
      expect(report).toContain("| 3 |"); // v-2: 3 attempts
    });

    it("shows duration", () => {
      const report = generateReport(mixedResults, mixedSummary, "markdown");
      expect(report).toContain("50ms");
    });

    it("truncates hash in evidence column", () => {
      const report = generateReport(mixedResults, mixedSummary, "markdown");
      expect(report).toContain("hash: abc123de...");
    });

    it("includes summary section", () => {
      const report = generateReport(mixedResults, mixedSummary, "markdown");
      expect(report).toContain("## Summary");
      expect(report).toContain("**Total:** 3");
      expect(report).toContain("**Passed:** 2");
      expect(report).toContain("**Failed:** 1");
      expect(report).toContain("**Pass rate:** 67%");
    });

    it("shows evidence method when no hash", () => {
      const noHashResult: VerificationResult = {
        ...makeResult("v-x", "passed"),
        evidence: {
          timestamp: new Date().toISOString(),
          method: "command",
        },
      };
      const report = generateReport(
        [noHashResult],
        { total: 1, passed: 1, failed: 0, retried: 0 },
        "markdown",
      );
      expect(report).toContain("| command |");
    });
  });

  describe("json format", () => {
    it("returns valid JSON", () => {
      const report = generateReport(mixedResults, mixedSummary, "json");
      const parsed = JSON.parse(report);
      expect(parsed).toBeDefined();
    });

    it("includes results array", () => {
      const report = generateReport(mixedResults, mixedSummary, "json");
      const parsed = JSON.parse(report);
      expect(parsed.results).toHaveLength(3);
    });

    it("includes summary", () => {
      const report = generateReport(mixedResults, mixedSummary, "json");
      const parsed = JSON.parse(report);
      expect(parsed.summary.total).toBe(3);
      expect(parsed.summary.passed).toBe(2);
    });

    it("includes passRate", () => {
      const report = generateReport(mixedResults, mixedSummary, "json");
      const parsed = JSON.parse(report);
      expect(parsed.passRate).toBeCloseTo(66.7, 0);
    });

    it("includes timestamp", () => {
      const report = generateReport(mixedResults, mixedSummary, "json");
      const parsed = JSON.parse(report);
      expect(parsed.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    });
  });

  describe("summary format", () => {
    it("returns concise summary string", () => {
      const report = generateReport(mixedResults, mixedSummary, "summary");
      expect(report).toBe("2/3 passed (67% pass rate)");
    });

    it("handles all passed", () => {
      const summary: AuditSummary = {
        total: 5,
        passed: 5,
        failed: 0,
        retried: 0,
      };
      const report = generateReport([], summary, "summary");
      expect(report).toBe("5/5 passed (100% pass rate)");
    });

    it("handles all failed", () => {
      const summary: AuditSummary = {
        total: 3,
        passed: 0,
        failed: 3,
        retried: 2,
      };
      const report = generateReport([], summary, "summary");
      expect(report).toBe("0/3 passed (0% pass rate)");
    });

    it("handles empty results", () => {
      const summary: AuditSummary = {
        total: 0,
        passed: 0,
        failed: 0,
        retried: 0,
      };
      const report = generateReport([], summary, "summary");
      expect(report).toBe("0/0 passed (0% pass rate)");
    });
  });
});
