import type {
  AuditSummary,
  ReportFormat,
  VerificationResult,
} from "../types.js";

export function generateReport(
  results: VerificationResult[],
  summary: AuditSummary,
  format: ReportFormat,
): string {
  switch (format) {
    case "markdown":
      return generateMarkdown(results, summary);
    case "json":
      return generateJson(results, summary);
    case "summary":
      return generateSummary(summary);
  }
}

function generateMarkdown(
  results: VerificationResult[],
  summary: AuditSummary,
): string {
  const lines: string[] = [];

  lines.push("# Verification Report");
  lines.push("");
  lines.push(`**Generated:** ${new Date().toISOString()}`);
  lines.push("");

  // Results table
  lines.push("## Results");
  lines.push("");
  lines.push("| ID | Action | Status | Attempts | Duration | Evidence |");
  lines.push("|---|---|---|---|---|---|");

  for (const r of results) {
    const status = r.status === "passed" ? "PASS" : "FAIL";
    const duration = `${r.duration}ms`;
    const evidence = r.evidence.hash
      ? `hash: ${r.evidence.hash.slice(0, 8)}...`
      : r.evidence.method;
    lines.push(
      `| ${r.id} | ${r.action} | ${status} | ${r.attempts.length} | ${duration} | ${evidence} |`,
    );
  }

  lines.push("");

  // Summary
  lines.push("## Summary");
  lines.push("");
  const passRate =
    summary.total > 0
      ? ((summary.passed / summary.total) * 100).toFixed(0)
      : "0";
  lines.push(`- **Total:** ${summary.total}`);
  lines.push(`- **Passed:** ${summary.passed}`);
  lines.push(`- **Failed:** ${summary.failed}`);
  lines.push(`- **Retried:** ${summary.retried}`);
  lines.push(`- **Pass rate:** ${passRate}%`);
  lines.push("");

  return lines.join("\n");
}

function generateJson(
  results: VerificationResult[],
  summary: AuditSummary,
): string {
  const passRate =
    summary.total > 0
      ? Number(((summary.passed / summary.total) * 100).toFixed(1))
      : 0;

  return JSON.stringify(
    {
      results,
      summary,
      timestamp: new Date().toISOString(),
      passRate,
    },
    null,
    2,
  );
}

function generateSummary(summary: AuditSummary): string {
  const passRate =
    summary.total > 0
      ? ((summary.passed / summary.total) * 100).toFixed(0)
      : "0";
  return `${summary.passed}/${summary.total} passed (${passRate}% pass rate)`;
}
