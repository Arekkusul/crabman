import type { ReportFormat, ScanReport } from "../types.js";

export function generateReport(report: ScanReport, format: ReportFormat): string {
  switch (format) {
    case "json":
      return generateJsonReport(report);
    case "summary":
      return generateSummaryReport(report);
    case "markdown":
    default:
      return generateMarkdownReport(report);
  }
}

function generateSummaryReport(report: ScanReport): string {
  const { threatScore, findings, dependencyFindings } = report;
  const totalFindings = findings.length + dependencyFindings.length;
  const criticals = findings.filter(f => f.severity === "CRITICAL").length +
    dependencyFindings.filter(f => f.severity === "CRITICAL").length;

  const bandEmoji: Record<string, string> = {
    SAFE: "[SAFE]",
    CAUTION: "[CAUTION]",
    DANGEROUS: "[DANGEROUS]",
    CRITICAL: "[CRITICAL]",
  };

  return `${bandEmoji[threatScore.band]} ${report.skillName}@${report.skillVersion} — Score: ${threatScore.score}/100 — ${totalFindings} findings (${criticals} critical)`;
}

function generateJsonReport(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

function generateMarkdownReport(report: ScanReport): string {
  const lines: string[] = [];
  const { threatScore, findings, dependencyFindings, permissions, recommendations, sandboxResult } = report;

  // Header
  lines.push(`# Guardian Security Report`);
  lines.push("");
  lines.push(`**Skill:** ${report.skillName}@${report.skillVersion}`);
  lines.push(`**Scanned:** ${report.scanTimestamp}`);
  lines.push("");

  // Threat Score
  const bandLabel: Record<string, string> = {
    SAFE: "SAFE",
    CAUTION: "CAUTION",
    DANGEROUS: "DANGEROUS",
    CRITICAL: "CRITICAL",
  };
  lines.push(`## Threat Score: ${threatScore.score}/100 — ${bandLabel[threatScore.band]}`);
  lines.push("");
  lines.push("| Component | Points |");
  lines.push("|-----------|--------|");
  lines.push(`| Critical findings | +${threatScore.breakdown.criticalFindings} |`);
  lines.push(`| High findings | +${threatScore.breakdown.highFindings} |`);
  lines.push(`| Medium findings | +${threatScore.breakdown.mediumFindings} |`);
  lines.push(`| Low findings | +${threatScore.breakdown.lowFindings} |`);
  lines.push(`| Dependencies | +${threatScore.breakdown.dependencyScore} |`);
  lines.push(`| Permissions | +${threatScore.breakdown.permissionScore} |`);
  if (threatScore.breakdown.malformedPenalty > 0) {
    lines.push(`| Malformed penalty | +${threatScore.breakdown.malformedPenalty} |`);
  }
  if (threatScore.breakdown.bonuses < 0) {
    lines.push(`| Bonuses | ${threatScore.breakdown.bonuses} |`);
  }
  if (threatScore.breakdown.chainBonus > 0) {
    lines.push(`| Chain amplifier | +${threatScore.breakdown.chainBonus} |`);
  }
  lines.push("");

  // Findings
  if (findings.length > 0) {
    lines.push("## Findings");
    lines.push("");

    // Group by severity
    for (const severity of ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const) {
      const sevFindings = findings.filter(f => f.severity === severity);
      if (sevFindings.length === 0) continue;

      lines.push(`### ${severity} (${sevFindings.length})`);
      lines.push("");
      lines.push("| File | Line | Category | Description |");
      lines.push("|------|------|----------|-------------|");
      for (const f of sevFindings) {
        const escapedDesc = f.description.replace(/\|/g, "\\|");
        lines.push(`| ${f.file} | ${f.line} | ${f.category} | ${escapedDesc} |`);
      }
      lines.push("");
    }
  } else {
    lines.push("## Findings");
    lines.push("");
    lines.push("No findings detected.");
    lines.push("");
  }

  // Dependency findings
  if (dependencyFindings.length > 0) {
    lines.push("## Dependency Analysis");
    lines.push("");
    lines.push("| Severity | Package | Category | Detail |");
    lines.push("|----------|---------|----------|--------|");
    for (const df of dependencyFindings) {
      const escapedDetail = df.detail.replace(/\|/g, "\\|");
      lines.push(`| ${df.severity} | ${df.package} | ${df.category} | ${escapedDetail} |`);
    }
    lines.push("");
  }

  // Permissions
  lines.push("## Permission Map");
  lines.push("");

  const allPerms = [
    ...permissions.bins.map(p => ({ ...p, type: "Binary" })),
    ...permissions.env.map(p => ({ ...p, type: "Environment" })),
    ...permissions.network.map(p => ({ ...p, type: "Network" })),
    ...permissions.filesystem.map(p => ({ ...p, type: "Filesystem" })),
    ...permissions.process.map(p => ({ ...p, type: "Process" })),
  ];

  if (allPerms.length > 0) {
    lines.push("| Type | Name | Source | Risk |");
    lines.push("|------|------|--------|------|");
    for (const p of allPerms) {
      lines.push(`| ${p.type} | ${p.name} | ${p.source} | ${p.risk} |`);
    }
    lines.push("");
  } else {
    lines.push("No special permissions required.");
    lines.push("");
  }

  // Recommendations
  if (recommendations.length > 0) {
    lines.push("## Recommendations");
    lines.push("");
    for (const rec of recommendations) {
      lines.push(`- ${rec}`);
    }
    lines.push("");
  }

  // Sandbox result
  if (sandboxResult) {
    lines.push("## Sandbox Execution Result");
    lines.push("");
    lines.push(`**Exit Code:** ${sandboxResult.exitCode}`);
    lines.push(`**Timed Out:** ${sandboxResult.timedOut ? "Yes" : "No"}`);
    lines.push("");

    if (sandboxResult.stdout) {
      lines.push("**Output:**");
      lines.push("```");
      if (sandboxResult.stdout.length > 2000) {
        lines.push(sandboxResult.stdout.slice(0, 2000));
        lines.push(`... (truncated, ${sandboxResult.stdout.length - 2000} chars omitted)`);
      } else {
        lines.push(sandboxResult.stdout);
      }
      lines.push("```");
      lines.push("");
    }

    if (sandboxResult.stderr) {
      lines.push("**Stderr:**");
      lines.push("```");
      if (sandboxResult.stderr.length > 2000) {
        lines.push(sandboxResult.stderr.slice(0, 2000));
        lines.push(`... (truncated, ${sandboxResult.stderr.length - 2000} chars omitted)`);
      } else {
        lines.push(sandboxResult.stderr);
      }
      lines.push("```");
      lines.push("");
    }

    if (sandboxResult.filesystemChanges.length > 0) {
      lines.push("**Filesystem Changes:**");
      for (const change of sandboxResult.filesystemChanges) {
        lines.push(`- ${change}`);
      }
      lines.push("");
    }
  }

  // Sandbox error
  if (report.sandboxError) {
    lines.push("## Sandbox Error");
    lines.push("");
    lines.push(`Sandbox execution failed: ${report.sandboxError}`);
    lines.push("");
  }

  // Attestation footer
  if (report.attestation) {
    const a = report.attestation;
    lines.push("---");
    lines.push("");
    lines.push(`*Scanned by ${a.toolName} v${a.toolVersion} on ${a.timestamp} (Node ${a.nodeVersion}, ${a.platform}, ${a.scanDurationMs}ms)*`);
    lines.push("");
  }

  return lines.join("\n");
}

export function generateRecommendations(report: ScanReport): string[] {
  const recs: string[] = [];
  const { threatScore, findings, dependencyFindings } = report;

  if (threatScore.band === "CRITICAL") {
    recs.push("DO NOT RUN this skill — critical security threats detected");
  } else if (threatScore.band === "DANGEROUS") {
    recs.push("This skill is dangerous and blocked by default — requires explicit override to run");
  } else if (threatScore.band === "CAUTION") {
    recs.push("Run this skill only in a sandbox with restricted permissions");
  } else {
    recs.push("This skill appears safe — can be auto-approved for sandboxed execution");
  }

  const hasCritical = findings.some(f => f.severity === "CRITICAL") ||
    dependencyFindings.some(f => f.severity === "CRITICAL");

  if (hasCritical) {
    recs.push("Review all CRITICAL findings before proceeding");
  }

  const hasReverseShell = findings.some(f => f.category === "reverse-shell");
  if (hasReverseShell) {
    recs.push("Reverse shell pattern detected — this is almost certainly malicious");
  }

  const hasDataExfil = findings.some(f => f.category === "data-exfiltration" || f.category === "credential-theft");
  if (hasDataExfil) {
    recs.push("Data exfiltration or credential theft patterns detected");
  }

  const hasMaliciousDeps = dependencyFindings.some(f => f.category === "known-malicious");
  if (hasMaliciousDeps) {
    recs.push("Known malicious packages found in dependencies — do not install");
  }

  const hasTyposquatting = dependencyFindings.some(f => f.category === "typosquatting");
  if (hasTyposquatting) {
    recs.push("Possible typosquatting packages detected — verify package names carefully");
  }

  const hasLifecycle = dependencyFindings.some(f => f.category === "lifecycle-script");
  if (hasLifecycle) {
    recs.push("Lifecycle scripts (preinstall/postinstall) detected — review before running npm install");
  }

  const hasProtoPollution = findings.some(f => f.category === "prototype-pollution");
  if (hasProtoPollution) {
    recs.push("Prototype pollution detected — can escalate to RCE via __proto__ poisoning");
  }

  const hasVmEscape = findings.some(f => f.category === "vm-escape");
  if (hasVmEscape) {
    recs.push("VM escape risk — vm/vm2 modules have known breakout vulnerabilities");
  }

  const hasObfuscated = findings.some(f => f.category === "obfuscated-code");
  if (hasObfuscated) {
    recs.push("Obfuscated code detected — legitimate skills should not need code obfuscation");
  }

  // Coordinated attack chain detection
  const findingCategories = new Set(findings.map(f => f.category));
  const depCategories = new Set(dependencyFindings.map(f => f.category));
  const hasChain = (
    (findingCategories.has("reverse-shell") && (findingCategories.has("data-exfiltration") || findingCategories.has("credential-theft"))) ||
    (depCategories.has("known-malicious") && depCategories.has("lifecycle-script")) ||
    (findingCategories.has("encoded-execution") && findingCategories.has("remote-code-execution"))
  );
  if (hasChain) {
    recs.push("COORDINATED ATTACK: multi-stage attack pattern detected — multiple attack vectors working together");
  }

  // Sandbox error
  if (report.sandboxError) {
    recs.push(`Sandbox execution failed: ${report.sandboxError}`);
  }

  return recs;
}
