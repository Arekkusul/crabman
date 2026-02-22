import { describe, it, expect } from "vitest";
import {
  generateReport,
  generateRecommendations,
} from "../src/reporting/report-generator.js";
import type { ScanReport, ThreatScore, PermissionMap } from "../src/types.js";

function emptyPermissions(): PermissionMap {
  return { bins: [], env: [], network: [], filesystem: [], process: [] };
}

function makeReport(overrides: Partial<ScanReport> = {}): ScanReport {
  return {
    skillName: "test-skill",
    skillVersion: "1.0.0",
    scanTimestamp: "2026-02-18T00:00:00.000Z",
    threatScore: {
      score: 0,
      band: "SAFE",
      breakdown: {
        criticalFindings: 0,
        highFindings: 0,
        mediumFindings: 0,
        lowFindings: 0,
        dependencyScore: 0,
        permissionScore: 0,
        malformedPenalty: 0,
        bonuses: 0,
        chainBonus: 0,
      },
    },
    findings: [],
    dependencyFindings: [],
    permissions: emptyPermissions(),
    recommendations: [],
    ...overrides,
  };
}

describe("Report Generator", () => {
  describe("markdown format", () => {
    it("should include header with skill name and version", () => {
      const report = makeReport();
      const output = generateReport(report, "markdown");

      expect(output).toContain("Guardian Security Report");
      expect(output).toContain("test-skill@1.0.0");
    });

    it("should include threat score section", () => {
      const report = makeReport({
        threatScore: {
          score: 45,
          band: "CAUTION",
          breakdown: {
            criticalFindings: 0,
            highFindings: 30,
            mediumFindings: 9,
            lowFindings: 1,
            dependencyScore: 5,
            permissionScore: 0,
            malformedPenalty: 0,
            bonuses: 0,
            chainBonus: 0,
          },
        },
      });
      const output = generateReport(report, "markdown");

      expect(output).toContain("45/100");
      expect(output).toContain("CAUTION");
      expect(output).toContain("+30");
    });

    it("should include findings table grouped by severity", () => {
      const report = makeReport({
        findings: [
          { severity: "CRITICAL", category: "reverse-shell", file: "index.ts", line: 5, pattern: "test", description: "Reverse shell detected" },
          { severity: "HIGH", category: "rce", file: "setup.sh", line: 1, pattern: "test", description: "Remote code execution" },
          { severity: "MEDIUM", category: "net", file: "lib.ts", line: 10, pattern: "test", description: "Network access" },
        ],
      });
      const output = generateReport(report, "markdown");

      expect(output).toContain("### CRITICAL (1)");
      expect(output).toContain("### HIGH (1)");
      expect(output).toContain("### MEDIUM (1)");
      expect(output).toContain("Reverse shell detected");
    });

    it("should show 'No findings detected' when empty", () => {
      const report = makeReport();
      const output = generateReport(report, "markdown");

      expect(output).toContain("No findings detected");
    });

    it("should include dependency analysis section", () => {
      const report = makeReport({
        dependencyFindings: [
          { severity: "CRITICAL", category: "known-malicious", package: "evil-pkg", detail: "Known malicious" },
        ],
      });
      const output = generateReport(report, "markdown");

      expect(output).toContain("Dependency Analysis");
      expect(output).toContain("evil-pkg");
      expect(output).toContain("Known malicious");
    });

    it("should include permission map section", () => {
      const report = makeReport({
        permissions: {
          bins: [{ name: "curl", source: "SKILL.md", risk: "HIGH" }],
          env: [{ name: "API_KEY", source: "SKILL.md", risk: "LOW" }],
          network: [],
          filesystem: [],
          process: [],
        },
      });
      const output = generateReport(report, "markdown");

      expect(output).toContain("Permission Map");
      expect(output).toContain("curl");
      expect(output).toContain("Binary");
      expect(output).toContain("API_KEY");
      expect(output).toContain("Environment");
    });

    it("should include recommendations", () => {
      const report = makeReport({
        recommendations: ["Run in sandbox", "Review CRITICAL findings"],
      });
      const output = generateReport(report, "markdown");

      expect(output).toContain("Recommendations");
      expect(output).toContain("Run in sandbox");
    });

    it("should include sandbox result when present", () => {
      const report = makeReport({
        sandboxResult: {
          exitCode: 0,
          stdout: "Hello world",
          stderr: "",
          timedOut: false,
          filesystemChanges: ["A /tmp/output.txt"],
        },
      });
      const output = generateReport(report, "markdown");

      expect(output).toContain("Sandbox Execution Result");
      expect(output).toContain("Exit Code:** 0");
      expect(output).toContain("Hello world");
      expect(output).toContain("A /tmp/output.txt");
    });

    it("should escape pipe characters in descriptions", () => {
      const report = makeReport({
        findings: [
          { severity: "HIGH", category: "test", file: "x.ts", line: 1, pattern: "p", description: "curl | bash detected" },
        ],
      });
      const output = generateReport(report, "markdown");

      expect(output).toContain("curl \\| bash detected");
    });

    it("should handle special characters in skill names", () => {
      const report = makeReport({ skillName: "my-skill@#$%^&*" });
      const output = generateReport(report, "markdown");

      expect(output).toContain("my-skill@#$%^&*");
    });
  });

  describe("json format", () => {
    it("should return valid JSON", () => {
      const report = makeReport();
      const output = generateReport(report, "json");
      const parsed = JSON.parse(output);

      expect(parsed.skillName).toBe("test-skill");
      expect(parsed.threatScore.score).toBe(0);
    });

    it("should include all report sections", () => {
      const report = makeReport({
        findings: [
          { severity: "HIGH", category: "test", file: "x.ts", line: 1, pattern: "p", description: "desc" },
        ],
        dependencyFindings: [
          { severity: "MEDIUM", category: "test", package: "pkg", detail: "detail" },
        ],
      });
      const output = generateReport(report, "json");
      const parsed = JSON.parse(output);

      expect(parsed.findings).toHaveLength(1);
      expect(parsed.dependencyFindings).toHaveLength(1);
      expect(parsed.permissions).toBeDefined();
    });
  });

  describe("summary format", () => {
    it("should return a single line", () => {
      const report = makeReport();
      const output = generateReport(report, "summary");

      expect(output.split("\n")).toHaveLength(1);
    });

    it("should include band, score, and finding count", () => {
      const report = makeReport({
        threatScore: { score: 42, band: "CAUTION", breakdown: makeReport().threatScore.breakdown },
        findings: [
          { severity: "HIGH", category: "x", file: "y", line: 1, pattern: "p", description: "d" },
          { severity: "MEDIUM", category: "x", file: "y", line: 1, pattern: "p", description: "d" },
        ],
      });
      const output = generateReport(report, "summary");

      expect(output).toContain("[CAUTION]");
      expect(output).toContain("42/100");
      expect(output).toContain("2 findings");
      expect(output).toContain("0 critical");
    });

    it("should count critical findings correctly", () => {
      const report = makeReport({
        threatScore: { score: 80, band: "CRITICAL", breakdown: makeReport().threatScore.breakdown },
        findings: [
          { severity: "CRITICAL", category: "x", file: "y", line: 1, pattern: "p", description: "d" },
          { severity: "CRITICAL", category: "x", file: "y", line: 2, pattern: "p", description: "d" },
        ],
        dependencyFindings: [
          { severity: "CRITICAL", category: "x", package: "p", detail: "d" },
        ],
      });
      const output = generateReport(report, "summary");

      expect(output).toContain("3 critical");
    });
  });

  describe("generateRecommendations", () => {
    it("should recommend auto-approve for SAFE skills", () => {
      const report = makeReport({ threatScore: { score: 10, band: "SAFE", breakdown: makeReport().threatScore.breakdown } });
      const recs = generateRecommendations(report);

      expect(recs.some(r => r.includes("safe") || r.includes("auto-approved"))).toBe(true);
    });

    it("should recommend sandbox for CAUTION skills", () => {
      const report = makeReport({ threatScore: { score: 40, band: "CAUTION", breakdown: makeReport().threatScore.breakdown } });
      const recs = generateRecommendations(report);

      expect(recs.some(r => r.toLowerCase().includes("sandbox"))).toBe(true);
    });

    it("should recommend blocking DANGEROUS skills", () => {
      const report = makeReport({ threatScore: { score: 60, band: "DANGEROUS", breakdown: makeReport().threatScore.breakdown } });
      const recs = generateRecommendations(report);

      expect(recs.some(r => r.toLowerCase().includes("dangerous") || r.toLowerCase().includes("blocked"))).toBe(true);
    });

    it("should strongly warn against CRITICAL skills", () => {
      const report = makeReport({ threatScore: { score: 90, band: "CRITICAL", breakdown: makeReport().threatScore.breakdown } });
      const recs = generateRecommendations(report);

      expect(recs.some(r => r.includes("DO NOT RUN"))).toBe(true);
    });

    it("should flag reverse shell findings", () => {
      const report = makeReport({
        findings: [
          { severity: "CRITICAL", category: "reverse-shell", file: "x", line: 1, pattern: "p", description: "d" },
        ],
      });
      const recs = generateRecommendations(report);

      expect(recs.some(r => r.toLowerCase().includes("reverse shell"))).toBe(true);
    });

    it("should flag known malicious dependencies", () => {
      const report = makeReport({
        dependencyFindings: [
          { severity: "CRITICAL", category: "known-malicious", package: "evil", detail: "d" },
        ],
      });
      const recs = generateRecommendations(report);

      expect(recs.some(r => r.toLowerCase().includes("malicious package"))).toBe(true);
    });

    it("should flag typosquatting", () => {
      const report = makeReport({
        dependencyFindings: [
          { severity: "HIGH", category: "typosquatting", package: "lod-ash", detail: "d" },
        ],
      });
      const recs = generateRecommendations(report);

      expect(recs.some(r => r.toLowerCase().includes("typosquat"))).toBe(true);
    });

    it("should flag lifecycle scripts", () => {
      const report = makeReport({
        dependencyFindings: [
          { severity: "HIGH", category: "lifecycle-script", package: "N/A", detail: "d" },
        ],
      });
      const recs = generateRecommendations(report);

      expect(recs.some(r => r.toLowerCase().includes("lifecycle"))).toBe(true);
    });

    it("should recommend for prototype pollution", () => {
      const report = makeReport({
        findings: [
          { severity: "CRITICAL", category: "prototype-pollution", file: "x", line: 1, pattern: "p", description: "d" },
        ],
      });
      const recs = generateRecommendations(report);
      expect(recs.some(r => r.toLowerCase().includes("prototype pollution"))).toBe(true);
    });

    it("should recommend for VM escape", () => {
      const report = makeReport({
        findings: [
          { severity: "CRITICAL", category: "vm-escape", file: "x", line: 1, pattern: "p", description: "d" },
        ],
      });
      const recs = generateRecommendations(report);
      expect(recs.some(r => r.toLowerCase().includes("vm"))).toBe(true);
    });

    it("should recommend for obfuscated code", () => {
      const report = makeReport({
        findings: [
          { severity: "MEDIUM", category: "obfuscated-code", file: "x", line: 1, pattern: "p", description: "d" },
        ],
      });
      const recs = generateRecommendations(report);
      expect(recs.some(r => r.toLowerCase().includes("obfuscated"))).toBe(true);
    });

    it("should flag coordinated attack chains", () => {
      const report = makeReport({
        findings: [
          { severity: "CRITICAL", category: "reverse-shell", file: "x", line: 1, pattern: "p", description: "d" },
          { severity: "CRITICAL", category: "credential-theft", file: "x", line: 2, pattern: "p", description: "d" },
        ],
      });
      const recs = generateRecommendations(report);
      expect(recs.some(r => r.includes("COORDINATED ATTACK"))).toBe(true);
    });

    it("should include sandbox error in recommendations", () => {
      const report = makeReport({ sandboxError: "Docker daemon not running" });
      const recs = generateRecommendations(report);
      expect(recs.some(r => r.includes("Docker daemon not running"))).toBe(true);
    });
  });

  describe("attestation rendering", () => {
    it("should render attestation footer in markdown report", () => {
      const report = makeReport({
        attestation: {
          toolName: "guardian",
          toolVersion: "0.1.0",
          nodeVersion: "v20.0.0",
          platform: "linux-x64",
          timestamp: "2026-02-22T00:00:00.000Z",
          scanDurationMs: 42,
        },
      });
      const output = generateReport(report, "markdown");
      expect(output).toContain("guardian v0.1.0");
      expect(output).toContain("42ms");
      expect(output).toContain("linux-x64");
    });
  });

  describe("truncation indicator", () => {
    it("should show truncation indicator for long stdout", () => {
      const longOutput = "x".repeat(3000);
      const report = makeReport({
        sandboxResult: {
          exitCode: 0,
          stdout: longOutput,
          stderr: "",
          timedOut: false,
          filesystemChanges: [],
        },
      });
      const output = generateReport(report, "markdown");
      expect(output).toContain("truncated");
      expect(output).toContain("1000 chars omitted");
    });
  });

  describe("stderr section", () => {
    it("should render stderr section when stderr is non-empty", () => {
      const report = makeReport({
        sandboxResult: {
          exitCode: 1,
          stdout: "output",
          stderr: "Error: something failed",
          timedOut: false,
          filesystemChanges: [],
        },
      });
      const output = generateReport(report, "markdown");
      expect(output).toContain("**Stderr:**");
      expect(output).toContain("Error: something failed");
    });

    it("should not render stderr section when stderr is empty", () => {
      const report = makeReport({
        sandboxResult: {
          exitCode: 0,
          stdout: "output",
          stderr: "",
          timedOut: false,
          filesystemChanges: [],
        },
      });
      const output = generateReport(report, "markdown");
      expect(output).not.toContain("**Stderr:**");
    });
  });

  describe("sandbox error rendering", () => {
    it("should render sandbox error section in markdown", () => {
      const report = makeReport({ sandboxError: "Connection refused" });
      const output = generateReport(report, "markdown");
      expect(output).toContain("Sandbox Error");
      expect(output).toContain("Connection refused");
    });
  });
});
