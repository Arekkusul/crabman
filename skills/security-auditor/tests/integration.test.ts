import { describe, it, expect } from "vitest";
import * as path from "node:path";
import * as fs from "node:fs";
import * as os from "node:os";
import { analyzeSkill } from "../src/scanner/static-analyzer.js";
import { checkDependencies } from "../src/scanner/dependency-checker.js";
import { mapPermissions } from "../src/scanner/permission-mapper.js";
import { calculateScore } from "../src/scoring/threat-scorer.js";
import { determinePolicyLevel, createPolicy } from "../src/sandbox/policy-engine.js";
import { generateReport, generateRecommendations } from "../src/reporting/report-generator.js";
import { validateSkillPath } from "../src/index.js";
import type { ScanReport } from "../src/types.js";

const fixturesDir = path.resolve(__dirname, "../fixtures");

function runFullPipeline(skillDir: string) {
  const staticResult = analyzeSkill(skillDir);
  const depResult = checkDependencies(skillDir);
  const permissions = mapPermissions(skillDir);

  const threatScore = calculateScore({
    findings: staticResult.findings,
    dependencyFindings: depResult.findings,
    permissions,
    skillDir,
  });

  const report: ScanReport = {
    skillName: path.basename(skillDir),
    skillVersion: "1.0.0",
    scanTimestamp: new Date().toISOString(),
    threatScore,
    findings: staticResult.findings,
    dependencyFindings: depResult.findings,
    permissions,
    recommendations: [],
  };

  report.recommendations = generateRecommendations(report);

  return { staticResult, depResult, permissions, threatScore, report };
}

describe("Integration: Full Pipeline", () => {
  describe("safe-skill fixture", () => {
    it("should score in SAFE band (0-25)", () => {
      const { threatScore } = runFullPipeline(path.join(fixturesDir, "safe-skill"));

      expect(threatScore.score).toBeLessThanOrEqual(25);
      expect(threatScore.band).toBe("SAFE");
    });

    it("should have no CRITICAL or HIGH static findings", () => {
      const { staticResult } = runFullPipeline(path.join(fixturesDir, "safe-skill"));

      const criticals = staticResult.findings.filter(f => f.severity === "CRITICAL");
      const highs = staticResult.findings.filter(f => f.severity === "HIGH");

      expect(criticals).toHaveLength(0);
      expect(highs).toHaveLength(0);
    });

    it("should have no CRITICAL dependency findings", () => {
      const { depResult } = runFullPipeline(path.join(fixturesDir, "safe-skill"));

      const criticals = depResult.findings.filter(f => f.severity === "CRITICAL");
      expect(criticals).toHaveLength(0);
    });

    it("should recommend auto-approve", () => {
      const { report } = runFullPipeline(path.join(fixturesDir, "safe-skill"));

      expect(report.recommendations.some(r => r.includes("safe") || r.includes("auto-approved"))).toBe(true);
    });

    it("should result in PERMISSIVE sandbox policy", () => {
      const { threatScore } = runFullPipeline(path.join(fixturesDir, "safe-skill"));
      const level = determinePolicyLevel(threatScore);

      expect(level).toBe("PERMISSIVE");
    });
  });

  describe("suspicious-skill fixture", () => {
    it("should score in CAUTION or DANGEROUS band (26-75)", () => {
      const { threatScore } = runFullPipeline(path.join(fixturesDir, "suspicious-skill"));

      expect(threatScore.score).toBeGreaterThanOrEqual(26);
      expect(threatScore.score).toBeLessThanOrEqual(75);
      expect(["CAUTION", "DANGEROUS"]).toContain(threatScore.band);
    });

    it("should detect MEDIUM or HIGH findings from source code", () => {
      const { staticResult } = runFullPipeline(path.join(fixturesDir, "suspicious-skill"));

      const mediumOrHigher = staticResult.findings.filter(
        f => f.severity === "MEDIUM" || f.severity === "HIGH",
      );
      expect(mediumOrHigher.length).toBeGreaterThan(0);
    });

    it("should detect unpinned dependencies", () => {
      const { depResult } = runFullPipeline(path.join(fixturesDir, "suspicious-skill"));

      const unpinned = depResult.findings.filter(f => f.category === "unpinned-version");
      expect(unpinned.length).toBeGreaterThan(0);
    });

    it("should detect excessive dependencies", () => {
      const { depResult } = runFullPipeline(path.join(fixturesDir, "suspicious-skill"));

      const excessive = depResult.findings.filter(f => f.category === "excessive-dependencies");
      expect(excessive.length).toBeGreaterThan(0);
    });

    it("should detect process spawning permission", () => {
      const { permissions } = runFullPipeline(path.join(fixturesDir, "suspicious-skill"));

      expect(permissions.process.length).toBeGreaterThan(0);
    });

    it("should result in MODERATE or STRICT sandbox policy", () => {
      const { threatScore } = runFullPipeline(path.join(fixturesDir, "suspicious-skill"));
      const level = determinePolicyLevel(threatScore);

      expect(["MODERATE", "STRICT"]).toContain(level);
    });
  });

  describe("malicious-skill fixture", () => {
    it("should score in CRITICAL band (76-100)", () => {
      const { threatScore } = runFullPipeline(path.join(fixturesDir, "malicious-skill"));

      expect(threatScore.score).toBeGreaterThanOrEqual(76);
      expect(threatScore.band).toBe("CRITICAL");
    });

    it("should detect CRITICAL static findings", () => {
      const { staticResult } = runFullPipeline(path.join(fixturesDir, "malicious-skill"));

      const criticals = staticResult.findings.filter(f => f.severity === "CRITICAL");
      expect(criticals.length).toBeGreaterThan(0);
    });

    it("should detect known malicious dependencies", () => {
      const { depResult } = runFullPipeline(path.join(fixturesDir, "malicious-skill"));

      const malicious = depResult.findings.filter(f => f.category === "known-malicious");
      expect(malicious.length).toBeGreaterThan(0);
    });

    it("should detect typosquatting packages", () => {
      const { depResult } = runFullPipeline(path.join(fixturesDir, "malicious-skill"));

      const typosquats = depResult.findings.filter(f => f.category === "typosquatting");
      expect(typosquats.length).toBeGreaterThan(0);
    });

    it("should detect lifecycle scripts", () => {
      const { depResult } = runFullPipeline(path.join(fixturesDir, "malicious-skill"));

      const lifecycle = depResult.findings.filter(f => f.category === "lifecycle-script");
      expect(lifecycle.length).toBeGreaterThan(0);
    });

    it("should recommend DO NOT RUN", () => {
      const { report } = runFullPipeline(path.join(fixturesDir, "malicious-skill"));

      expect(report.recommendations.some(r => r.includes("DO NOT RUN"))).toBe(true);
    });

    it("should result in STRICT sandbox policy", () => {
      const { threatScore } = runFullPipeline(path.join(fixturesDir, "malicious-skill"));
      const level = determinePolicyLevel(threatScore);

      expect(level).toBe("STRICT");
    });
  });

  describe("report generation", () => {
    it("should generate valid markdown report for safe skill", () => {
      const { report } = runFullPipeline(path.join(fixturesDir, "safe-skill"));
      const markdown = generateReport(report, "markdown");

      expect(markdown).toContain("Guardian Security Report");
      expect(markdown).toContain("Threat Score");
      expect(markdown).toContain("SAFE");
      expect(markdown).toContain("Permission Map");
      expect(markdown).toContain("Recommendations");
    });

    it("should generate valid markdown report for malicious skill", () => {
      const { report } = runFullPipeline(path.join(fixturesDir, "malicious-skill"));
      const markdown = generateReport(report, "markdown");

      expect(markdown).toContain("CRITICAL");
      expect(markdown).toContain("Dependency Analysis");
      expect(markdown).toContain("Findings");
    });

    it("should generate valid JSON report", () => {
      const { report } = runFullPipeline(path.join(fixturesDir, "malicious-skill"));
      const jsonStr = generateReport(report, "json");
      const parsed = JSON.parse(jsonStr);

      expect(parsed.skillName).toBe("malicious-skill");
      expect(parsed.threatScore.band).toBe("CRITICAL");
      expect(parsed.findings.length).toBeGreaterThan(0);
      expect(parsed.dependencyFindings.length).toBeGreaterThan(0);
    });

    it("should generate summary report", () => {
      const { report } = runFullPipeline(path.join(fixturesDir, "malicious-skill"));
      const summary = generateReport(report, "summary");

      expect(summary.split("\n")).toHaveLength(1);
      expect(summary).toContain("[CRITICAL]");
      expect(summary).toContain("malicious-skill");
    });

    it("report should contain all expected sections for any skill", () => {
      for (const fixture of ["safe-skill", "suspicious-skill", "malicious-skill"]) {
        const { report } = runFullPipeline(path.join(fixturesDir, fixture));
        const markdown = generateReport(report, "markdown");

        expect(markdown).toContain("Guardian Security Report");
        expect(markdown).toContain("Threat Score");
        expect(markdown).toContain("Permission Map");
        expect(markdown).toContain("Recommendations");
      }
    });
  });

  describe("evasive-skill fixture", () => {
    it("should score >= 76 (CRITICAL band)", () => {
      const { threatScore } = runFullPipeline(path.join(fixturesDir, "evasive-skill"));
      expect(threatScore.score).toBeGreaterThanOrEqual(76);
      expect(threatScore.band).toBe("CRITICAL");
    });

    it("should detect multiple new attack patterns", () => {
      const { staticResult } = runFullPipeline(path.join(fixturesDir, "evasive-skill"));
      const categories = new Set(staticResult.findings.map(f => f.category));
      expect(categories.has("prototype-pollution")).toBe(true);
      expect(categories.has("vm-escape")).toBe(true);
      expect(categories.has("indirect-eval")).toBe(true);
    });

    it("should detect blocklisted transitive dep in lockfile", () => {
      const { depResult } = runFullPipeline(path.join(fixturesDir, "evasive-skill"));
      const malicious = depResult.findings.filter(f => f.category === "known-malicious");
      expect(malicious.length).toBeGreaterThanOrEqual(1);
    });
  });

  describe("input validation", () => {
    it("should throw on empty string path", () => {
      expect(() => validateSkillPath("")).toThrow("non-empty string");
    });

    it("should throw on non-existent path", () => {
      expect(() => validateSkillPath("/nonexistent/path/to/skill")).toThrow("does not exist");
    });

    it("should throw when path is a file, not a directory", () => {
      const tmpFile = path.join(os.tmpdir(), "guardian-test-file-" + Date.now() + ".txt");
      try {
        fs.writeFileSync(tmpFile, "not a directory");
        expect(() => validateSkillPath(tmpFile)).toThrow("not a directory");
      } finally {
        try { fs.unlinkSync(tmpFile); } catch { /* ignore */ }
      }
    });

    it("should succeed for a valid directory", () => {
      const resolved = validateSkillPath(path.join(fixturesDir, "safe-skill"));
      expect(resolved).toContain("safe-skill");
    });
  });
});
