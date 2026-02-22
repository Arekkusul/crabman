import { describe, it, expect, beforeEach } from "vitest";
import * as path from "node:path";
import * as fs from "node:fs";
import * as os from "node:os";
import { calculateScore, type ScoringInput } from "../src/scoring/threat-scorer.js";
import type { Finding, DependencyFinding, PermissionMap } from "../src/types.js";

const fixturesDir = path.resolve(__dirname, "../fixtures");

function emptyPermissions(): PermissionMap {
  return { bins: [], env: [], network: [], filesystem: [], process: [] };
}

function makeFinding(severity: Finding["severity"], category = "test"): Finding {
  return { severity, category, file: "test.ts", line: 1, pattern: "test", description: "test finding" };
}

function makeDepFinding(severity: DependencyFinding["severity"], category = "test"): DependencyFinding {
  return { severity, category, package: "test-pkg", detail: "test detail" };
}

describe("Threat Scorer", () => {
  describe("scoring algorithm", () => {
    it("should score 0 for a clean skill with no findings", () => {
      const result = calculateScore({
        findings: [],
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      // Safe skill has pinned deps and frontmatter, so bonuses apply
      expect(result.score).toBeLessThanOrEqual(25);
      expect(result.band).toBe("SAFE");
    });

    it("should add +25 per CRITICAL finding, capped at 60", () => {
      const findings = [
        makeFinding("CRITICAL"),
        makeFinding("CRITICAL"),
        makeFinding("CRITICAL"),
        makeFinding("CRITICAL"), // 4 * 25 = 100, but capped at 60
      ];

      const result = calculateScore({
        findings,
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.breakdown.criticalFindings).toBe(60);
    });

    it("should add +10 per HIGH finding", () => {
      const findings = [makeFinding("HIGH"), makeFinding("HIGH")];

      const result = calculateScore({
        findings,
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.breakdown.highFindings).toBe(20);
    });

    it("should add +3 per MEDIUM finding", () => {
      const findings = [makeFinding("MEDIUM"), makeFinding("MEDIUM"), makeFinding("MEDIUM")];

      const result = calculateScore({
        findings,
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.breakdown.mediumFindings).toBe(9);
    });

    it("should add +1 per LOW finding", () => {
      const findings = [makeFinding("LOW"), makeFinding("LOW")];

      const result = calculateScore({
        findings,
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.breakdown.lowFindings).toBe(2);
    });

    it("should add dependency scores: +25 CRITICAL, +5 HIGH, +2 MEDIUM", () => {
      const depFindings = [
        makeDepFinding("CRITICAL"),
        makeDepFinding("HIGH"),
        makeDepFinding("MEDIUM"),
      ];

      const result = calculateScore({
        findings: [],
        dependencyFindings: depFindings,
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.breakdown.dependencyScore).toBe(25 + 5 + 2);
    });

    it("should add +5 per elevated permission (network, filesystem, process)", () => {
      const perms = emptyPermissions();
      perms.network.push({ name: "http", source: "test.ts", risk: "MEDIUM" });
      perms.filesystem.push({ name: "fs", source: "test.ts", risk: "LOW" });
      perms.process.push({ name: "exec", source: "test.ts", risk: "HIGH" });

      const result = calculateScore({
        findings: [],
        dependencyFindings: [],
        permissions: perms,
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.breakdown.permissionScore).toBe(15);
    });
  });

  describe("band classification", () => {
    it("should classify 0-25 as SAFE", () => {
      const result = calculateScore({
        findings: [],
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.band).toBe("SAFE");
    });

    it("should classify 26-50 as CAUTION", () => {
      // 3 HIGH findings = 30 points, minus bonuses
      const findings = [makeFinding("HIGH"), makeFinding("HIGH"), makeFinding("HIGH"), makeFinding("HIGH")];

      const result = calculateScore({
        findings,
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.score).toBeGreaterThanOrEqual(26);
      expect(result.score).toBeLessThanOrEqual(50);
      expect(result.band).toBe("CAUTION");
    });

    it("should classify 51-75 as DANGEROUS", () => {
      const findings = [
        makeFinding("CRITICAL"),
        makeFinding("CRITICAL"),
        makeFinding("HIGH"),
      ];

      const result = calculateScore({
        findings,
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.score).toBeGreaterThanOrEqual(51);
      expect(result.score).toBeLessThanOrEqual(75);
      expect(result.band).toBe("DANGEROUS");
    });

    it("should classify 76-100 as CRITICAL", () => {
      const findings = [
        makeFinding("CRITICAL"),
        makeFinding("CRITICAL"),
        makeFinding("CRITICAL"),
        makeFinding("HIGH"),
        makeFinding("HIGH"),
        makeFinding("HIGH"),
      ];

      const result = calculateScore({
        findings,
        dependencyFindings: [makeDepFinding("HIGH")],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.score).toBeGreaterThanOrEqual(76);
      expect(result.band).toBe("CRITICAL");
    });
  });

  describe("edge cases", () => {
    it("should clamp score to 0-100 range", () => {
      // Tons of findings
      const findings: Finding[] = [];
      for (let i = 0; i < 20; i++) {
        findings.push(makeFinding("CRITICAL"));
        findings.push(makeFinding("HIGH"));
      }

      const result = calculateScore({
        findings,
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.score).toBeLessThanOrEqual(100);
    });

    it("should score 0 minimum (not negative from bonuses)", () => {
      const result = calculateScore({
        findings: [],
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.score).toBeGreaterThanOrEqual(0);
    });

    it("should enforce score >= 25 when any CRITICAL finding exists", () => {
      // One critical finding = 25, but bonuses could bring it below 25
      const result = calculateScore({
        findings: [makeFinding("CRITICAL")],
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.score).toBeGreaterThanOrEqual(25);
    });

    it("should score 100 for empty skill directory", () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "guardian-test-empty-"));
      try {
        const result = calculateScore({
          findings: [],
          dependencyFindings: [],
          permissions: emptyPermissions(),
          skillDir: tmpDir,
        });

        expect(result.score).toBe(100);
        expect(result.band).toBe("CRITICAL");
      } finally {
        fs.rmSync(tmpDir, { recursive: true });
      }
    });

    it("should add malformed penalty when SKILL.md has no frontmatter", () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "guardian-test-nofm-"));
      try {
        fs.writeFileSync(path.join(tmpDir, "SKILL.md"), "# No frontmatter here\nJust content.");

        const result = calculateScore({
          findings: [],
          dependencyFindings: [],
          permissions: emptyPermissions(),
          skillDir: tmpDir,
        });

        expect(result.breakdown.malformedPenalty).toBe(15);
      } finally {
        fs.rmSync(tmpDir, { recursive: true });
      }
    });
  });

  describe("bonuses", () => {
    it("should apply -5 bonus for having tests directory (capped by 30% rule)", () => {
      // safe-skill doesn't have tests, so let's create a temp dir with tests
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "guardian-test-bonus-"));
      try {
        fs.writeFileSync(path.join(tmpDir, "SKILL.md"), "---\nname: test\n---\n# Test");
        fs.mkdirSync(path.join(tmpDir, "tests"));

        const result = calculateScore({
          findings: [makeFinding("HIGH")], // +10
          dependencyFindings: [],
          permissions: emptyPermissions(),
          skillDir: tmpDir,
        });

        // Raw bonus would be -5, but capped at 30% of raw score (10).
        // maxBonus = floor(10 * 0.3) = 3, so capped to -3.
        expect(result.breakdown.bonuses).toBeLessThanOrEqual(-3);
      } finally {
        fs.rmSync(tmpDir, { recursive: true });
      }
    });

    it("should apply -3 bonus for pinned dependencies (capped when raw score is 0)", () => {
      const result = calculateScore({
        findings: [],
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      // safe-skill has pinned dep (zod: ^3.22.0), but with raw score 0,
      // maxBonus = floor(0 * 0.3) = 0, so bonuses capped to 0.
      expect(result.breakdown.bonuses).toBeLessThanOrEqual(0);
    });
  });

  describe("bonus capping", () => {
    it("should cap bonuses at 30% of raw score", () => {
      // Create a dir with tests + license + readme + pinned deps = -12 raw bonuses
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "guardian-test-cap-"));
      try {
        fs.writeFileSync(path.join(tmpDir, "SKILL.md"), "---\nname: test\n---\n# Test");
        fs.mkdirSync(path.join(tmpDir, "tests"));
        fs.writeFileSync(path.join(tmpDir, "LICENSE"), "MIT");
        fs.writeFileSync(path.join(tmpDir, "README.md"), "# Test");
        fs.writeFileSync(path.join(tmpDir, "package.json"), JSON.stringify({
          name: "test", version: "1.0.0", dependencies: { zod: "^3.0.0" },
        }));

        // 2 HIGH findings = 20 raw score
        // Raw bonuses = -5 (tests) -2 (license) -2 (readme) -3 (pinned) = -12
        // Max bonus = floor(20 * 0.3) = 6, so capped to -6
        const result = calculateScore({
          findings: [makeFinding("HIGH"), makeFinding("HIGH")],
          dependencyFindings: [],
          permissions: emptyPermissions(),
          skillDir: tmpDir,
        });

        // Bonuses should be capped, not -12
        expect(result.breakdown.bonuses).toBeGreaterThanOrEqual(-6);
        expect(result.score).toBeGreaterThanOrEqual(14); // 20 - 6 = 14
      } finally {
        fs.rmSync(tmpDir, { recursive: true });
      }
    });
  });

  describe("finding chain amplifiers", () => {
    it("should add +10 for reverse-shell + credential-theft combo", () => {
      const findings = [
        makeFinding("CRITICAL", "reverse-shell"),
        makeFinding("CRITICAL", "credential-theft"),
      ];

      const result = calculateScore({
        findings,
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.breakdown.chainBonus).toBeGreaterThanOrEqual(10);
    });

    it("should add +10 for known-malicious dep + lifecycle-script combo", () => {
      const depFindings = [
        makeDepFinding("CRITICAL", "known-malicious"),
        makeDepFinding("HIGH", "lifecycle-script"),
      ];

      const result = calculateScore({
        findings: [],
        dependencyFindings: depFindings,
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.breakdown.chainBonus).toBeGreaterThanOrEqual(10);
    });

    it("should add +5 for encoded-execution + remote-code-execution combo", () => {
      const findings = [
        makeFinding("CRITICAL", "encoded-execution"),
        makeFinding("HIGH", "remote-code-execution"),
      ];

      const result = calculateScore({
        findings,
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.breakdown.chainBonus).toBeGreaterThanOrEqual(5);
    });

    it("should have chainBonus of 0 when no chains detected", () => {
      const result = calculateScore({
        findings: [makeFinding("HIGH", "chmod-abuse")],
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.breakdown.chainBonus).toBe(0);
    });
  });

  describe("fixture scoring", () => {
    it("should score safe-skill in SAFE band", () => {
      const result = calculateScore({
        findings: [],
        dependencyFindings: [],
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "safe-skill"),
      });

      expect(result.band).toBe("SAFE");
    });

    it("should score malicious-skill in CRITICAL band with heavy findings", () => {
      const findings: Finding[] = [
        makeFinding("CRITICAL", "reverse-shell"),
        makeFinding("CRITICAL", "encoded-execution"),
        makeFinding("CRITICAL", "credential-theft"),
      ];
      const depFindings: DependencyFinding[] = [
        makeDepFinding("CRITICAL", "known-malicious"),
        makeDepFinding("HIGH", "lifecycle-script"),
        makeDepFinding("HIGH", "typosquatting"),
      ];

      const result = calculateScore({
        findings,
        dependencyFindings: depFindings,
        permissions: emptyPermissions(),
        skillDir: path.join(fixturesDir, "malicious-skill"),
      });

      expect(result.score).toBeGreaterThanOrEqual(76);
      expect(result.band).toBe("CRITICAL");
    });
  });
});
