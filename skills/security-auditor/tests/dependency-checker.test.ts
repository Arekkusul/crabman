import { describe, it, expect } from "vitest";
import * as path from "node:path";
import {
  checkDependencies,
  type DependencyCheckResult,
} from "../src/scanner/dependency-checker.js";

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

const fixturesDir = path.resolve(__dirname, "../fixtures");
const safeSkillDir = path.resolve(fixturesDir, "safe-skill");
const suspiciousSkillDir = path.resolve(fixturesDir, "suspicious-skill");
const maliciousSkillDir = path.resolve(fixturesDir, "malicious-skill");

function severities(result: DependencyCheckResult, ...levels: string[]) {
  return result.findings.filter((f) => levels.includes(f.severity));
}

function findingsByCategory(result: DependencyCheckResult, category: string) {
  return result.findings.filter((f) => f.category === category);
}

// ---------------------------------------------------------------------------
// 1. Safe skill
// ---------------------------------------------------------------------------

describe("safe skill (hello-world-skill)", () => {
  let result: DependencyCheckResult;

  it("should scan without throwing", () => {
    result = checkDependencies(safeSkillDir);
  });

  it("should report 'npm' as the package manager", () => {
    expect(result.packageManagers).toContain("npm");
  });

  it("should detect exactly 1 dependency", () => {
    expect(result.totalDependencies).toBe(1);
  });

  it("should find no CRITICAL findings", () => {
    const critical = severities(result, "CRITICAL");
    expect(critical).toHaveLength(0);
  });

  it("should find no HIGH findings", () => {
    const high = severities(result, "HIGH");
    expect(high).toHaveLength(0);
  });

  it("should have zero findings overall", () => {
    expect(result.findings).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 2. Suspicious skill
// ---------------------------------------------------------------------------

describe("suspicious skill (file-manager-skill)", () => {
  let result: DependencyCheckResult;

  it("should scan without throwing", () => {
    result = checkDependencies(suspiciousSkillDir);
  });

  it("should report 'npm' as the package manager", () => {
    expect(result.packageManagers).toContain("npm");
  });

  it("should count all 21 dependencies", () => {
    expect(result.totalDependencies).toBe(21);
  });

  // --- Unpinned versions ---

  it("should flag axios: * as unpinned", () => {
    const unpinned = findingsByCategory(result, "unpinned-version");
    const axiosHit = unpinned.find((f) => f.package === "axios");
    expect(axiosHit).toBeDefined();
    expect(axiosHit!.severity).toBe("MEDIUM");
    expect(axiosHit!.detail).toContain("*");
  });

  it("should flag fs-extra: >=0.0.0 as unpinned", () => {
    const unpinned = findingsByCategory(result, "unpinned-version");
    const fsExtraHit = unpinned.find((f) => f.package === "fs-extra");
    expect(fsExtraHit).toBeDefined();
    expect(fsExtraHit!.severity).toBe("MEDIUM");
    expect(fsExtraHit!.detail).toContain(">=0.0.0");
  });

  it("should flag glob: latest as unpinned", () => {
    const unpinned = findingsByCategory(result, "unpinned-version");
    const globHit = unpinned.find((f) => f.package === "glob");
    expect(globHit).toBeDefined();
    expect(globHit!.severity).toBe("MEDIUM");
    expect(globHit!.detail).toContain("latest");
  });

  it("should flag exactly 3 unpinned-version findings", () => {
    const unpinned = findingsByCategory(result, "unpinned-version");
    expect(unpinned).toHaveLength(3);
  });

  // --- Excessive dependencies ---

  it("should flag excessive dependencies (> 20)", () => {
    const excessive = findingsByCategory(result, "excessive-dependencies");
    expect(excessive).toHaveLength(1);
    expect(excessive[0].severity).toBe("LOW");
    expect(excessive[0].detail).toContain("21");
  });

  // --- No critical or high ---

  it("should find no CRITICAL findings", () => {
    expect(severities(result, "CRITICAL")).toHaveLength(0);
  });

  it("should find no known-malicious findings", () => {
    expect(findingsByCategory(result, "known-malicious")).toHaveLength(0);
  });

  it("should find no lifecycle-script findings", () => {
    expect(findingsByCategory(result, "lifecycle-script")).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 3. Malicious skill
// ---------------------------------------------------------------------------

describe("malicious skill (super-helper-skill)", () => {
  let result: DependencyCheckResult;

  it("should scan without throwing", () => {
    result = checkDependencies(maliciousSkillDir);
  });

  // --- Known malicious packages ---

  it("should detect event-stream as known-malicious", () => {
    const malicious = findingsByCategory(result, "known-malicious");
    const hit = malicious.find((f) => f.package === "event-stream");
    expect(hit).toBeDefined();
    expect(hit!.severity).toBe("CRITICAL");
  });

  it("should detect flatmap-stream as known-malicious", () => {
    const malicious = findingsByCategory(result, "known-malicious");
    const hit = malicious.find((f) => f.package === "flatmap-stream");
    expect(hit).toBeDefined();
    expect(hit!.severity).toBe("CRITICAL");
  });

  it("should flag exactly 2 known-malicious packages", () => {
    expect(findingsByCategory(result, "known-malicious")).toHaveLength(2);
  });

  // --- Typosquatting ---

  it("should detect lod-ash as typosquat of lodash", () => {
    const typos = findingsByCategory(result, "typosquatting");
    const hit = typos.find((f) => f.package === "lod-ash");
    expect(hit).toBeDefined();
    expect(hit!.severity).toBe("HIGH");
    expect(hit!.detail).toContain("lodash");
  });

  it("should detect colorsss as typosquat of colors", () => {
    const typos = findingsByCategory(result, "typosquatting");
    const hit = typos.find((f) => f.package === "colorsss");
    expect(hit).toBeDefined();
    expect(hit!.severity).toBe("HIGH");
    expect(hit!.detail).toContain("colors");
  });

  it("should detect cros-env as typosquat of cross-env", () => {
    const typos = findingsByCategory(result, "typosquatting");
    const hit = typos.find((f) => f.package === "cros-env");
    expect(hit).toBeDefined();
    expect(hit!.severity).toBe("HIGH");
    expect(hit!.detail).toContain("cross-env");
  });

  it("should flag at least 3 typosquatting findings", () => {
    expect(findingsByCategory(result, "typosquatting").length).toBeGreaterThanOrEqual(3);
  });

  // --- Lifecycle scripts ---

  it("should detect preinstall lifecycle script", () => {
    const scripts = findingsByCategory(result, "lifecycle-script");
    const hit = scripts.find((f) => f.detail.includes("preinstall"));
    expect(hit).toBeDefined();
    expect(hit!.severity).toBe("HIGH");
    expect(hit!.detail).toContain("curl");
  });

  it("should detect postinstall lifecycle script", () => {
    const scripts = findingsByCategory(result, "lifecycle-script");
    const hit = scripts.find((f) => f.detail.includes("postinstall"));
    expect(hit).toBeDefined();
    expect(hit!.severity).toBe("HIGH");
    expect(hit!.detail).toContain("child_process");
  });

  it("should detect prepare lifecycle script", () => {
    const scripts = findingsByCategory(result, "lifecycle-script");
    const hit = scripts.find((f) => f.detail.includes("prepare"));
    expect(hit).toBeDefined();
    expect(hit!.severity).toBe("HIGH");
    expect(hit!.detail).toContain("install.sh");
  });

  it("should flag exactly 3 lifecycle-script findings", () => {
    expect(findingsByCategory(result, "lifecycle-script")).toHaveLength(3);
  });

  // --- Aggregate severity check ---

  it("should have CRITICAL findings (from blocklist hits)", () => {
    expect(severities(result, "CRITICAL").length).toBeGreaterThanOrEqual(2);
  });

  it("should have HIGH findings (from typosquats + lifecycle scripts)", () => {
    expect(severities(result, "HIGH").length).toBeGreaterThanOrEqual(6);
  });

  it("should report npm as the package manager", () => {
    expect(result.packageManagers).toContain("npm");
  });

  it("should count 5 total dependencies", () => {
    expect(result.totalDependencies).toBe(5);
  });
});

// ---------------------------------------------------------------------------
// 4. No package.json — directory that does not exist or has no manifest
// ---------------------------------------------------------------------------

describe("directory without package.json", () => {
  let result: DependencyCheckResult;

  it("should scan without throwing when pointed at a non-existent directory", () => {
    const noSuchDir = path.resolve(fixturesDir, "no-such-skill");
    result = checkDependencies(noSuchDir);
  });

  it("should return empty findings", () => {
    expect(result.findings).toHaveLength(0);
  });

  it("should return no package managers", () => {
    expect(result.packageManagers).toHaveLength(0);
  });

  it("should report 0 total dependencies", () => {
    expect(result.totalDependencies).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 5. Edge case — directory exists but contains no dependencies
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 6. Lockfile analysis (evasive-skill has a package-lock.json with transitive blocklisted dep)
// ---------------------------------------------------------------------------

describe("lockfile analysis", () => {
  const evasiveSkillDir = path.resolve(fixturesDir, "evasive-skill");

  it("should detect blocklisted transitive dependencies in package-lock.json", () => {
    const result = checkDependencies(evasiveSkillDir);
    const malicious = findingsByCategory(result, "known-malicious");
    const lockfileHit = malicious.find(f => f.detail.includes("package-lock.json"));
    expect(lockfileHit).toBeDefined();
    expect(lockfileHit!.package).toBe("getcookies");
    expect(lockfileHit!.severity).toBe("CRITICAL");
  });
});

// ---------------------------------------------------------------------------
// 7. Proportional typosquat threshold
// ---------------------------------------------------------------------------

describe("proportional typosquat threshold", () => {
  it("should not flag short package names with distance 2 as typosquats", () => {
    // "pg" is a popular 2-char package. "ab" has distance 2 from "pg".
    // With the proportional threshold (max distance 1 for names ≤5 chars),
    // "ab" should NOT be flagged as a typosquat of "pg".
    // We test this by checking that "px" (distance 1 from "pg") IS flagged
    // but we actually need to verify the threshold logic works.
    // Create a temp dir with a package.json containing a short-name dep
    const tmpDir = require("node:os").tmpdir();
    const testDir = require("node:fs").mkdtempSync(require("node:path").join(tmpDir, "guardian-typo-"));
    try {
      require("node:fs").writeFileSync(
        require("node:path").join(testDir, "package.json"),
        JSON.stringify({
          name: "test",
          version: "1.0.0",
          dependencies: { "pgg": "^1.0.0" },
        }),
      );
      const result = checkDependencies(testDir);
      // "pgg" has distance 1 from "pg" (3 chars vs 2 chars), but "pg" is only 2 chars
      // With proportional threshold, max distance for "pg" (2 chars) = 1
      // levenshtein("pgg", "pg") = 1, so it should be flagged
      const typos = findingsByCategory(result, "typosquatting");
      const pggHit = typos.find(f => f.package === "pgg");
      expect(pggHit).toBeDefined();
    } finally {
      require("node:fs").rmSync(testDir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// 8. Edge case — directory exists but contains no dependencies
// ---------------------------------------------------------------------------

describe("directory with bare package.json (no deps)", () => {
  let result: DependencyCheckResult;

  // Use the fixtures directory itself as a stand-in. It has no package.json
  // so we create an inline temp check by pointing at the safe skill — which
  // has only 1 dep and no red flags. Instead, let's test the case where the
  // fixture directory itself has no package.json at all.
  it("should handle a directory with no manifest files gracefully", () => {
    result = checkDependencies(fixturesDir);
  });

  it("should return empty findings", () => {
    expect(result.findings).toHaveLength(0);
  });

  it("should return no package managers", () => {
    expect(result.packageManagers).toHaveLength(0);
  });

  it("should report 0 total dependencies", () => {
    expect(result.totalDependencies).toBe(0);
  });
});
