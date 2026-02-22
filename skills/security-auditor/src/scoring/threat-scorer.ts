import * as fs from "node:fs";
import * as path from "node:path";
import type {
  DependencyFinding,
  Finding,
  PermissionMap,
  ScoreBand,
  ScoreBreakdown,
  ThreatScore,
} from "../types.js";

function classifyBand(score: number): ScoreBand {
  if (score <= 25) return "SAFE";
  if (score <= 50) return "CAUTION";
  if (score <= 75) return "DANGEROUS";
  return "CRITICAL";
}

export interface ScoringInput {
  findings: Finding[];
  dependencyFindings: DependencyFinding[];
  permissions: PermissionMap;
  skillDir: string;
}

export function calculateScore(input: ScoringInput): ThreatScore {
  const { findings, dependencyFindings, permissions, skillDir } = input;

  // Check for empty skill directory
  const dirExists = fs.existsSync(skillDir);
  const dirEntries = dirExists ? fs.readdirSync(skillDir) : [];
  if (!dirExists || dirEntries.length === 0) {
    return {
      score: 100,
      band: "CRITICAL",
      breakdown: {
        criticalFindings: 0,
        highFindings: 0,
        mediumFindings: 0,
        lowFindings: 0,
        dependencyScore: 0,
        permissionScore: 0,
        malformedPenalty: 100,
        bonuses: 0,
        chainBonus: 0,
      },
    };
  }

  let score = 0;

  // Count findings by severity
  const critCount = findings.filter(f => f.severity === "CRITICAL").length;
  const highCount = findings.filter(f => f.severity === "HIGH").length;
  const medCount = findings.filter(f => f.severity === "MEDIUM").length;
  const lowCount = findings.filter(f => f.severity === "LOW").length;

  // Critical findings: +25 each, capped contribution at 60
  const criticalScore = Math.min(critCount * 25, 60);
  score += criticalScore;

  // High findings: +10 each
  const highScore = highCount * 10;
  score += highScore;

  // Medium findings: +3 each
  const mediumScore = medCount * 3;
  score += mediumScore;

  // Low findings: +1 each
  const lowScore = lowCount * 1;
  score += lowScore;

  // Dependency findings
  let depScore = 0;
  for (const df of dependencyFindings) {
    if (df.severity === "CRITICAL") depScore += 25;
    else if (df.severity === "HIGH") depScore += 5;
    else if (df.severity === "MEDIUM") depScore += 2;
  }
  score += depScore;

  // Permission scope
  let permScore = 0;
  const hasNetwork = permissions.network.length > 0;
  const hasFilesystem = permissions.filesystem.length > 0;
  const hasProcess = permissions.process.length > 0;

  if (hasNetwork) permScore += 5;
  if (hasFilesystem) permScore += 5;
  if (hasProcess) permScore += 5;
  score += permScore;

  // Malformed penalty
  let malformedPenalty = 0;
  const skillMdPath = path.join(skillDir, "SKILL.md");
  if (!fs.existsSync(skillMdPath)) {
    malformedPenalty = 15;
  } else {
    try {
      const content = fs.readFileSync(skillMdPath, "utf-8");
      if (!content.startsWith("---")) {
        malformedPenalty = 15;
      }
    } catch {
      malformedPenalty = 15;
    }
  }
  score += malformedPenalty;

  // Bonuses (reduce score)
  let bonuses = 0;

  // Has tests directory
  const testsDir = path.join(skillDir, "tests");
  const testDir = path.join(skillDir, "test");
  const specDir = path.join(skillDir, "__tests__");
  if (fs.existsSync(testsDir) || fs.existsSync(testDir) || fs.existsSync(specDir)) {
    bonuses -= 5;
  }

  // Has LICENSE
  if (fs.existsSync(path.join(skillDir, "LICENSE")) || fs.existsSync(path.join(skillDir, "LICENSE.md"))) {
    bonuses -= 2;
  }

  // Has README
  if (fs.existsSync(path.join(skillDir, "README.md")) || fs.existsSync(path.join(skillDir, "README"))) {
    bonuses -= 2;
  }

  // Has pinned deps (all versions start with exact or ^)
  const pkgJsonPath = path.join(skillDir, "package.json");
  if (fs.existsSync(pkgJsonPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, "utf-8"));
      const deps = pkg.dependencies || {};
      const allPinned = Object.values(deps).every(
        (v) => typeof v === "string" && (/^\d/.test(v) || /^\^/.test(v) || /^~/.test(v)),
      );
      if (Object.keys(deps).length > 0 && allPinned) {
        bonuses -= 3;
      }
    } catch {
      // Ignore
    }
  }

  // Cap bonuses: cannot reduce score by more than 30% of raw (pre-bonus) score
  const rawScore = score;
  const maxBonus = Math.floor(rawScore * 0.3);
  const cappedBonuses = Math.max(bonuses, -maxBonus);
  score += cappedBonuses;

  // Finding chain amplifiers: certain category combos indicate coordinated attacks
  let chainBonus = 0;
  const findingCategories = new Set(findings.map(f => f.category));
  const depCategories = new Set(dependencyFindings.map(f => f.category));

  // reverse-shell + (data-exfiltration | credential-theft) → +10
  if (findingCategories.has("reverse-shell") &&
      (findingCategories.has("data-exfiltration") || findingCategories.has("credential-theft"))) {
    chainBonus += 10;
  }

  // known-malicious dep + lifecycle-script dep → +10
  if (depCategories.has("known-malicious") && depCategories.has("lifecycle-script")) {
    chainBonus += 10;
  }

  // encoded-execution + remote-code-execution → +5
  if (findingCategories.has("encoded-execution") && findingCategories.has("remote-code-execution")) {
    chainBonus += 5;
  }

  score += chainBonus;

  // Enforce: single CRITICAL finding always results in score >= 25
  if (critCount > 0 && score < 25) {
    score = 25;
  }

  // Clamp to 0-100
  score = Math.max(0, Math.min(100, score));

  return {
    score,
    band: classifyBand(score),
    breakdown: {
      criticalFindings: criticalScore,
      highFindings: highScore,
      mediumFindings: mediumScore,
      lowFindings: lowScore,
      dependencyScore: depScore,
      permissionScore: permScore,
      malformedPenalty,
      bonuses: cappedBonuses,
      chainBonus,
    },
  };
}
