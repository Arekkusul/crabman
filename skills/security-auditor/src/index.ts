import * as fs from "node:fs";
import * as path from "node:path";
import { analyzeSkill } from "./scanner/static-analyzer.js";
import { checkDependencies } from "./scanner/dependency-checker.js";
import { mapPermissions, parseFrontmatter } from "./scanner/permission-mapper.js";
import { calculateScore } from "./scoring/threat-scorer.js";
import {
  createPolicy,
  determinePolicyLevel,
  policyToDockerFlags,
} from "./sandbox/policy-engine.js";
import { runInSandbox, isDockerAvailable } from "./sandbox/docker-wrapper.js";
import { generateReport, generateRecommendations } from "./reporting/report-generator.js";
import type { ReportFormat, ScanReport, SandboxResult, ScanAttestation } from "./types.js";

const TOOL_NAME = "guardian";
const TOOL_VERSION = "0.1.0";

/**
 * Validate that a skill path is a non-empty string pointing to an existing directory.
 */
export function validateSkillPath(skillPath: string): string {
  if (!skillPath || typeof skillPath !== "string") {
    throw new Error("Skill path must be a non-empty string");
  }

  const resolved = path.resolve(skillPath);

  if (!fs.existsSync(resolved)) {
    throw new Error(`Skill path does not exist: ${resolved}`);
  }

  const stat = fs.statSync(resolved);
  if (!stat.isDirectory()) {
    throw new Error(`Skill path is not a directory: ${resolved}`);
  }

  return resolved;
}

export interface ScanOptions {
  format?: ReportFormat;
}

export interface SandboxOptions {
  envVars?: Record<string, string>;
  image?: string;
}

export interface FullAuditOptions extends ScanOptions, SandboxOptions {
  skipSandbox?: boolean;
}

/**
 * Run full static analysis and scoring on a skill directory.
 * Returns the raw ScanReport object.
 */
export async function scanRaw(skillPath: string): Promise<ScanReport> {
  const resolvedPath = validateSkillPath(skillPath);
  const startTime = Date.now();

  // Run all scanners
  const staticResult = analyzeSkill(resolvedPath);
  const depResult = checkDependencies(resolvedPath);
  const permissions = mapPermissions(resolvedPath);

  // Score
  const threatScore = calculateScore({
    findings: staticResult.findings,
    dependencyFindings: depResult.findings,
    permissions,
    skillDir: resolvedPath,
  });

  // Extract skill metadata
  const frontmatter = parseFrontmatter(path.join(resolvedPath, "SKILL.md"));
  const skillName = frontmatter?.name || path.basename(resolvedPath);
  const skillVersion = frontmatter?.version || "unknown";

  // Build report
  const report: ScanReport = {
    skillName,
    skillVersion,
    scanTimestamp: new Date().toISOString(),
    threatScore,
    findings: staticResult.findings,
    dependencyFindings: depResult.findings,
    permissions,
    recommendations: [],
    attestation: buildAttestation(startTime),
  };

  report.recommendations = generateRecommendations(report);

  return report;
}

/**
 * Run full static analysis and scoring on a skill directory.
 * Returns a formatted report string.
 */
export async function scan(
  skillPath: string,
  options: ScanOptions = {},
): Promise<string> {
  const format = options.format || "markdown";
  const report = await scanRaw(skillPath);
  return generateReport(report, format);
}

/**
 * Run a skill in a sandboxed Docker container.
 */
export async function sandbox(
  skillPath: string,
  options: SandboxOptions = {},
): Promise<SandboxResult> {
  const resolvedPath = validateSkillPath(skillPath);

  // First scan to determine policy
  const staticResult = analyzeSkill(resolvedPath);
  const depResult = checkDependencies(resolvedPath);
  const permissions = mapPermissions(resolvedPath);

  const threatScore = calculateScore({
    findings: staticResult.findings,
    dependencyFindings: depResult.findings,
    permissions,
    skillDir: resolvedPath,
  });

  const level = determinePolicyLevel(threatScore);
  const policy = createPolicy(level);
  const flags = policyToDockerFlags(policy, resolvedPath, options.envVars);

  return runInSandbox(resolvedPath, flags, { image: options.image });
}

/**
 * Full audit: scan + sandbox + combined report.
 * Returns the raw ScanReport object.
 */
export async function fullAuditRaw(
  skillPath: string,
  options: Omit<FullAuditOptions, "format"> = {},
): Promise<ScanReport> {
  const resolvedPath = validateSkillPath(skillPath);
  const startTime = Date.now();

  // Run all scanners
  const staticResult = analyzeSkill(resolvedPath);
  const depResult = checkDependencies(resolvedPath);
  const permissions = mapPermissions(resolvedPath);

  // Score
  const threatScore = calculateScore({
    findings: staticResult.findings,
    dependencyFindings: depResult.findings,
    permissions,
    skillDir: resolvedPath,
  });

  // Extract skill metadata
  const frontmatter = parseFrontmatter(path.join(resolvedPath, "SKILL.md"));
  const skillName = frontmatter?.name || path.basename(resolvedPath);
  const skillVersion = frontmatter?.version || "unknown";

  // Build report
  const report: ScanReport = {
    skillName,
    skillVersion,
    scanTimestamp: new Date().toISOString(),
    threatScore,
    findings: staticResult.findings,
    dependencyFindings: depResult.findings,
    permissions,
    recommendations: [],
  };

  // Sandbox execution (if Docker available and not skipped)
  if (!options.skipSandbox) {
    const dockerAvailable = await isDockerAvailable();
    if (dockerAvailable) {
      try {
        const level = determinePolicyLevel(threatScore);
        const policy = createPolicy(level);
        const flags = policyToDockerFlags(policy, resolvedPath, options.envVars);
        report.sandboxResult = await runInSandbox(resolvedPath, flags, { image: options.image });
      } catch (err) {
        report.sandboxError = err instanceof Error ? err.message : String(err);
      }
    }
  }

  report.attestation = buildAttestation(startTime);
  report.recommendations = generateRecommendations(report);

  return report;
}

/**
 * Full audit: scan + sandbox + combined report.
 * Returns a formatted report string.
 */
export async function fullAudit(
  skillPath: string,
  options: FullAuditOptions = {},
): Promise<string> {
  const format = options.format || "markdown";
  const report = await fullAuditRaw(skillPath, options);
  return generateReport(report, format);
}

function buildAttestation(startTime: number): ScanAttestation {
  return {
    toolName: TOOL_NAME,
    toolVersion: TOOL_VERSION,
    nodeVersion: process.version,
    platform: `${process.platform}-${process.arch}`,
    timestamp: new Date().toISOString(),
    scanDurationMs: Date.now() - startTime,
  };
}

// Re-export types and modules for direct access
export type { ScanReport, ScanAttestation, ThreatScore, Finding, DependencyFinding, PermissionMap, ReportFormat, ScoreBand, SandboxResult } from "./types.js";
export { analyzeSkill } from "./scanner/static-analyzer.js";
export { checkDependencies } from "./scanner/dependency-checker.js";
export { mapPermissions } from "./scanner/permission-mapper.js";
export { calculateScore } from "./scoring/threat-scorer.js";
export { determinePolicyLevel, createPolicy, policyToDockerFlags } from "./sandbox/policy-engine.js";
export { runInSandbox, isDockerAvailable } from "./sandbox/docker-wrapper.js";
export { generateReport, generateRecommendations } from "./reporting/report-generator.js";
