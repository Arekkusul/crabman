import { describe, it, expect } from "vitest";
import {
  determinePolicyLevel,
  createPolicy,
  policyToDockerFlags,
} from "../src/sandbox/policy-engine.js";
import type { ThreatScore, ScoreBreakdown } from "../src/types.js";

function makeScore(score: number): ThreatScore {
  const band = score <= 25 ? "SAFE" as const
    : score <= 50 ? "CAUTION" as const
    : score <= 75 ? "DANGEROUS" as const
    : "CRITICAL" as const;

  const breakdown: ScoreBreakdown = {
    criticalFindings: 0,
    highFindings: 0,
    mediumFindings: 0,
    lowFindings: 0,
    dependencyScore: 0,
    permissionScore: 0,
    malformedPenalty: 0,
    bonuses: 0,
    chainBonus: 0,
  };

  return { score, band, breakdown };
}

describe("Policy Engine", () => {
  describe("determinePolicyLevel", () => {
    it("should return PERMISSIVE for score 0-25", () => {
      expect(determinePolicyLevel(makeScore(0))).toBe("PERMISSIVE");
      expect(determinePolicyLevel(makeScore(10))).toBe("PERMISSIVE");
      expect(determinePolicyLevel(makeScore(25))).toBe("PERMISSIVE");
    });

    it("should return MODERATE for score 26-50", () => {
      expect(determinePolicyLevel(makeScore(26))).toBe("MODERATE");
      expect(determinePolicyLevel(makeScore(35))).toBe("MODERATE");
      expect(determinePolicyLevel(makeScore(50))).toBe("MODERATE");
    });

    it("should return STRICT for score 51+", () => {
      expect(determinePolicyLevel(makeScore(51))).toBe("STRICT");
      expect(determinePolicyLevel(makeScore(75))).toBe("STRICT");
      expect(determinePolicyLevel(makeScore(100))).toBe("STRICT");
    });

    it("should handle boundary values correctly", () => {
      expect(determinePolicyLevel(makeScore(25))).toBe("PERMISSIVE");
      expect(determinePolicyLevel(makeScore(26))).toBe("MODERATE");
      expect(determinePolicyLevel(makeScore(50))).toBe("MODERATE");
      expect(determinePolicyLevel(makeScore(51))).toBe("STRICT");
    });
  });

  describe("createPolicy", () => {
    it("should create STRICT policy with no network, no writes, 10s timeout", () => {
      const policy = createPolicy("STRICT");
      expect(policy.level).toBe("STRICT");
      expect(policy.network).toBe("none");
      expect(policy.filesystemWrite).toBe("none");
      expect(policy.envVars).toBe("none");
      expect(policy.timeout).toBe(10);
      expect(policy.pidLimit).toBe(32);
    });

    it("should create MODERATE policy with localhost network, tmp writes, 30s timeout", () => {
      const policy = createPolicy("MODERATE");
      expect(policy.level).toBe("MODERATE");
      expect(policy.network).toBe("localhost");
      expect(policy.filesystemWrite).toBe("tmp");
      expect(policy.envVars).toBe("filtered");
      expect(policy.timeout).toBe(30);
      expect(policy.pidLimit).toBe(64);
    });

    it("should create PERMISSIVE policy with outbound network, full writes, 60s timeout", () => {
      const policy = createPolicy("PERMISSIVE");
      expect(policy.level).toBe("PERMISSIVE");
      expect(policy.network).toBe("outbound");
      expect(policy.filesystemWrite).toBe("tmp+workspace");
      expect(policy.envVars).toBe("full");
      expect(policy.timeout).toBe(60);
      expect(policy.pidLimit).toBe(128);
    });
  });

  describe("policyToDockerFlags", () => {
    const skillPath = "/test/skill";

    it("should set network=none for STRICT policy", () => {
      const policy = createPolicy("STRICT");
      const flags = policyToDockerFlags(policy, skillPath);
      expect(flags.network).toBe("none");
    });

    it("should set network=bridge for MODERATE (localhost) policy", () => {
      const policy = createPolicy("MODERATE");
      const flags = policyToDockerFlags(policy, skillPath);
      expect(flags.network).toBe("bridge");
    });

    it("should set network=bridge for PERMISSIVE (outbound) policy", () => {
      const policy = createPolicy("PERMISSIVE");
      const flags = policyToDockerFlags(policy, skillPath);
      expect(flags.network).toBe("bridge");
    });

    it("should always mount skill path read-only", () => {
      for (const level of ["STRICT", "MODERATE", "PERMISSIVE"] as const) {
        const policy = createPolicy(level);
        const flags = policyToDockerFlags(policy, skillPath);
        expect(flags.volumes).toContain(`${skillPath}:/skill:ro`);
      }
    });

    it("should set readOnly=true for STRICT (no filesystem writes)", () => {
      const policy = createPolicy("STRICT");
      const flags = policyToDockerFlags(policy, skillPath);
      expect(flags.readOnly).toBe(true);
    });

    it("should set readOnly=false for MODERATE and PERMISSIVE", () => {
      for (const level of ["MODERATE", "PERMISSIVE"] as const) {
        const policy = createPolicy(level);
        const flags = policyToDockerFlags(policy, skillPath);
        expect(flags.readOnly).toBe(false);
      }
    });

    it("should add tmpfs for non-STRICT policies", () => {
      const moderate = createPolicy("MODERATE");
      const modFlags = policyToDockerFlags(moderate, skillPath);
      expect(modFlags.tmpfs["/tmp"]).toBe("size=16m");

      const permissive = createPolicy("PERMISSIVE");
      const permFlags = policyToDockerFlags(permissive, skillPath);
      expect(permFlags.tmpfs["/tmp"]).toBe("size=16m");
    });

    it("should not add tmpfs for STRICT policy", () => {
      const policy = createPolicy("STRICT");
      const flags = policyToDockerFlags(policy, skillPath);
      expect(Object.keys(flags.tmpfs)).toHaveLength(0);
    });

    it("should pass all env vars for PERMISSIVE policy", () => {
      const policy = createPolicy("PERMISSIVE");
      const envVars = { FOO: "bar", AWS_SECRET_KEY: "secret", NODE_ENV: "test" };
      const flags = policyToDockerFlags(policy, skillPath, envVars);
      expect(flags.env).toContain("FOO=bar");
      expect(flags.env).toContain("AWS_SECRET_KEY=secret");
      expect(flags.env).toContain("NODE_ENV=test");
    });

    it("should filter sensitive env vars for MODERATE policy", () => {
      const policy = createPolicy("MODERATE");
      const envVars = { FOO: "bar", AWS_SECRET_KEY: "secret", NODE_ENV: "test", GITHUB_TOKEN: "tok" };
      const flags = policyToDockerFlags(policy, skillPath, envVars);
      expect(flags.env).toContain("FOO=bar");
      expect(flags.env).toContain("NODE_ENV=test");
      expect(flags.env).not.toContain("AWS_SECRET_KEY=secret");
      expect(flags.env).not.toContain("GITHUB_TOKEN=tok");
    });

    it("should pass no env vars for STRICT policy", () => {
      const policy = createPolicy("STRICT");
      const envVars = { FOO: "bar", SECRET: "hidden" };
      const flags = policyToDockerFlags(policy, skillPath, envVars);
      expect(flags.env).toHaveLength(0);
    });

    it("should add workspace volume for PERMISSIVE policy", () => {
      const policy = createPolicy("PERMISSIVE");
      const flags = policyToDockerFlags(policy, skillPath);
      expect(flags.volumes).toContain("/tmp/guardian-workspace:/workspace:rw");
    });

    it("should use correct resource limits", () => {
      const strict = policyToDockerFlags(createPolicy("STRICT"), skillPath);
      expect(strict.memory).toBe("128m");
      expect(strict.cpus).toBe("0.25");
      expect(strict.pidsLimit).toBe(32);

      const moderate = policyToDockerFlags(createPolicy("MODERATE"), skillPath);
      expect(moderate.memory).toBe("256m");
      expect(moderate.cpus).toBe("0.5");
      expect(moderate.pidsLimit).toBe(64);

      const permissive = policyToDockerFlags(createPolicy("PERMISSIVE"), skillPath);
      expect(permissive.memory).toBe("512m");
      expect(permissive.cpus).toBe("1.0");
      expect(permissive.pidsLimit).toBe(128);
    });

    it("should drop ALL capabilities for STRICT policy", () => {
      const flags = policyToDockerFlags(createPolicy("STRICT"), skillPath);
      expect(flags.capDrop).toEqual(["ALL"]);
    });

    it("should drop specific capabilities for MODERATE policy", () => {
      const flags = policyToDockerFlags(createPolicy("MODERATE"), skillPath);
      expect(flags.capDrop).toContain("NET_RAW");
      expect(flags.capDrop).toContain("SYS_ADMIN");
      expect(flags.capDrop).toContain("SYS_PTRACE");
      expect(flags.capDrop).toContain("MKNOD");
    });

    it("should set no-new-privileges for all policy levels", () => {
      for (const level of ["STRICT", "MODERATE", "PERMISSIVE"] as const) {
        const flags = policyToDockerFlags(createPolicy(level), skillPath);
        expect(flags.securityOpt).toContain("no-new-privileges:true");
      }
    });

    it("should set user to nobody (65534:65534) for STRICT policy", () => {
      const flags = policyToDockerFlags(createPolicy("STRICT"), skillPath);
      expect(flags.user).toBe("65534:65534");
    });

    it("should not set user for MODERATE and PERMISSIVE policies", () => {
      const moderate = policyToDockerFlags(createPolicy("MODERATE"), skillPath);
      expect(moderate.user).toBeUndefined();
      const permissive = policyToDockerFlags(createPolicy("PERMISSIVE"), skillPath);
      expect(permissive.user).toBeUndefined();
    });

    it("should filter expanded sensitive env patterns for MODERATE policy", () => {
      const policy = createPolicy("MODERATE");
      const envVars = {
        FOO: "bar",
        STRIPE_SECRET_KEY: "sk_test_xxx",
        DATABASE_URL: "postgres://...",
        REDIS_URL: "redis://...",
        SUPABASE_KEY: "sbp_xxx",
        SENTRY_DSN: "https://sentry.io/xxx",
        MY_CREDENTIAL: "secret",
      };
      const flags = policyToDockerFlags(policy, skillPath, envVars);
      expect(flags.env).toContain("FOO=bar");
      expect(flags.env).not.toContain("STRIPE_SECRET_KEY=sk_test_xxx");
      expect(flags.env).not.toContain("DATABASE_URL=postgres://...");
      expect(flags.env).not.toContain("REDIS_URL=redis://...");
      expect(flags.env).not.toContain("SUPABASE_KEY=sbp_xxx");
      expect(flags.env).not.toContain("SENTRY_DSN=https://sentry.io/xxx");
      expect(flags.env).not.toContain("MY_CREDENTIAL=secret");
    });
  });
});
