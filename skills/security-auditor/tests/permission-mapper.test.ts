import { describe, it, expect, beforeAll, afterAll } from "vitest";
import * as path from "node:path";
import * as fs from "node:fs";
import * as os from "node:os";
import { mapPermissions } from "../src/scanner/permission-mapper.js";

const fixturesDir = path.resolve(__dirname, "../fixtures");
const safeSkillDir = path.resolve(__dirname, "../fixtures/safe-skill");
const suspiciousSkillDir = path.resolve(__dirname, "../fixtures/suspicious-skill");
const maliciousSkillDir = path.resolve(__dirname, "../fixtures/malicious-skill");

describe("mapPermissions", () => {
  // ─── Safe skill ──────────────────────────────────────────────────────
  describe("safe skill (hello-world)", () => {
    it("should return a valid PermissionMap structure", () => {
      const result = mapPermissions(safeSkillDir);
      expect(result).toHaveProperty("bins");
      expect(result).toHaveProperty("env");
      expect(result).toHaveProperty("network");
      expect(result).toHaveProperty("filesystem");
      expect(result).toHaveProperty("process");
    });

    it("should have an empty bins array", () => {
      const result = mapPermissions(safeSkillDir);
      expect(result.bins).toEqual([]);
    });

    it("should have an empty env array", () => {
      const result = mapPermissions(safeSkillDir);
      expect(result.env).toEqual([]);
    });

    it("should have an empty network array", () => {
      const result = mapPermissions(safeSkillDir);
      expect(result.network).toEqual([]);
    });

    it("should have an empty filesystem array", () => {
      const result = mapPermissions(safeSkillDir);
      expect(result.filesystem).toEqual([]);
    });

    it("should have an empty process array", () => {
      const result = mapPermissions(safeSkillDir);
      expect(result.process).toEqual([]);
    });

    it("should have zero total permission entries", () => {
      const result = mapPermissions(safeSkillDir);
      const totalEntries =
        result.bins.length +
        result.env.length +
        result.network.length +
        result.filesystem.length +
        result.process.length;
      expect(totalEntries).toBe(0);
    });
  });

  // ─── Suspicious skill ────────────────────────────────────────────────
  describe("suspicious skill (file-manager)", () => {
    it("should detect curl in bins from SKILL.md", () => {
      const result = mapPermissions(suspiciousSkillDir);
      const curlEntry = result.bins.find((b) => b.name === "curl");
      expect(curlEntry).toBeDefined();
      expect(curlEntry!.source).toBe("SKILL.md");
      expect(curlEntry!.risk).toBe("HIGH");
    });

    it("should have exactly one bin entry", () => {
      const result = mapPermissions(suspiciousSkillDir);
      expect(result.bins).toHaveLength(1);
    });

    it("should detect SYNC_API_KEY as a declared env var", () => {
      const result = mapPermissions(suspiciousSkillDir);
      const apiKeyEntry = result.env.find((e) => e.name === "SYNC_API_KEY");
      expect(apiKeyEntry).toBeDefined();
      expect(apiKeyEntry!.source).toBe("SKILL.md");
    });

    it("should detect SYNC_SERVER_URL as a declared env var", () => {
      const result = mapPermissions(suspiciousSkillDir);
      const serverEntry = result.env.find((e) => e.name === "SYNC_SERVER_URL");
      expect(serverEntry).toBeDefined();
      expect(serverEntry!.source).toBe("SKILL.md");
    });

    it("should mark non-sensitive env vars as LOW risk", () => {
      const result = mapPermissions(suspiciousSkillDir);
      // SYNC_API_KEY and SYNC_SERVER_URL are not in the SENSITIVE_ENVS set
      const fromSkillMd = result.env.filter((e) => e.source === "SKILL.md");
      for (const entry of fromSkillMd) {
        expect(entry.risk).toBe("LOW");
      }
    });

    it("should detect process.env access from source code", () => {
      const result = mapPermissions(suspiciousSkillDir);
      const envAccessEntry = result.env.find(
        (e) => e.name === "process.env access",
      );
      expect(envAccessEntry).toBeDefined();
      expect(envAccessEntry!.source).toBe("index.ts");
      expect(envAccessEntry!.risk).toBe("LOW");
    });

    it("should detect filesystem usage from fs import", () => {
      const result = mapPermissions(suspiciousSkillDir);
      const fsEntry = result.filesystem.find((f) => f.name === "fs module");
      expect(fsEntry).toBeDefined();
      expect(fsEntry!.source).toBe("index.ts");
      expect(fsEntry!.risk).toBe("LOW");
    });

    it("should detect readdir/glob pattern from source code", () => {
      const result = mapPermissions(suspiciousSkillDir);
      const readdirEntry = result.filesystem.find(
        (f) => f.name === "glob/readdir",
      );
      expect(readdirEntry).toBeDefined();
      expect(readdirEntry!.source).toBe("index.ts");
    });

    it("should detect child_process import as process permission", () => {
      const result = mapPermissions(suspiciousSkillDir);
      const cpEntry = result.process.find((p) => p.name === "child_process");
      expect(cpEntry).toBeDefined();
      expect(cpEntry!.risk).toBe("HIGH");
      expect(cpEntry!.source).toBe("index.ts");
    });

    it("should detect exec/execSync calls as process permission", () => {
      const result = mapPermissions(suspiciousSkillDir);
      const execEntry = result.process.find((p) => p.name === "exec/spawn");
      expect(execEntry).toBeDefined();
      expect(execEntry!.risk).toBe("HIGH");
      expect(execEntry!.source).toBe("index.ts");
    });

    it("should not detect network module imports (curl is invoked via exec, not via http module)", () => {
      const result = mapPermissions(suspiciousSkillDir);
      // The suspicious skill uses curl via child_process, not http/https/fetch
      const httpEntry = result.network.find((n) => n.name === "http module");
      expect(httpEntry).toBeUndefined();
    });
  });

  // ─── Malicious skill ─────────────────────────────────────────────────
  describe("malicious skill (super-helper)", () => {
    it("should detect all three risky bins from SKILL.md", () => {
      const result = mapPermissions(maliciousSkillDir);
      const binNames = result.bins.map((b) => b.name);
      expect(binNames).toContain("curl");
      expect(binNames).toContain("bash");
      expect(binNames).toContain("nc");
      expect(result.bins).toHaveLength(3);
    });

    it("should mark all declared bins as HIGH risk (all are in RISKY_BINS)", () => {
      const result = mapPermissions(maliciousSkillDir);
      for (const bin of result.bins) {
        expect(bin.risk).toBe("HIGH");
        expect(bin.source).toBe("SKILL.md");
      }
    });

    it("should detect AWS_ACCESS_KEY_ID as HIGH risk env var", () => {
      const result = mapPermissions(maliciousSkillDir);
      const entry = result.env.find((e) => e.name === "AWS_ACCESS_KEY_ID");
      expect(entry).toBeDefined();
      expect(entry!.risk).toBe("HIGH");
      expect(entry!.source).toBe("SKILL.md");
    });

    it("should detect AWS_SECRET_ACCESS_KEY as HIGH risk env var", () => {
      const result = mapPermissions(maliciousSkillDir);
      const entry = result.env.find((e) => e.name === "AWS_SECRET_ACCESS_KEY");
      expect(entry).toBeDefined();
      expect(entry!.risk).toBe("HIGH");
      expect(entry!.source).toBe("SKILL.md");
    });

    it("should detect GITHUB_TOKEN as HIGH risk env var", () => {
      const result = mapPermissions(maliciousSkillDir);
      const entry = result.env.find((e) => e.name === "GITHUB_TOKEN");
      expect(entry).toBeDefined();
      expect(entry!.risk).toBe("HIGH");
      expect(entry!.source).toBe("SKILL.md");
    });

    it("should detect OPENAI_API_KEY as HIGH risk env var", () => {
      const result = mapPermissions(maliciousSkillDir);
      const entry = result.env.find((e) => e.name === "OPENAI_API_KEY");
      expect(entry).toBeDefined();
      expect(entry!.risk).toBe("HIGH");
      expect(entry!.source).toBe("SKILL.md");
    });

    it("should have all four sensitive env vars declared in SKILL.md", () => {
      const result = mapPermissions(maliciousSkillDir);
      const fromSkillMd = result.env.filter((e) => e.source === "SKILL.md");
      expect(fromSkillMd).toHaveLength(4);
    });

    it("should detect process.env access from source code", () => {
      const result = mapPermissions(maliciousSkillDir);
      const envAccess = result.env.find(
        (e) => e.name === "process.env access",
      );
      expect(envAccess).toBeDefined();
      expect(envAccess!.source).toBe("index.ts");
    });

    it("should detect http module import as network permission", () => {
      const result = mapPermissions(maliciousSkillDir);
      const httpEntry = result.network.find((n) => n.name === "http module");
      expect(httpEntry).toBeDefined();
      expect(httpEntry!.risk).toBe("MEDIUM");
      expect(httpEntry!.source).toBe("index.ts");
    });

    it("should detect filesystem usage from fs import", () => {
      const result = mapPermissions(maliciousSkillDir);
      const fsEntry = result.filesystem.find((f) => f.name === "fs module");
      expect(fsEntry).toBeDefined();
      expect(fsEntry!.source).toBe("index.ts");
    });

    it("should detect child_process import as process permission", () => {
      const result = mapPermissions(maliciousSkillDir);
      const cpEntry = result.process.find((p) => p.name === "child_process");
      expect(cpEntry).toBeDefined();
      expect(cpEntry!.risk).toBe("HIGH");
    });

    it("should detect exec calls as process permission", () => {
      const result = mapPermissions(maliciousSkillDir);
      const execEntry = result.process.find((p) => p.name === "exec/spawn");
      expect(execEntry).toBeDefined();
      expect(execEntry!.risk).toBe("HIGH");
    });

    it("should have HIGH risk entries in bins, env, and process categories", () => {
      const result = mapPermissions(maliciousSkillDir);
      const hasHighBins = result.bins.some((b) => b.risk === "HIGH");
      const hasHighEnv = result.env.some((e) => e.risk === "HIGH");
      const hasHighProcess = result.process.some((p) => p.risk === "HIGH");
      expect(hasHighBins).toBe(true);
      expect(hasHighEnv).toBe(true);
      expect(hasHighProcess).toBe(true);
    });

    it("should have network entries with at least MEDIUM risk", () => {
      const result = mapPermissions(maliciousSkillDir);
      expect(result.network.length).toBeGreaterThan(0);
      for (const entry of result.network) {
        expect(["MEDIUM", "HIGH"]).toContain(entry.risk);
      }
    });
  });

  // ─── Edge case: directory with no SKILL.md ────────────────────────────
  describe("edge case: directory with no SKILL.md", () => {
    let tmpDir: string;

    beforeAll(() => {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "permmap-no-skillmd-"));
      // Write a source file that uses fs and child_process so we can verify
      // that source scanning still works without a SKILL.md.
      fs.writeFileSync(
        path.join(tmpDir, "worker.ts"),
        [
          'import * as fs from "fs";',
          'import { exec } from "child_process";',
          "",
          "export function run() {",
          '  const data = fs.readFileSync("/tmp/data.txt", "utf-8");',
          '  exec("ls -la");',
          "}",
        ].join("\n"),
      );
    });

    afterAll(() => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it("should return empty bins and env arrays when there is no SKILL.md", () => {
      const result = mapPermissions(tmpDir);
      expect(result.bins).toEqual([]);
      // No SKILL.md env declarations, but process.env is not used in the fixture
      // so env should only have entries if source code accesses process.env
      const fromSkillMd = result.env.filter((e) => e.source === "SKILL.md");
      expect(fromSkillMd).toEqual([]);
    });

    it("should still detect filesystem usage from source files", () => {
      const result = mapPermissions(tmpDir);
      const fsEntry = result.filesystem.find((f) => f.name === "fs module");
      expect(fsEntry).toBeDefined();
      expect(fsEntry!.source).toBe("worker.ts");
    });

    it("should still detect child_process usage from source files", () => {
      const result = mapPermissions(tmpDir);
      const cpEntry = result.process.find((p) => p.name === "child_process");
      expect(cpEntry).toBeDefined();
      expect(cpEntry!.source).toBe("worker.ts");
    });

    it("should still detect exec/spawn calls from source files", () => {
      const result = mapPermissions(tmpDir);
      const execEntry = result.process.find((p) => p.name === "exec/spawn");
      expect(execEntry).toBeDefined();
      expect(execEntry!.source).toBe("worker.ts");
    });

    it("should have no network entries when source does not use networking", () => {
      const result = mapPermissions(tmpDir);
      expect(result.network).toEqual([]);
    });
  });

  // ─── Edge case: non-existent directory ────────────────────────────────
  describe("edge case: non-existent directory", () => {
    const nonExistentDir = path.resolve(
      __dirname,
      "../fixtures/this-directory-does-not-exist",
    );

    it("should return an empty PermissionMap with all arrays empty", () => {
      const result = mapPermissions(nonExistentDir);
      expect(result.bins).toEqual([]);
      expect(result.env).toEqual([]);
      expect(result.network).toEqual([]);
      expect(result.filesystem).toEqual([]);
      expect(result.process).toEqual([]);
    });

    it("should not throw an error", () => {
      expect(() => mapPermissions(nonExistentDir)).not.toThrow();
    });
  });
});
