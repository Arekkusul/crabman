import * as fs from "node:fs";
import * as path from "node:path";
import YAML from "yaml";
import type { PermissionEntry, PermissionMap, Severity } from "../types.js";

interface SkillFrontmatter {
  name?: string;
  version?: string;
  description?: string;
  metadata?: {
    openclaw?: {
      requires?: {
        bins?: string[];
        env?: string[];
        config?: string[];
        os?: string[];
      };
    };
  };
}

const SENSITIVE_ENVS = new Set([
  "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
  "GITHUB_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
  "DATABASE_URL", "PRIVATE_KEY", "SSH_PRIVATE_KEY",
  "STRIPE_SECRET_KEY", "SENDGRID_API_KEY",
]);

const RISKY_BINS = new Set([
  "curl", "wget", "nc", "ncat", "netcat", "socat",
  "bash", "sh", "zsh", "python", "perl", "ruby",
  "ssh", "scp", "rsync", "docker", "kubectl",
]);

interface SourcePattern {
  category: keyof PermissionMap;
  name: string;
  pattern: RegExp;
  risk: Severity;
}

const SOURCE_PATTERNS: SourcePattern[] = [
  // Network
  { category: "network", name: "http module", pattern: /require\s*\(\s*['"`](?:http|https)['"`]\)|import\s.*from\s+['"`](?:http|https)['"`]/, risk: "MEDIUM" },
  { category: "network", name: "net module", pattern: /require\s*\(\s*['"`](?:net|dgram)['"`]\)|import\s.*from\s+['"`](?:net|dgram)['"`]/, risk: "MEDIUM" },
  { category: "network", name: "fetch API", pattern: /\bfetch\s*\(/, risk: "LOW" },
  { category: "network", name: "axios", pattern: /require\s*\(\s*['"`]axios['"`]\)|import\s.*from\s+['"`]axios['"`]/, risk: "LOW" },
  { category: "network", name: "node-fetch", pattern: /require\s*\(\s*['"`]node-fetch['"`]\)|import\s.*from\s+['"`]node-fetch['"`]/, risk: "LOW" },
  { category: "network", name: "WebSocket", pattern: /require\s*\(\s*['"`]ws['"`]\)|new\s+WebSocket/, risk: "MEDIUM" },
  // Filesystem
  { category: "filesystem", name: "fs module", pattern: /require\s*\(\s*['"`](?:fs|fs\/promises)['"`]\)|import\s.*from\s+['"`](?:fs|fs\/promises)['"`]/, risk: "LOW" },
  { category: "filesystem", name: "fs-extra", pattern: /require\s*\(\s*['"`]fs-extra['"`]\)|import\s.*from\s+['"`]fs-extra['"`]/, risk: "LOW" },
  { category: "filesystem", name: "glob/readdir", pattern: /readdir|glob\(|walkDir|scanDir/, risk: "LOW" },
  // Process
  { category: "process", name: "child_process", pattern: /require\s*\(\s*['"`]child_process['"`]\)|import\s.*from\s+['"`]child_process['"`]/, risk: "HIGH" },
  { category: "process", name: "exec/spawn", pattern: /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(/, risk: "HIGH" },
  { category: "process", name: "execa", pattern: /require\s*\(\s*['"`]execa['"`]\)|import\s.*from\s+['"`]execa['"`]/, risk: "MEDIUM" },
  // Env
  { category: "env", name: "process.env access", pattern: /process\.env\b/, risk: "LOW" },
];

function parseFrontmatter(skillMdPath: string): SkillFrontmatter | null {
  let content: string;
  try {
    content = fs.readFileSync(skillMdPath, "utf-8");
  } catch {
    return null;
  }

  if (!content.startsWith("---")) return null;

  const endIndex = content.indexOf("---", 3);
  if (endIndex === -1) return null;

  const yamlContent = content.slice(3, endIndex).trim();
  try {
    return YAML.parse(yamlContent) as SkillFrontmatter;
  } catch {
    return null;
  }
}

function scanSourceFiles(skillDir: string): PermissionEntry[] {
  const entries: PermissionEntry[] = [];
  const seen = new Set<string>();

  const files = collectSourceFiles(skillDir);

  for (const filePath of files) {
    let content: string;
    try {
      content = fs.readFileSync(filePath, "utf-8");
    } catch {
      continue;
    }

    const relPath = path.relative(skillDir, filePath);

    for (const sp of SOURCE_PATTERNS) {
      if (sp.pattern.test(content) && !seen.has(`${sp.category}:${sp.name}`)) {
        seen.add(`${sp.category}:${sp.name}`);
        entries.push({
          name: sp.name,
          source: relPath,
          risk: sp.risk,
        });
      }
    }
  }

  return entries;
}

function collectSourceFiles(dir: string, depth: number = 0): string[] {
  if (depth > 10) return [];

  const files: string[] = [];
  let entries: fs.Dirent[];

  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return files;
  }

  const sourceExtensions = new Set([".ts", ".js", ".mjs", ".cjs", ".py", ".sh"]);

  for (const entry of entries) {
    if (entry.name === "node_modules" || entry.name.startsWith(".")) continue;

    const fullPath = path.join(dir, entry.name);

    if (entry.isDirectory()) {
      files.push(...collectSourceFiles(fullPath, depth + 1));
    } else if (sourceExtensions.has(path.extname(entry.name).toLowerCase())) {
      files.push(fullPath);
    }
  }

  return files;
}

export function mapPermissions(skillDir: string): PermissionMap {
  const permissions: PermissionMap = {
    bins: [],
    env: [],
    network: [],
    filesystem: [],
    process: [],
  };

  // Extract from SKILL.md frontmatter
  const skillMdPath = path.join(skillDir, "SKILL.md");
  const frontmatter = parseFrontmatter(skillMdPath);

  if (frontmatter?.metadata?.openclaw?.requires) {
    const requires = frontmatter.metadata.openclaw.requires;

    if (requires.bins) {
      for (const bin of requires.bins) {
        permissions.bins.push({
          name: bin,
          source: "SKILL.md",
          risk: RISKY_BINS.has(bin) ? "HIGH" : "LOW",
        });
      }
    }

    if (requires.env) {
      for (const envVar of requires.env) {
        permissions.env.push({
          name: envVar,
          source: "SKILL.md",
          risk: SENSITIVE_ENVS.has(envVar) ? "HIGH" : "LOW",
        });
      }
    }
  }

  // Extract from source code
  const sourcePermissions = scanSourceFiles(skillDir);
  for (const perm of sourcePermissions) {
    const category = perm.name.includes("env") ? "env" : perm.risk === "HIGH" && perm.name.includes("process") ? "process" : null;
    // Route to the correct category based on SOURCE_PATTERNS match
    // The category is already correctly assigned by SOURCE_PATTERNS
    const sp = SOURCE_PATTERNS.find(p => p.name === perm.name);
    if (sp) {
      permissions[sp.category].push(perm);
    }
  }

  return permissions;
}

export { parseFrontmatter, type SkillFrontmatter };
