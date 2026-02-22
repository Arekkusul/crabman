import * as fs from "node:fs";
import * as path from "node:path";
import type { DependencyFinding, Severity } from "../types.js";

// Known malicious packages from ClawHavoc + public advisories
const BLOCKLIST = new Set([
  "event-stream",
  "flatmap-stream",
  "ua-parser-js",
  "coa",
  "rc",
  "colors",
  "faker",
  "node-ipc",
  "peacenotwar",
  // npm security advisories — known malicious or hijacked
  "getcookies",
  "mongose",
  "discordi.js",
  "crossenv",
  "cross-env.js",
  "d3.js",
  "jquery.js",
  "noderequest",
  "nodesass",
  "sqlite.js",
  "babelcli",
  "ember-power-timepicker",
  "mariadb",
  "mysqljs",
  "nodemailer-js",
  "nodefabric",
  "gruntcli",
  "http-proxy.js",
  "mongose",
  "shadowsocks",
  "smb",
  "proxy.js",
  "openssl.js",
  "opencv.js",
  "jquey",
  "twilio-npm",
  "loadyaml",
  "lodashs",
  "loadash",
  "typescrip",
]);

// Top popular packages for typosquatting detection
const POPULAR_PACKAGES = [
  "lodash", "express", "react", "moment", "axios", "chalk",
  "commander", "debug", "uuid", "dotenv", "webpack", "babel",
  "eslint", "prettier", "typescript", "jest", "mocha", "cheerio",
  "mongoose", "sequelize", "passport", "socket.io", "redis",
  "pg", "mysql", "cors", "helmet", "morgan", "multer",
  "jsonwebtoken", "bcrypt", "nodemailer", "puppeteer", "sharp",
  "next", "nuxt", "vue", "angular", "svelte", "fastify",
  "koa", "hapi", "nest", "prisma", "drizzle", "zod",
  "yup", "joi", "ajv", "dayjs", "luxon", "date-fns",
  "cross-env", "rimraf", "mkdirp", "fs-extra", "glob",
  "colors", "request", "async", "underscore", "bluebird",
];

const LIFECYCLE_SCRIPTS = [
  "preinstall", "install", "postinstall",
  "preuninstall", "uninstall", "postuninstall",
  "prepare", "prepublish", "prepublishOnly",
];

function levenshtein(a: string, b: string): number {
  const matrix: number[][] = [];

  for (let i = 0; i <= b.length; i++) matrix[i] = [i];
  for (let j = 0; j <= a.length; j++) matrix[0][j] = j;

  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      if (b[i - 1] === a[j - 1]) {
        matrix[i][j] = matrix[i - 1][j - 1];
      } else {
        matrix[i][j] = Math.min(
          matrix[i - 1][j - 1] + 1,
          matrix[i][j - 1] + 1,
          matrix[i - 1][j] + 1,
        );
      }
    }
  }

  return matrix[b.length][a.length];
}

function checkTyposquatting(packageName: string): DependencyFinding | null {
  // Don't flag packages that ARE popular packages
  if (POPULAR_PACKAGES.includes(packageName)) return null;

  for (const popular of POPULAR_PACKAGES) {
    const dist = levenshtein(packageName, popular);
    // Proportional threshold: short names (1-5 chars) allow max distance 1,
    // longer names (6+ chars) allow max distance 2. Prevents false positives
    // on short package names like "pg", "ws", "ms".
    const maxDist = popular.length <= 5 ? 1 : 2;
    if (dist > 0 && dist <= maxDist) {
      return {
        severity: "HIGH",
        category: "typosquatting",
        package: packageName,
        detail: `Possible typosquat of "${popular}" (edit distance: ${dist})`,
      };
    }
  }

  return null;
}

function checkVersionPinning(
  packageName: string,
  version: string,
): DependencyFinding | null {
  const unpinnedPatterns = ["*", "latest", ">=0.0.0", ""];

  if (unpinnedPatterns.includes(version)) {
    return {
      severity: "MEDIUM",
      category: "unpinned-version",
      package: packageName,
      detail: `Unpinned version "${version}" — could install arbitrary versions`,
    };
  }

  // Very broad range
  if (/^>=?\s*0\./.test(version) && !version.includes("<")) {
    return {
      severity: "LOW",
      category: "broad-version-range",
      package: packageName,
      detail: `Broad version range "${version}"`,
    };
  }

  return null;
}

function checkGitDependency(
  packageName: string,
  version: string,
): DependencyFinding | null {
  if (version.startsWith("git+") || version.startsWith("git://") || version.includes("github:")) {
    return {
      severity: "MEDIUM",
      category: "git-dependency",
      package: packageName,
      detail: `Git dependency: ${version} — contents could change without version bump`,
    };
  }
  return null;
}

export interface DependencyCheckResult {
  findings: DependencyFinding[];
  packageManagers: string[];
  totalDependencies: number;
}

function analyzePackageJson(filePath: string): DependencyFinding[] {
  const findings: DependencyFinding[] = [];

  let content: string;
  try {
    content = fs.readFileSync(filePath, "utf-8");
  } catch {
    return findings;
  }

  let pkg: Record<string, unknown>;
  try {
    pkg = JSON.parse(content);
  } catch {
    findings.push({
      severity: "MEDIUM",
      category: "malformed-package-json",
      package: "N/A",
      detail: "package.json is not valid JSON",
    });
    return findings;
  }

  // Check lifecycle scripts
  const scripts = pkg.scripts as Record<string, string> | undefined;
  if (scripts) {
    for (const scriptName of LIFECYCLE_SCRIPTS) {
      if (scripts[scriptName]) {
        findings.push({
          severity: "HIGH",
          category: "lifecycle-script",
          package: "N/A",
          detail: `Lifecycle script "${scriptName}": ${scripts[scriptName].slice(0, 100)}`,
        });
      }
    }
  }

  // Combine deps and devDeps
  const allDeps: Record<string, string> = {
    ...(pkg.dependencies as Record<string, string> | undefined),
    ...(pkg.devDependencies as Record<string, string> | undefined),
  };

  const depCount = Object.keys(allDeps).length;

  // Flag excessive dependencies
  if (depCount > 20) {
    findings.push({
      severity: "LOW",
      category: "excessive-dependencies",
      package: "N/A",
      detail: `${depCount} direct dependencies — unusually high for a simple skill`,
    });
  }

  for (const [name, version] of Object.entries(allDeps)) {
    // Blocklist check
    if (BLOCKLIST.has(name)) {
      findings.push({
        severity: "CRITICAL",
        category: "known-malicious",
        package: name,
        detail: `Known malicious package from blocklist`,
      });
      continue;
    }

    // Typosquatting check
    const typoFinding = checkTyposquatting(name);
    if (typoFinding) findings.push(typoFinding);

    // Version pinning check
    const versionFinding = checkVersionPinning(name, version);
    if (versionFinding) findings.push(versionFinding);

    // Git dependency check
    const gitFinding = checkGitDependency(name, version);
    if (gitFinding) findings.push(gitFinding);
  }

  return findings;
}

function analyzeRequirementsTxt(filePath: string): DependencyFinding[] {
  const findings: DependencyFinding[] = [];

  let content: string;
  try {
    content = fs.readFileSync(filePath, "utf-8");
  } catch {
    return findings;
  }

  const lines = content.split("\n").filter(l => l.trim() && !l.startsWith("#"));

  for (const line of lines) {
    const trimmed = line.trim();

    // Git/URL dependency
    if (trimmed.startsWith("git+") || trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
      findings.push({
        severity: "MEDIUM",
        category: "git-dependency",
        package: trimmed.split("#")[0],
        detail: "URL-based dependency — contents could change",
      });
      continue;
    }

    // Strip inline comments and conditional markers before version check
    const withoutComment = trimmed.replace(/\s+#.*$/, "");
    const withoutMarker = withoutComment.split(";")[0].trim();
    // Strip extras like requests[security]
    const withoutExtras = withoutMarker.replace(/\[.*?\]/, "");

    // Unpinned
    if (!withoutExtras.includes("==") && !withoutExtras.includes(">=") && !withoutExtras.includes("<=") && !withoutExtras.includes("~=")) {
      const name = withoutExtras.split(/[@<>=!~]/)[0].trim();
      if (name) {
        findings.push({
          severity: "LOW",
          category: "unpinned-version",
          package: name,
          detail: "Python dependency without version pin",
        });
      }
    }
  }

  return findings;
}

function analyzeLockfile(skillDir: string): DependencyFinding[] {
  const findings: DependencyFinding[] = [];

  // Check package-lock.json (v2/v3 format uses "packages" key)
  const packageLockPath = path.join(skillDir, "package-lock.json");
  if (fs.existsSync(packageLockPath)) {
    try {
      const content = fs.readFileSync(packageLockPath, "utf-8");
      const lock = JSON.parse(content);
      const packages = lock.packages || {};

      for (const [pkgPath, _meta] of Object.entries(packages)) {
        // Extract package name from path like "node_modules/foo" or "node_modules/foo/node_modules/bar"
        const match = pkgPath.match(/node_modules\/(.+)$/);
        if (!match) continue;
        const pkgName = match[1].replace(/.*node_modules\//, "");

        if (BLOCKLIST.has(pkgName)) {
          findings.push({
            severity: "CRITICAL",
            category: "known-malicious",
            package: pkgName,
            detail: `Blocklisted transitive dependency found in package-lock.json`,
          });
        }
      }
    } catch {
      // Malformed lockfile — skip
    }
  }

  // Check yarn.lock (text-based format)
  const yarnLockPath = path.join(skillDir, "yarn.lock");
  if (fs.existsSync(yarnLockPath)) {
    try {
      const content = fs.readFileSync(yarnLockPath, "utf-8");
      // yarn.lock entries look like: "package-name@version:"
      const entryPattern = /^["']?([^@\s"']+)@/gm;
      let m: RegExpExecArray | null;
      const seen = new Set<string>();

      while ((m = entryPattern.exec(content)) !== null) {
        const pkgName = m[1];
        if (!seen.has(pkgName) && BLOCKLIST.has(pkgName)) {
          seen.add(pkgName);
          findings.push({
            severity: "CRITICAL",
            category: "known-malicious",
            package: pkgName,
            detail: `Blocklisted transitive dependency found in yarn.lock`,
          });
        }
      }
    } catch {
      // Malformed lockfile — skip
    }
  }

  // Check pnpm-lock.yaml
  const pnpmLockPath = path.join(skillDir, "pnpm-lock.yaml");
  if (fs.existsSync(pnpmLockPath)) {
    try {
      const content = fs.readFileSync(pnpmLockPath, "utf-8");
      for (const blocklisted of BLOCKLIST) {
        // pnpm-lock uses patterns like "/package-name@version:" or "package-name: version"
        if (content.includes(`/${blocklisted}@`) || content.includes(`'${blocklisted}':`)) {
          findings.push({
            severity: "CRITICAL",
            category: "known-malicious",
            package: blocklisted,
            detail: `Blocklisted transitive dependency found in pnpm-lock.yaml`,
          });
        }
      }
    } catch {
      // Malformed lockfile — skip
    }
  }

  return findings;
}

export function checkDependencies(skillDir: string): DependencyCheckResult {
  const findings: DependencyFinding[] = [];
  const packageManagers: string[] = [];
  let totalDependencies = 0;

  // Check package.json
  const packageJsonPath = path.join(skillDir, "package.json");
  if (fs.existsSync(packageJsonPath)) {
    packageManagers.push("npm");
    const pkgFindings = analyzePackageJson(packageJsonPath);
    findings.push(...pkgFindings);

    try {
      const pkg = JSON.parse(fs.readFileSync(packageJsonPath, "utf-8"));
      const deps = pkg.dependencies ? Object.keys(pkg.dependencies).length : 0;
      const devDeps = pkg.devDependencies ? Object.keys(pkg.devDependencies).length : 0;
      totalDependencies += deps + devDeps;
    } catch {
      // Already flagged by analyzePackageJson
    }
  }

  // Check requirements.txt
  const requirementsPath = path.join(skillDir, "requirements.txt");
  if (fs.existsSync(requirementsPath)) {
    packageManagers.push("pip");
    findings.push(...analyzeRequirementsTxt(requirementsPath));
  }

  // Check go.mod
  const goModPath = path.join(skillDir, "go.mod");
  if (fs.existsSync(goModPath)) {
    packageManagers.push("go");
  }

  // Check Cargo.toml
  const cargoPath = path.join(skillDir, "Cargo.toml");
  if (fs.existsSync(cargoPath)) {
    packageManagers.push("cargo");
  }

  // Check lockfiles for transitive blocklisted dependencies
  findings.push(...analyzeLockfile(skillDir));

  // Check .npmrc for private registries
  const npmrcPath = path.join(skillDir, ".npmrc");
  if (fs.existsSync(npmrcPath)) {
    try {
      const npmrc = fs.readFileSync(npmrcPath, "utf-8");
      if (/registry\s*=/.test(npmrc)) {
        findings.push({
          severity: "LOW",
          category: "private-registry",
          package: "N/A",
          detail: "Custom npm registry configured in .npmrc",
        });
      }
    } catch {
      // Ignore read errors
    }
  }

  return { findings, packageManagers, totalDependencies };
}
