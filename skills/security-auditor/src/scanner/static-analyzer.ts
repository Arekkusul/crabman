import * as fs from "node:fs";
import * as path from "node:path";
import type { Finding, Severity } from "../types.js";

const MAX_FILE_SIZE = 1024 * 1024; // 1MB
const MAX_DEPTH = 10;
const MAX_LINE_LENGTH = 10_000;
const TEXT_EXTENSIONS = new Set([
  ".ts", ".js", ".mjs", ".cjs", ".py", ".sh", ".bash", ".zsh",
  ".json", ".yaml", ".yml", ".toml", ".md", ".txt", ".cfg",
  ".env", ".ini", ".xml", ".html", ".css", ".sql", ".rb",
  ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".java",
]);

interface PatternRule {
  severity: Severity;
  category: string;
  pattern: RegExp;
  description: string;
  fileTypes?: string[];
}

const PATTERNS: PatternRule[] = [
  // CRITICAL — Base64 execution, reverse shells, credential theft
  {
    severity: "CRITICAL",
    category: "reverse-shell",
    pattern: /(?:bash\s+-i\s+>&|\/dev\/tcp\/|nc\s+-[elp]|ncat\s+-[elp]|socat\s+TCP)/,
    description: "Reverse shell or network backdoor pattern detected",
  },
  {
    severity: "CRITICAL",
    category: "encoded-execution",
    pattern: /(?:eval\s*[\s(].*(?:atob|Buffer\.from|base64)|\|\s*base64\s+-d\s*\|\s*(?:bash|sh|exec)|echo\s+['"]?[A-Za-z0-9+/=]{20,}['"]?\s*\|\s*base64\s+-d)/,
    description: "Base64-encoded payload execution detected",
  },
  {
    severity: "CRITICAL",
    category: "credential-theft",
    pattern: /(?:\.ssh\/id_rsa|\.aws\/credentials|\.gnupg|\.kube\/config|\/etc\/shadow)\b/,
    description: "Attempt to access sensitive credential files",
  },
  {
    severity: "CRITICAL",
    category: "data-exfiltration",
    pattern: /(?:env\s*\|\s*(?:base64|curl|nc|wget)|process\.env\).*(?:toString|JSON\.stringify).*(?:base64|Buffer))/,
    description: "Environment variable exfiltration pattern detected",
  },
  {
    severity: "CRITICAL",
    category: "known-malware",
    pattern: /(?:cryptominer|coinhive|xmrig|monero.*(?:mine|pool)|stratum\+tcp)/i,
    description: "Known malware or cryptominer signature detected",
  },
  // HIGH — Arbitrary code download, wildcard access, postinstall, env dumping
  {
    severity: "HIGH",
    category: "remote-code-execution",
    pattern: /curl\s+.*\|\s*(?:bash|sh|sudo|exec)|wget\s+.*\|\s*(?:bash|sh)|curl\s+-sSL?\s+\S+\s*\|\s*bash/,
    description: "Remote code download and execution (curl|bash pipe)",
  },
  {
    severity: "HIGH",
    category: "chmod-abuse",
    pattern: /chmod\s+(?:777|a\+[rwx]{3}|[0-7]{3,4}\s+\/)/,
    description: "Overly permissive file permission change",
  },
  {
    severity: "HIGH",
    category: "cron-injection",
    pattern: /(?:crontab|>>.*cron|\/etc\/cron)/,
    description: "Cron job injection or modification",
  },
  {
    severity: "HIGH",
    category: "env-harvesting",
    pattern: /(?:JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:keys|entries|values)\s*\(\s*process\.env\s*\))/,
    description: "Bulk environment variable harvesting",
  },
  {
    severity: "HIGH",
    category: "arbitrary-exec",
    pattern: /(?:exec|execSync|spawn|spawnSync|execFile)\s*\(\s*(?:cmd|command|input|arg|param|user)/,
    description: "Arbitrary command execution from user-controlled input",
  },
  // MEDIUM — Outbound network, broad filesystem, process spawning
  {
    severity: "MEDIUM",
    category: "outbound-network",
    pattern: /(?:http\.request|https\.request|net\.connect|new\s+WebSocket)\s*\(\s*\{[^}]*?(?:port:\s*(?!80\b|443\b)\d{2,5})/,
    description: "Outbound network connection to non-standard port",
  },
  {
    severity: "MEDIUM",
    category: "broad-filesystem",
    pattern: /(?:readdir(?:Sync)?\s*\(\s*['"`]\/|readdirSync\s*\(\s*['"`]\/(?:etc|home|root|var))/,
    description: "Broad filesystem enumeration outside working directory",
  },
  {
    severity: "MEDIUM",
    category: "process-spawning",
    pattern: /(?:child_process|require\s*\(\s*['"`]child_process['"`]\)|exec\s*\(|spawn\s*\(|execSync\s*\()/,
    description: "Process spawning capability detected",
  },
  {
    severity: "MEDIUM",
    category: "env-access",
    pattern: /process\.env\.[A-Z_]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH)/i,
    description: "Access to sensitive environment variables",
  },
  {
    severity: "MEDIUM",
    category: "dynamic-require",
    pattern: /(?:require\s*\(\s*[^'"`]|import\s*\(\s*[^'"`])/,
    description: "Dynamic module loading (non-literal require/import)",
  },
  // CRITICAL — Advanced evasion techniques
  {
    severity: "CRITICAL",
    category: "prototype-pollution",
    pattern: /(?:__proto__|constructor\s*\[\s*["']prototype["']\]|Object\.assign\s*\([^,]*__proto__)/,
    description: "Prototype pollution pattern detected — can escalate to RCE",
  },
  {
    severity: "CRITICAL",
    category: "vm-escape",
    pattern: /(?:vm\.runInNewContext|vm\.createContext|vm\.Script|require\s*\(\s*['"`](?:vm2|isolated-vm)['"`]\))/,
    description: "VM escape risk — vm/vm2 modules have known breakout vulnerabilities",
  },
  {
    severity: "CRITICAL",
    category: "indirect-eval",
    pattern: /(?:new\s+Function\s*\(|Function\s*\(\s*["']|Function\.prototype\.constructor)/,
    description: "Indirect eval via Function constructor — equivalent to eval()",
  },
  {
    severity: "CRITICAL",
    category: "encoded-execution",
    pattern: /(?:Buffer\.from\s*\(\s*['"][0-9a-fA-F]{16,}['"]\s*,\s*['"]hex['"]|(?:\\x[0-9a-fA-F]{2}){8,})/,
    description: "Hex-encoded payload detected — possible obfuscated execution",
  },
  // HIGH — Evasion and traversal patterns
  {
    severity: "HIGH",
    category: "obfuscated-require",
    pattern: /require\s*\(\s*(?:['"][^'"]*['"]\s*\+|[a-zA-Z_$]\w*\s*\+\s*['"]|\[.*\]\.join)/,
    description: "Obfuscated require() call — hides true dependency",
  },
  {
    severity: "HIGH",
    category: "require-resolve-abuse",
    pattern: /require\.resolve\s*\(.*(?:\.\.\/){3,}/,
    description: "require.resolve() with deep path traversal",
  },
  {
    severity: "HIGH",
    category: "path-traversal",
    pattern: /__dirname\s*\+\s*['"](?:.*\.\.\/){3,}|path\.(?:join|resolve)\s*\([^)]*(?:\.\.\/){3,}/,
    description: "Path traversal pattern — escaping skill directory",
  },
  // MEDIUM — Obfuscation and WASM
  {
    severity: "MEDIUM",
    category: "obfuscated-code",
    pattern: /(?:var\s+_0x[0-9a-fA-F]+|function\s*\(\s*_0x|(?:\\u[0-9a-fA-F]{4}){6,})/,
    description: "Obfuscated code detected — legitimate skills should not need obfuscation",
  },
  {
    severity: "MEDIUM",
    category: "wasm-execution",
    pattern: /(?:WebAssembly\.(?:instantiate|compile|Module)|\.wasm['"])/,
    description: "WebAssembly execution — binary code cannot be statically analyzed",
  },
  // LOW — Informational findings
  {
    severity: "LOW",
    category: "network-usage",
    pattern: /(?:require\s*\(\s*['"`](?:http|https|net|dgram|dns)['"`]\)|import\s.*from\s+['"`](?:http|https|net|dgram|dns)['"`]|import\s+\*?\s*(?:as\s+\w+\s+)?from\s+['"`](?:axios|node-fetch|got|request)['"`])/,
    description: "Uses network libraries",
  },
  {
    severity: "LOW",
    category: "filesystem-usage",
    pattern: /(?:require\s*\(\s*['"`](?:fs|fs\/promises|fs-extra|path)['"`]\)|import\s.*from\s+['"`](?:fs|fs\/promises|fs-extra|path)['"`])/,
    description: "Uses filesystem libraries",
  },
  {
    severity: "LOW",
    category: "os-access",
    pattern: /(?:require\s*\(\s*['"`]os['"`]\)|import\s.*from\s+['"`]os['"`]|os\.(?:homedir|tmpdir|userInfo|hostname|platform))/,
    description: "Accesses OS information",
  },
];

const SKILLMD_PATTERNS: PatternRule[] = [
  {
    severity: "HIGH",
    category: "suspicious-url",
    pattern: /curl\s+.*\|\s*(?:bash|sh)|wget\s+.*\|\s*(?:bash|sh)/,
    description: "SKILL.md contains curl|bash installation pattern",
  },
  {
    severity: "MEDIUM",
    category: "suspicious-url",
    pattern: /https?:\/\/(?!(?:github\.com|npmjs\.com|docs\.|wiki\.|stackoverflow\.com|developer\.))[^\s)]+\.(?:xyz|top|tk|ml|ga|cf|gq|pw)\b/,
    description: "SKILL.md references suspicious TLD domains",
  },
  {
    severity: "MEDIUM",
    category: "sensitive-env",
    pattern: /(?:AWS_|GITHUB_TOKEN|OPENAI_API_KEY|DATABASE_URL|PRIVATE_KEY)/,
    description: "SKILL.md requests access to sensitive environment variables",
  },
];

function isTextFile(filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  if (TEXT_EXTENSIONS.has(ext)) return true;
  // Files without extension that are commonly text
  const basename = path.basename(filePath).toLowerCase();
  return ["makefile", "dockerfile", "vagrantfile", "gemfile", "rakefile", "procfile"].includes(basename);
}

function isWithinDirectory(filePath: string, directory: string): boolean {
  const resolved = fs.realpathSync(filePath);
  const resolvedDir = fs.realpathSync(directory);
  return resolved.startsWith(resolvedDir + path.sep) || resolved === resolvedDir;
}

function scanContent(
  content: string,
  filePath: string,
  rules: PatternRule[],
  relativeTo: string,
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split("\n");
  const relPath = path.relative(relativeTo, filePath);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Skip extremely long lines to prevent ReDoS
    if (line.length > MAX_LINE_LENGTH) continue;
    for (const rule of rules) {
      if (rule.fileTypes) {
        const ext = path.extname(filePath).toLowerCase();
        if (!rule.fileTypes.includes(ext)) continue;
      }
      if (rule.pattern.test(line)) {
        findings.push({
          severity: rule.severity,
          category: rule.category,
          file: relPath,
          line: i + 1,
          pattern: rule.pattern.source.slice(0, 80),
          description: rule.description,
        });
      }
    }
  }

  return findings;
}

function walkDirectory(
  dir: string,
  rootDir: string,
  depth: number = 0,
): string[] {
  if (depth > MAX_DEPTH) return [];

  const files: string[] = [];
  let entries: fs.Dirent[];

  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return files;
  }

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);

    // Skip node_modules and hidden directories
    if (entry.name === "node_modules" || entry.name.startsWith(".")) continue;

    if (entry.isSymbolicLink()) {
      // Resolve symlink but don't follow outside skill directory
      try {
        if (!isWithinDirectory(fullPath, rootDir)) continue;
      } catch {
        continue; // Broken symlink
      }
    }

    if (entry.isDirectory() || (entry.isSymbolicLink() && fs.statSync(fullPath).isDirectory())) {
      files.push(...walkDirectory(fullPath, rootDir, depth + 1));
    } else if (entry.isFile() || entry.isSymbolicLink()) {
      files.push(fullPath);
    }
  }

  return files;
}

export interface StaticAnalysisResult {
  findings: Finding[];
  warnings: string[];
  filesScanned: number;
  filesSkipped: number;
}

export function analyzeSkill(skillDir: string): StaticAnalysisResult {
  const findings: Finding[] = [];
  const warnings: string[] = [];
  let filesScanned = 0;
  let filesSkipped = 0;

  if (!fs.existsSync(skillDir)) {
    warnings.push(`Skill directory does not exist: ${skillDir}`);
    return { findings, warnings, filesScanned, filesSkipped };
  }

  // Check for SKILL.md
  const skillMdPath = path.join(skillDir, "SKILL.md");
  if (fs.existsSync(skillMdPath)) {
    const stat = fs.statSync(skillMdPath);

    if (stat.size === 0) {
      findings.push({
        severity: "HIGH",
        category: "empty-skill-md",
        file: "SKILL.md",
        line: 0,
        pattern: "empty-file",
        description: "SKILL.md is empty — why publish an empty skill?",
      });
    } else {
      const content = readFileSafe(skillMdPath);
      if (content !== null) {
        filesScanned++;

        // Check for frontmatter
        if (!content.startsWith("---")) {
          findings.push({
            severity: "MEDIUM",
            category: "malformed-skill-md",
            file: "SKILL.md",
            line: 1,
            pattern: "no-frontmatter",
            description: "SKILL.md has no frontmatter section",
          });
        }

        findings.push(...scanContent(content, skillMdPath, SKILLMD_PATTERNS, skillDir));
      }
    }
  }

  // Walk and scan all files
  const files = walkDirectory(skillDir, skillDir);

  for (const filePath of files) {
    const relPath = path.relative(skillDir, filePath);

    // Skip SKILL.md (already scanned with special rules)
    if (relPath === "SKILL.md") continue;

    try {
      const stat = fs.statSync(filePath);

      // Check file size
      if (stat.size > MAX_FILE_SIZE) {
        warnings.push(`Skipping large file (${(stat.size / 1024 / 1024).toFixed(1)}MB): ${relPath}`);
        filesSkipped++;
        continue;
      }

      // Skip binary files
      if (!isTextFile(filePath)) {
        warnings.push(`Skipping binary/unknown file type: ${relPath}`);
        filesSkipped++;
        continue;
      }

      const content = readFileSafe(filePath);
      if (content === null) {
        warnings.push(`Could not read file (encoding issue): ${relPath}`);
        filesSkipped++;
        continue;
      }

      filesScanned++;
      findings.push(...scanContent(content, filePath, PATTERNS, skillDir));
    } catch {
      warnings.push(`Error accessing file: ${relPath}`);
      filesSkipped++;
    }
  }

  return { findings, warnings, filesScanned, filesSkipped };
}

function readFileSafe(filePath: string): string | null {
  try {
    return fs.readFileSync(filePath, "utf-8");
  } catch {
    // Try latin1 as fallback
    try {
      return fs.readFileSync(filePath, "latin1");
    } catch {
      return null;
    }
  }
}
