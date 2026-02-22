export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface Finding {
  severity: Severity;
  category: string;
  file: string;
  line: number;
  pattern: string;
  description: string;
}

export interface DependencyFinding {
  severity: Severity;
  category: string;
  package: string;
  detail: string;
}

export interface PermissionMap {
  bins: PermissionEntry[];
  env: PermissionEntry[];
  network: PermissionEntry[];
  filesystem: PermissionEntry[];
  process: PermissionEntry[];
}

export interface PermissionEntry {
  name: string;
  source: string;
  risk: Severity;
}

export type ScoreBand = "SAFE" | "CAUTION" | "DANGEROUS" | "CRITICAL";

export interface ThreatScore {
  score: number;
  band: ScoreBand;
  breakdown: ScoreBreakdown;
}

export interface ScoreBreakdown {
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  dependencyScore: number;
  permissionScore: number;
  malformedPenalty: number;
  bonuses: number;
  chainBonus: number;
}

export type PolicyLevel = "STRICT" | "MODERATE" | "PERMISSIVE";

export interface SandboxPolicy {
  level: PolicyLevel;
  network: "none" | "localhost" | "outbound";
  filesystemWrite: "none" | "tmp" | "tmp+workspace";
  envVars: "none" | "filtered" | "full";
  timeout: number;
  memoryLimit: string;
  cpuLimit: string;
  pidLimit: number;
}

export interface DockerRunFlags {
  network: string;
  memory: string;
  cpus: string;
  pidsLimit: number;
  readOnly: boolean;
  tmpfs: Record<string, string>;
  volumes: string[];
  env: string[];
  timeout: number;
  capDrop?: string[];
  securityOpt?: string[];
  user?: string;
}

export interface SandboxResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  filesystemChanges: string[];
}

export type ReportFormat = "markdown" | "json" | "summary";

export interface ScanAttestation {
  toolName: string;
  toolVersion: string;
  nodeVersion: string;
  platform: string;
  timestamp: string;
  scanDurationMs: number;
}

export interface ScanReport {
  skillName: string;
  skillVersion: string;
  scanTimestamp: string;
  threatScore: ThreatScore;
  findings: Finding[];
  dependencyFindings: DependencyFinding[];
  permissions: PermissionMap;
  recommendations: string[];
  sandboxResult?: SandboxResult;
  sandboxError?: string;
  attestation?: ScanAttestation;
}
