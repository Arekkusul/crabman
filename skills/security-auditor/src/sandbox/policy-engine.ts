import type {
  DockerRunFlags,
  PolicyLevel,
  SandboxPolicy,
  ThreatScore,
} from "../types.js";

export function determinePolicyLevel(threatScore: ThreatScore): PolicyLevel {
  if (threatScore.score >= 51) return "STRICT";
  if (threatScore.score >= 26) return "MODERATE";
  return "PERMISSIVE";
}

export function createPolicy(level: PolicyLevel): SandboxPolicy {
  switch (level) {
    case "STRICT":
      return {
        level: "STRICT",
        network: "none",
        filesystemWrite: "none",
        envVars: "none",
        timeout: 10,
        memoryLimit: "128m",
        cpuLimit: "0.25",
        pidLimit: 32,
      };
    case "MODERATE":
      return {
        level: "MODERATE",
        network: "localhost",
        filesystemWrite: "tmp",
        envVars: "filtered",
        timeout: 30,
        memoryLimit: "256m",
        cpuLimit: "0.5",
        pidLimit: 64,
      };
    case "PERMISSIVE":
      return {
        level: "PERMISSIVE",
        network: "outbound",
        filesystemWrite: "tmp+workspace",
        envVars: "full",
        timeout: 60,
        memoryLimit: "512m",
        cpuLimit: "1.0",
        pidLimit: 128,
      };
  }
}

export function policyToDockerFlags(
  policy: SandboxPolicy,
  skillPath: string,
  envVars?: Record<string, string>,
): DockerRunFlags {
  // Network mode
  let network: string;
  switch (policy.network) {
    case "none":
      network = "none";
      break;
    case "localhost":
      network = "bridge";
      break;
    case "outbound":
      network = "bridge";
      break;
  }

  // Volumes
  const volumes: string[] = [`${skillPath}:/skill:ro`];
  if (policy.filesystemWrite === "tmp+workspace") {
    volumes.push("/tmp/guardian-workspace:/workspace:rw");
  }

  // Tmpfs
  const tmpfs: Record<string, string> = {};
  if (policy.filesystemWrite !== "none") {
    tmpfs["/tmp"] = "size=16m";
  }

  // Environment variables
  const env: string[] = [];
  if (envVars) {
    if (policy.envVars === "full") {
      for (const [key, value] of Object.entries(envVars)) {
        env.push(`${key}=${value}`);
      }
    } else if (policy.envVars === "filtered") {
      // Only pass non-sensitive vars
      const sensitivePatterns = /^(AWS_|GITHUB_|OPENAI_|ANTHROPIC_|PRIVATE_|SECRET_|STRIPE_|TWILIO_|SLACK_|SENDGRID_|SUPABASE_|FIREBASE_|POSTGRES_|DATABASE_URL$|REDIS_URL$|MONGODB_URI$|.*PASSWORD|.*TOKEN|.*KEY$|.*_DSN$|.*CREDENTIAL)/i;
      for (const [key, value] of Object.entries(envVars)) {
        if (!sensitivePatterns.test(key)) {
          env.push(`${key}=${value}`);
        }
      }
    }
    // "none" means no env vars passed
  }

  // Security flags based on policy level
  let capDrop: string[] | undefined;
  let securityOpt: string[] | undefined;
  let user: string | undefined;

  switch (policy.level) {
    case "STRICT":
      capDrop = ["ALL"];
      securityOpt = ["no-new-privileges:true"];
      user = "65534:65534"; // nobody
      break;
    case "MODERATE":
      capDrop = ["NET_RAW", "SYS_ADMIN", "SYS_PTRACE", "MKNOD"];
      securityOpt = ["no-new-privileges:true"];
      break;
    case "PERMISSIVE":
      capDrop = ["SYS_ADMIN", "SYS_PTRACE"];
      securityOpt = ["no-new-privileges:true"];
      break;
  }

  return {
    network,
    memory: policy.memoryLimit,
    cpus: policy.cpuLimit,
    pidsLimit: policy.pidLimit,
    readOnly: policy.filesystemWrite === "none",
    tmpfs,
    volumes,
    env,
    timeout: policy.timeout,
    capDrop,
    securityOpt,
    user,
  };
}
