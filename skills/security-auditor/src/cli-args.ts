import { parseArgs } from "node:util";
import type { ScoreBand, ReportFormat } from "./types.js";

export type CliCommand = "scan" | "sandbox" | "report";

export interface ParsedArgs {
  command: CliCommand;
  path: string;
  format: ReportFormat;
  skipSandbox: boolean;
  threshold: ScoreBand;
  envVars: Record<string, string>;
  image?: string;
  help: boolean;
  version: boolean;
}

export const BAND_ORDER: Record<ScoreBand, number> = {
  SAFE: 0,
  CAUTION: 1,
  DANGEROUS: 2,
  CRITICAL: 3,
};

const VALID_COMMANDS = new Set<string>(["scan", "sandbox", "report"]);
const VALID_FORMATS = new Set<string>(["markdown", "json", "summary"]);
const VALID_BANDS = new Set<string>(["SAFE", "CAUTION", "DANGEROUS", "CRITICAL"]);

const OPTIONS = {
  format:         { type: "string"  as const, short: "f" as const, default: "markdown" },
  "skip-sandbox": { type: "boolean" as const,                      default: false },
  threshold:      { type: "string"  as const, short: "t" as const, default: "DANGEROUS" },
  env:            { type: "string"  as const, short: "e" as const, multiple: true as const },
  image:          { type: "string"  as const, short: "i" as const },
  help:           { type: "boolean" as const, short: "h" as const, default: false },
  version:        { type: "boolean" as const, short: "v" as const, default: false },
};

export function validateCommand(cmd: string): CliCommand {
  if (!VALID_COMMANDS.has(cmd)) {
    throw new Error(`Unknown command: ${cmd}`);
  }
  return cmd as CliCommand;
}

export function validateFormat(fmt: string): ReportFormat {
  if (!VALID_FORMATS.has(fmt)) {
    throw new Error(`Invalid format: ${fmt}`);
  }
  return fmt as ReportFormat;
}

export function validateThreshold(band: string): ScoreBand {
  if (!VALID_BANDS.has(band)) {
    throw new Error(`Invalid threshold: ${band}`);
  }
  return band as ScoreBand;
}

export function parseEnvFlags(envArgs: string[]): Record<string, string> {
  const result: Record<string, string> = {};
  for (const arg of envArgs) {
    const eqIdx = arg.indexOf("=");
    if (eqIdx === -1 || eqIdx === 0) {
      throw new Error(`Invalid env format: ${arg} (expected KEY=VALUE)`);
    }
    const key = arg.slice(0, eqIdx);
    const value = arg.slice(eqIdx + 1);
    result[key] = value;
  }
  return result;
}

export function parseCliArgs(argv: string[]): ParsedArgs {
  const { values, positionals } = parseArgs({
    args: argv.slice(2),
    options: OPTIONS,
    allowPositionals: true,
    strict: true,
  });

  const help = values.help as boolean;
  const version = values.version as boolean;

  // --help and --version don't require command/path
  if (help || version) {
    return {
      command: "scan" as CliCommand,
      path: "",
      format: "markdown",
      skipSandbox: false,
      threshold: "DANGEROUS",
      envVars: {},
      help,
      version,
    };
  }

  if (positionals.length === 0) {
    throw new Error("Missing command. Usage: guardian <command> <path> [options]");
  }

  const command = validateCommand(positionals[0]);

  if (positionals.length < 2) {
    throw new Error("Missing skill path. Usage: guardian <command> <path> [options]");
  }

  const skillPath = positionals[1];
  const format = validateFormat(values.format as string);
  const threshold = validateThreshold(values.threshold as string);
  const skipSandbox = values["skip-sandbox"] as boolean;
  const envArgs = (values.env as string[] | undefined) || [];
  const envVars = parseEnvFlags(envArgs);
  const image = values.image as string | undefined;

  return {
    command,
    path: skillPath,
    format,
    skipSandbox,
    threshold,
    envVars,
    image,
    help,
    version,
  };
}
