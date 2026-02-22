import type { ScoreBand } from "./types.js";
import { BAND_ORDER } from "./cli-args.js";

const RESET = "\x1b[0m";
const BOLD = "\x1b[1m";
const DIM = "\x1b[2m";
const RED = "\x1b[31m";
const GREEN = "\x1b[32m";
const YELLOW = "\x1b[33m";
const CYAN = "\x1b[36m";

export function isColorSupported(): boolean {
  if (process.env.NO_COLOR !== undefined) return false;
  if (process.env.FORCE_COLOR !== undefined) return true;
  return !!process.stdout.isTTY;
}

export function color(text: string, ...codes: string[]): string {
  if (!isColorSupported()) return text;
  return codes.join("") + text + RESET;
}

export function colorBand(band: ScoreBand): string {
  switch (band) {
    case "SAFE":      return color(band, GREEN);
    case "CAUTION":   return color(band, YELLOW);
    case "DANGEROUS": return color(band, RED);
    case "CRITICAL":  return color(band, BOLD, RED);
  }
}

export function formatHelpText(): string {
  const c = isColorSupported();
  const title = c ? `${BOLD}Guardian${RESET} ${DIM}— Security scanner for OpenClaw skills${RESET}` : "Guardian — Security scanner for OpenClaw skills";
  return `${title}

Usage: guardian <command> <path> [options]

Commands:
  scan <path>       Static analysis and threat scoring
  sandbox <path>    Run skill in sandboxed Docker container
  report <path>     Full audit: scan + sandbox + report

Options:
  -f, --format <type>       markdown, json, summary (default: markdown)
  -t, --threshold <band>    SAFE, CAUTION, DANGEROUS, CRITICAL (default: DANGEROUS)
      --skip-sandbox        Skip Docker sandbox (report only)
  -e, --env KEY=VAL         Env var for sandbox (repeatable)
  -i, --image <image>       Docker image (default: node:20-alpine)
  -h, --help                Show help
  -v, --version             Show version

Exit Codes:
  0   Passed — score below threshold
  1   Failed — score meets or exceeds threshold
  2   Error — invalid args, missing path, etc.

Examples:
  guardian scan ./my-skill
  guardian scan ./my-skill -f json -t CAUTION
  guardian report ./my-skill --skip-sandbox
  guardian sandbox ./my-skill -e API_KEY=abc`;
}

export function formatVersionText(): string {
  return "guardian v0.1.0";
}

export function formatError(message: string): string {
  return color(`Error: ${message}`, RED);
}

export function bandExceedsThreshold(band: ScoreBand, threshold: ScoreBand): boolean {
  return BAND_ORDER[band] >= BAND_ORDER[threshold];
}
