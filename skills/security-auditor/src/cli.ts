#!/usr/bin/env node

import { parseCliArgs } from "./cli-args.js";
import {
  formatHelpText,
  formatVersionText,
  formatError,
  bandExceedsThreshold,
  colorBand,
} from "./cli-format.js";
import { scanRaw, fullAuditRaw, sandbox } from "./index.js";
import { generateReport } from "./reporting/report-generator.js";
import type { ScoreBand } from "./types.js";

async function main(): Promise<never> {
  let args;
  try {
    args = parseCliArgs(process.argv);
  } catch (err) {
    process.stderr.write(formatError(err instanceof Error ? err.message : String(err)) + "\n");
    process.exit(2);
  }

  if (args.help) {
    process.stdout.write(formatHelpText() + "\n");
    process.exit(0);
  }

  if (args.version) {
    process.stdout.write(formatVersionText() + "\n");
    process.exit(0);
  }

  try {
    let band: ScoreBand;

    switch (args.command) {
      case "scan": {
        const report = await scanRaw(args.path);
        band = report.threatScore.band;
        process.stdout.write(generateReport(report, args.format) + "\n");
        break;
      }
      case "report": {
        const report = await fullAuditRaw(args.path, {
          skipSandbox: args.skipSandbox,
          envVars: args.envVars,
          image: args.image,
        });
        band = report.threatScore.band;
        process.stdout.write(generateReport(report, args.format) + "\n");
        break;
      }
      case "sandbox": {
        const result = await sandbox(args.path, {
          envVars: args.envVars,
          image: args.image,
        });
        process.stdout.write(JSON.stringify(result, null, 2) + "\n");
        // Non-zero container exit → treat as DANGEROUS
        band = result.exitCode !== 0 ? "DANGEROUS" : "SAFE";
        break;
      }
    }

    const failed = bandExceedsThreshold(band!, args.threshold);
    if (failed) {
      process.stderr.write(`${colorBand(band!)} — exceeds threshold ${args.threshold}\n`);
    }
    process.exit(failed ? 1 : 0);
  } catch (err) {
    process.stderr.write(formatError(err instanceof Error ? err.message : String(err)) + "\n");
    process.exit(2);
  }
}

main();
