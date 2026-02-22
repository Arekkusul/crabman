import { execFile, exec } from "node:child_process";
import { promisify } from "node:util";
import type { CommandCheck, VerificationOutcome } from "../types.js";
import { truncateSnapshot } from "../engine/evidence-collector.js";

const execFileAsync = promisify(execFile);
const execAsync = promisify(exec);

export async function verifyCommand(
  check: CommandCheck,
): Promise<VerificationOutcome> {
  const startTime = Date.now();
  const timeoutMs = check.timeoutMs || 10000;
  const expectedExitCode = check.expectedExitCode ?? 0;

  let stdout = "";
  let stderr = "";
  let exitCode = 0;

  try {
    let result: { stdout: string; stderr: string };

    if (check.args) {
      result = await execFileAsync(check.command, check.args, {
        timeout: timeoutMs,
      });
    } else {
      result = await execAsync(check.command, {
        timeout: timeoutMs,
      });
    }

    stdout = result.stdout;
    stderr = result.stderr;
  } catch (err: unknown) {
    const execErr = err as {
      code?: number | string;
      killed?: boolean;
      stdout?: string;
      stderr?: string;
    };

    if (execErr.killed || execErr.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") {
      return {
        passed: false,
        detail: `Command timed out after ${timeoutMs}ms`,
        error: "TIMEOUT",
        metadata: {
          command: check.command,
          args: check.args,
          timing: Date.now() - startTime,
        },
      };
    }

    stdout = execErr.stdout || "";
    stderr = execErr.stderr || "";
    exitCode = typeof execErr.code === "number" ? execErr.code : 1;
  }

  const timing = Date.now() - startTime;

  // Exit code check
  if (exitCode !== expectedExitCode) {
    return {
      passed: false,
      detail: `Expected exit code ${expectedExitCode}, got ${exitCode}`,
      error: stderr ? truncateSnapshot(stderr) : undefined,
      snapshot: truncateSnapshot(stdout),
      metadata: {
        command: check.command,
        args: check.args,
        exitCode,
        timing,
      },
    };
  }

  // Output match
  if (check.outputMatch !== undefined) {
    const matches =
      check.outputMatch instanceof RegExp
        ? check.outputMatch.test(stdout)
        : stdout.includes(check.outputMatch);

    if (!matches) {
      return {
        passed: false,
        detail: `Command output does not match expected pattern`,
        snapshot: truncateSnapshot(stdout),
        metadata: {
          command: check.command,
          args: check.args,
          exitCode,
          timing,
        },
      };
    }
  }

  return {
    passed: true,
    detail: `Command exited with code ${exitCode}`,
    snapshot: truncateSnapshot(stdout),
    metadata: {
      command: check.command,
      args: check.args,
      exitCode,
      timing,
    },
  };
}
