import * as fs from "node:fs/promises";
import { createHash } from "node:crypto";
import type { FileCheck, VerificationOutcome } from "../types.js";
import { truncateSnapshot } from "../engine/evidence-collector.js";

export async function verifyFile(
  check: FileCheck,
): Promise<VerificationOutcome> {
  const shouldExist = check.shouldExist !== false;

  // Existence check
  let exists: boolean;
  try {
    await fs.access(check.path);
    exists = true;
  } catch {
    exists = false;
  }

  if (!shouldExist) {
    return {
      passed: !exists,
      detail: exists
        ? `File ${check.path} exists but should not`
        : `File ${check.path} correctly does not exist`,
      metadata: { path: check.path },
    };
  }

  if (!exists) {
    return {
      passed: false,
      detail: `File ${check.path} does not exist`,
      error: "ENOENT",
      metadata: { path: check.path },
    };
  }

  // Read file content and stat
  let content: string;
  let stat: Awaited<ReturnType<typeof fs.stat>>;
  try {
    [content, stat] = await Promise.all([
      fs.readFile(check.path, "utf-8"),
      fs.stat(check.path),
    ]);
  } catch (err) {
    return {
      passed: false,
      detail: `Failed to read file ${check.path}`,
      error: err instanceof Error ? err.message : String(err),
      metadata: { path: check.path },
    };
  }

  const fileHash = createHash("sha256").update(content).digest("hex");
  const size = stat.size;

  // Size checks
  if (check.minSize !== undefined && size < check.minSize) {
    return {
      passed: false,
      detail: `File size ${size} is below minimum ${check.minSize}`,
      snapshot: truncateSnapshot(content),
      hash: fileHash,
      metadata: { path: check.path, size },
    };
  }

  if (check.maxSize !== undefined && size > check.maxSize) {
    return {
      passed: false,
      detail: `File size ${size} exceeds maximum ${check.maxSize}`,
      snapshot: truncateSnapshot(content),
      hash: fileHash,
      metadata: { path: check.path, size },
    };
  }

  // Hash check
  if (check.hash !== undefined && fileHash !== check.hash) {
    return {
      passed: false,
      detail: `Hash mismatch: expected ${check.hash}, got ${fileHash}`,
      snapshot: truncateSnapshot(content),
      hash: fileHash,
      metadata: { path: check.path, size },
    };
  }

  // Content match
  if (check.contentMatch !== undefined) {
    const matches =
      check.contentMatch instanceof RegExp
        ? check.contentMatch.test(content)
        : content.includes(check.contentMatch);

    if (!matches) {
      return {
        passed: false,
        detail: `Content does not match expected pattern`,
        snapshot: truncateSnapshot(content),
        hash: fileHash,
        metadata: { path: check.path, size },
      };
    }
  }

  return {
    passed: true,
    detail: `File ${check.path} verified successfully`,
    snapshot: truncateSnapshot(content),
    hash: fileHash,
    metadata: { path: check.path, size },
  };
}
