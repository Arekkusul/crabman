import type { ApiCheck, VerificationOutcome } from "../types.js";
import { truncateSnapshot } from "../engine/evidence-collector.js";

export function resolveJsonPath(obj: unknown, path: string): unknown {
  const parts = path.replace(/\[(\d+)\]/g, ".$1").split(".");
  let current: unknown = obj;

  for (const part of parts) {
    if (current === null || current === undefined) return undefined;
    if (typeof current !== "object") return undefined;
    current = (current as Record<string, unknown>)[part];
  }

  return current;
}

export async function verifyApi(
  check: ApiCheck,
): Promise<VerificationOutcome> {
  const startTime = Date.now();
  let response: Response;

  try {
    response = await fetch(check.url, {
      method: check.method || "GET",
      headers: check.headers,
      body: check.body,
    });
  } catch (err) {
    return {
      passed: false,
      detail: `Request to ${check.url} failed`,
      error: err instanceof Error ? err.message : String(err),
      metadata: { url: check.url, timing: Date.now() - startTime },
    };
  }

  const timing = Date.now() - startTime;
  const status = response.status;

  // Status check
  if (check.expectedStatus !== undefined) {
    const expectedStatuses = Array.isArray(check.expectedStatus)
      ? check.expectedStatus
      : [check.expectedStatus];

    if (!expectedStatuses.includes(status)) {
      return {
        passed: false,
        detail: `Expected status ${expectedStatuses.join("|")}, got ${status}`,
        metadata: { url: check.url, status, timing },
      };
    }
  }

  let bodyText: string;
  try {
    bodyText = await response.text();
  } catch {
    bodyText = "";
  }

  // Body match
  if (check.bodyMatch !== undefined) {
    const matches =
      check.bodyMatch instanceof RegExp
        ? check.bodyMatch.test(bodyText)
        : bodyText.includes(check.bodyMatch);

    if (!matches) {
      return {
        passed: false,
        detail: `Response body does not match expected pattern`,
        snapshot: truncateSnapshot(bodyText),
        metadata: { url: check.url, status, timing },
      };
    }
  }

  // JSON path check
  if (check.jsonPath !== undefined) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      return {
        passed: false,
        detail: `Response is not valid JSON, cannot check jsonPath`,
        snapshot: truncateSnapshot(bodyText),
        metadata: { url: check.url, status, timing },
      };
    }

    const actual = resolveJsonPath(parsed, check.jsonPath);

    if (check.expectedValue !== undefined) {
      const equal = JSON.stringify(actual) === JSON.stringify(check.expectedValue);
      if (!equal) {
        return {
          passed: false,
          detail: `jsonPath "${check.jsonPath}": expected ${JSON.stringify(check.expectedValue)}, got ${JSON.stringify(actual)}`,
          snapshot: truncateSnapshot(bodyText),
          metadata: { url: check.url, status, timing, actualValue: actual },
        };
      }
    }
  }

  return {
    passed: true,
    detail: `API check passed (${status} in ${timing}ms)`,
    snapshot: truncateSnapshot(bodyText),
    metadata: { url: check.url, status, timing },
  };
}
