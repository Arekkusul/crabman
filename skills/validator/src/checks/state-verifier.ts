import type { StateCheck, VerificationOutcome } from "../types.js";

export async function verifyState(
  check: StateCheck,
): Promise<VerificationOutcome> {
  try {
    const result = await check.fn();
    const passed = !!result;

    return {
      passed,
      detail: passed
        ? `State check passed: ${check.description}`
        : `State check failed: ${check.description}`,
      metadata: { description: check.description, result: passed },
    };
  } catch (err) {
    return {
      passed: false,
      detail: `State check threw: ${check.description}`,
      error: err instanceof Error ? err.message : String(err),
      metadata: { description: check.description, result: false },
    };
  }
}
