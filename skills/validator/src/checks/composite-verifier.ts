import type {
  CompositeCheck,
  CheckDispatcher,
  VerificationOutcome,
} from "../types.js";

export async function verifyComposite(
  check: CompositeCheck,
  dispatcher: CheckDispatcher,
): Promise<VerificationOutcome> {
  const subResults: VerificationOutcome[] = [];
  let passCount = 0;
  let failCount = 0;

  for (const subCheck of check.checks) {
    const result = await dispatcher(subCheck);
    subResults.push(result);

    if (result.passed) {
      passCount++;
      if (check.mode === "any") {
        return {
          passed: true,
          detail: `Composite (any): passed on check ${subResults.length}/${check.checks.length}`,
          metadata: {
            mode: check.mode,
            passCount,
            failCount,
            total: check.checks.length,
            subResults,
          },
        };
      }
    } else {
      failCount++;
      if (check.mode === "all") {
        return {
          passed: false,
          detail: `Composite (all): failed on check ${subResults.length}/${check.checks.length}`,
          error: result.error,
          metadata: {
            mode: check.mode,
            passCount,
            failCount,
            total: check.checks.length,
            subResults,
          },
        };
      }
    }
  }

  const passed = check.mode === "all" ? failCount === 0 : passCount > 0;

  return {
    passed,
    detail: `Composite (${check.mode}): ${passCount} passed, ${failCount} failed of ${check.checks.length}`,
    metadata: {
      mode: check.mode,
      passCount,
      failCount,
      total: check.checks.length,
      subResults,
    },
  };
}
