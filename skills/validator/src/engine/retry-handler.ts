import type { AttemptRecord, RetryOptions, RetryResult } from "../types.js";

export async function withRetry<T>(
  fn: () => Promise<T>,
  isSuccess: (value: T) => boolean,
  options: RetryOptions,
): Promise<RetryResult<T>> {
  const attempts: AttemptRecord[] = [];
  const overallStart = Date.now();

  for (let i = 0; i <= options.maxRetries; i++) {
    if (i > 0) {
      const delay = computeDelay(i - 1, options.baseDelayMs, options.jitter);
      await sleep(delay);
    }

    const attemptStart = Date.now();
    let value: T;
    let error: string | undefined;
    let passed: boolean;

    try {
      value = await fn();
      passed = isSuccess(value);
    } catch (err) {
      passed = false;
      error = err instanceof Error ? err.message : String(err);
      value = undefined as unknown as T;
    }

    const duration = Date.now() - attemptStart;

    attempts.push({
      attemptNumber: i + 1,
      status: passed ? "passed" : "failed",
      timestamp: new Date().toISOString(),
      duration,
      error,
    });

    if (passed) {
      return {
        value,
        success: true,
        attempts,
        totalDuration: Date.now() - overallStart,
      };
    }
  }

  return {
    success: false,
    attempts,
    totalDuration: Date.now() - overallStart,
  };
}

export function computeDelay(
  attempt: number,
  baseDelayMs: number,
  jitter?: boolean,
): number {
  const exponential = baseDelayMs * Math.pow(2, attempt);
  if (!jitter) return exponential;
  const jitterAmount = exponential * 0.5 * Math.random();
  return exponential + jitterAmount;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
