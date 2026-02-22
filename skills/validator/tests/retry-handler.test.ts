import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { withRetry, computeDelay } from "../src/engine/retry-handler.js";

describe("computeDelay", () => {
  it("computes exponential backoff without jitter", () => {
    expect(computeDelay(0, 100)).toBe(100);
    expect(computeDelay(1, 100)).toBe(200);
    expect(computeDelay(2, 100)).toBe(400);
    expect(computeDelay(3, 100)).toBe(800);
  });

  it("adds jitter when enabled (0-50% extra)", () => {
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const delay = computeDelay(0, 100, true);
    // 100 + (100 * 0.5 * 0.5) = 125
    expect(delay).toBe(125);
    vi.restoreAllMocks();
  });

  it("adds max jitter when random returns 1", () => {
    vi.spyOn(Math, "random").mockReturnValue(1);
    const delay = computeDelay(1, 100, true);
    // 200 + (200 * 0.5 * 1) = 300
    expect(delay).toBe(300);
    vi.restoreAllMocks();
  });

  it("adds zero jitter when random returns 0", () => {
    vi.spyOn(Math, "random").mockReturnValue(0);
    const delay = computeDelay(1, 100, true);
    // 200 + (200 * 0.5 * 0) = 200
    expect(delay).toBe(200);
    vi.restoreAllMocks();
  });
});

describe("withRetry", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("succeeds on first attempt", async () => {
    const fn = vi.fn().mockResolvedValue("ok");
    const isSuccess = (v: string) => v === "ok";

    const promise = withRetry(fn, isSuccess, {
      maxRetries: 3,
      baseDelayMs: 100,
    });

    const result = await promise;

    expect(result.success).toBe(true);
    expect(result.value).toBe("ok");
    expect(result.attempts).toHaveLength(1);
    expect(result.attempts[0].status).toBe("passed");
    expect(fn).toHaveBeenCalledTimes(1);
  });

  it("retries on failure and eventually succeeds", async () => {
    const fn = vi
      .fn()
      .mockResolvedValueOnce("bad")
      .mockResolvedValueOnce("bad")
      .mockResolvedValueOnce("ok");
    const isSuccess = (v: string) => v === "ok";

    const promise = withRetry(fn, isSuccess, {
      maxRetries: 3,
      baseDelayMs: 100,
    });

    // Advance through retry delays
    await vi.advanceTimersByTimeAsync(100); // delay before attempt 2
    await vi.advanceTimersByTimeAsync(200); // delay before attempt 3

    const result = await promise;

    expect(result.success).toBe(true);
    expect(result.value).toBe("ok");
    expect(result.attempts).toHaveLength(3);
    expect(result.attempts[0].status).toBe("failed");
    expect(result.attempts[1].status).toBe("failed");
    expect(result.attempts[2].status).toBe("passed");
  });

  it("fails after exhausting all retries", async () => {
    const fn = vi.fn().mockResolvedValue("bad");
    const isSuccess = (v: string) => v === "ok";

    const promise = withRetry(fn, isSuccess, {
      maxRetries: 2,
      baseDelayMs: 100,
    });

    await vi.advanceTimersByTimeAsync(100);
    await vi.advanceTimersByTimeAsync(200);

    const result = await promise;

    expect(result.success).toBe(false);
    expect(result.value).toBeUndefined();
    expect(result.attempts).toHaveLength(3); // initial + 2 retries
    expect(fn).toHaveBeenCalledTimes(3);
  });

  it("handles thrown errors gracefully", async () => {
    const fn = vi
      .fn()
      .mockRejectedValueOnce(new Error("network error"))
      .mockResolvedValueOnce("ok");
    const isSuccess = (v: string) => v === "ok";

    const promise = withRetry(fn, isSuccess, {
      maxRetries: 2,
      baseDelayMs: 50,
    });

    await vi.advanceTimersByTimeAsync(50);

    const result = await promise;

    expect(result.success).toBe(true);
    expect(result.attempts).toHaveLength(2);
    expect(result.attempts[0].error).toBe("network error");
    expect(result.attempts[1].status).toBe("passed");
  });

  it("records attempt numbers starting at 1", async () => {
    const fn = vi.fn().mockResolvedValue("ok");
    const isSuccess = () => true;

    const result = await withRetry(fn, isSuccess, {
      maxRetries: 0,
      baseDelayMs: 100,
    });

    expect(result.attempts[0].attemptNumber).toBe(1);
  });

  it("works with maxRetries = 0 (single attempt)", async () => {
    const fn = vi.fn().mockResolvedValue("bad");
    const isSuccess = (v: string) => v === "ok";

    const result = await withRetry(fn, isSuccess, {
      maxRetries: 0,
      baseDelayMs: 100,
    });

    expect(result.success).toBe(false);
    expect(result.attempts).toHaveLength(1);
    expect(fn).toHaveBeenCalledTimes(1);
  });

  it("handles non-Error thrown values", async () => {
    const fn = vi
      .fn()
      .mockRejectedValueOnce("string error")
      .mockResolvedValueOnce("ok");
    const isSuccess = (v: string) => v === "ok";

    const promise = withRetry(fn, isSuccess, {
      maxRetries: 1,
      baseDelayMs: 50,
    });

    await vi.advanceTimersByTimeAsync(50);

    const result = await promise;

    expect(result.attempts[0].error).toBe("string error");
    expect(result.success).toBe(true);
  });

  it("records totalDuration", async () => {
    const fn = vi.fn().mockResolvedValue("ok");
    const isSuccess = () => true;

    const result = await withRetry(fn, isSuccess, {
      maxRetries: 0,
      baseDelayMs: 100,
    });

    expect(typeof result.totalDuration).toBe("number");
    expect(result.totalDuration).toBeGreaterThanOrEqual(0);
  });

  it("each attempt has a timestamp", async () => {
    const fn = vi
      .fn()
      .mockResolvedValueOnce("bad")
      .mockResolvedValueOnce("ok");
    const isSuccess = (v: string) => v === "ok";

    const promise = withRetry(fn, isSuccess, {
      maxRetries: 1,
      baseDelayMs: 50,
    });

    await vi.advanceTimersByTimeAsync(50);
    const result = await promise;

    for (const attempt of result.attempts) {
      expect(attempt.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    }
  });
});
