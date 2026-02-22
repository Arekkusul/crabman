import { describe, it, expect, beforeEach, vi, afterEach } from "vitest";
import * as path from "node:path";
import {
  verify,
  verifyBatch,
  getAuditTrail,
  resetAuditTrail,
} from "../src/index.js";
import type { VerificationRequest } from "../src/types.js";

const FIXTURES = path.resolve(__dirname, "../fixtures/sample-files");
const HELLO = path.join(FIXTURES, "hello.txt");
const DATA = path.join(FIXTURES, "data.json");
const EMPTY = path.join(FIXTURES, "empty.txt");

beforeEach(() => {
  resetAuditTrail();
});

describe("verify (single)", () => {
  it("verifies a file exists and returns markdown report", async () => {
    const request: VerificationRequest = {
      id: "int-1",
      action: "check hello.txt exists",
      check: { type: "file", path: HELLO },
    };

    const report = await verify(request);

    expect(report).toContain("# Verification Report");
    expect(report).toContain("int-1");
    expect(report).toContain("PASS");
    expect(report).toContain("**Passed:** 1");
    expect(report).toContain("**Pass rate:** 100%");
  });

  it("verifies file content with regex", async () => {
    const request: VerificationRequest = {
      id: "int-2",
      action: "check data.json has ok status",
      check: {
        type: "file",
        path: DATA,
        contentMatch: /"status":\s*"ok"/,
      },
    };

    const report = await verify(request, { format: "summary" });
    expect(report).toContain("1/1 passed");
  });

  it("returns JSON format", async () => {
    const request: VerificationRequest = {
      id: "int-3",
      action: "check file",
      check: { type: "file", path: HELLO },
    };

    const report = await verify(request, { format: "json" });
    const parsed = JSON.parse(report);

    expect(parsed.results).toHaveLength(1);
    expect(parsed.results[0].status).toBe("passed");
    expect(parsed.passRate).toBe(100);
  });

  it("reports failure for nonexistent file", async () => {
    const request: VerificationRequest = {
      id: "int-4",
      action: "check missing file",
      check: { type: "file", path: "/nonexistent/file.txt" },
    };

    const report = await verify(request, { format: "summary" });
    expect(report).toContain("0/1 passed");
  });

  it("verifies command execution", async () => {
    const request: VerificationRequest = {
      id: "int-5",
      action: "run echo",
      check: {
        type: "command",
        command: "echo",
        args: ["verification passed"],
        outputMatch: "verification passed",
      },
    };

    const report = await verify(request, { format: "summary" });
    expect(report).toContain("1/1 passed");
  });

  it("verifies state predicate", async () => {
    const request: VerificationRequest = {
      id: "int-6",
      action: "check 2+2=4",
      check: {
        type: "state",
        description: "basic math",
        fn: () => 2 + 2 === 4,
      },
    };

    const report = await verify(request, { format: "summary" });
    expect(report).toContain("1/1 passed");
  });

  it("verifies with retries", async () => {
    let counter = 0;
    const request: VerificationRequest = {
      id: "int-7",
      action: "eventual success",
      check: {
        type: "state",
        description: "third try works",
        fn: () => {
          counter++;
          return counter >= 3;
        },
      },
      retries: 3,
      retryDelayMs: 10,
    };

    const report = await verify(request, { format: "json" });
    const parsed = JSON.parse(report);

    expect(parsed.results[0].status).toBe("passed");
    expect(parsed.results[0].attempts.length).toBeGreaterThanOrEqual(3);
  });
});

describe("verify with API checks", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("verifies API response", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        status: 200,
        ok: true,
        text: () =>
          Promise.resolve(
            JSON.stringify({ message: "Success", data: { id: 1 } }),
          ),
      }),
    );

    const request: VerificationRequest = {
      id: "int-8",
      action: "check API returns 200",
      check: {
        type: "api",
        url: "https://api.example.com/status",
        expectedStatus: 200,
        jsonPath: "data.id",
        expectedValue: 1,
      },
    };

    const report = await verify(request, { format: "summary" });
    expect(report).toContain("1/1 passed");
  });
});

describe("verifyBatch", () => {
  it("runs multiple verifications", async () => {
    const requests: VerificationRequest[] = [
      {
        id: "batch-1",
        action: "check hello.txt",
        check: { type: "file", path: HELLO },
      },
      {
        id: "batch-2",
        action: "check data.json",
        check: { type: "file", path: DATA, contentMatch: "ok" },
      },
      {
        id: "batch-3",
        action: "run true",
        check: { type: "command", command: "true" },
      },
    ];

    const report = await verifyBatch(requests, { format: "summary" });
    expect(report).toContain("3/3 passed (100% pass rate)");
  });

  it("reports mixed results", async () => {
    const requests: VerificationRequest[] = [
      {
        id: "mix-1",
        action: "pass",
        check: { type: "state", description: "yes", fn: () => true },
      },
      {
        id: "mix-2",
        action: "fail",
        check: { type: "state", description: "no", fn: () => false },
      },
    ];

    const report = await verifyBatch(requests, { format: "json" });
    const parsed = JSON.parse(report);

    expect(parsed.results).toHaveLength(2);
    expect(parsed.results[0].status).toBe("passed");
    expect(parsed.results[1].status).toBe("failed");
  });

  it("returns markdown table with all results", async () => {
    const requests: VerificationRequest[] = [
      {
        id: "md-1",
        action: "file check",
        check: { type: "file", path: HELLO },
      },
      {
        id: "md-2",
        action: "state check",
        check: { type: "state", description: "ok", fn: () => true },
      },
    ];

    const report = await verifyBatch(requests);

    expect(report).toContain("# Verification Report");
    expect(report).toContain("md-1");
    expect(report).toContain("md-2");
  });

  it("handles composite checks in batch", async () => {
    const requests: VerificationRequest[] = [
      {
        id: "comp-1",
        action: "composite all",
        check: {
          type: "composite",
          mode: "all",
          checks: [
            { type: "file", path: HELLO },
            { type: "state", description: "true", fn: () => true },
          ],
        },
      },
    ];

    const report = await verifyBatch(requests, { format: "summary" });
    expect(report).toContain("1/1 passed");
  });
});

describe("getAuditTrail", () => {
  it("returns JSON audit trail", async () => {
    await verify({
      id: "aud-1",
      action: "test action",
      check: { type: "state", description: "yes", fn: () => true },
    });

    const trail = getAuditTrail("json");
    const parsed = JSON.parse(trail);

    expect(Array.isArray(parsed)).toBe(true);
    expect(parsed.length).toBeGreaterThanOrEqual(2);
    expect(parsed.some((e: { verificationId: string }) => e.verificationId === "aud-1")).toBe(
      true,
    );
  });

  it("returns CSV audit trail", async () => {
    await verify({
      id: "aud-2",
      action: "csv test",
      check: { type: "state", description: "yes", fn: () => true },
    });

    const trail = getAuditTrail("csv");
    const lines = trail.split("\n");

    expect(lines[0]).toBe(
      "id,timestamp,type,action,detail,verificationId,result",
    );
    expect(lines.length).toBeGreaterThanOrEqual(2);
  });

  it("accumulates entries across multiple verify calls", async () => {
    await verify({
      id: "acc-1",
      action: "first",
      check: { type: "state", description: "yes", fn: () => true },
    });
    await verify({
      id: "acc-2",
      action: "second",
      check: { type: "state", description: "yes", fn: () => true },
    });

    const trail = getAuditTrail();
    const parsed = JSON.parse(trail);

    expect(
      parsed.filter(
        (e: { verificationId: string }) =>
          e.verificationId === "acc-1" || e.verificationId === "acc-2",
      ).length,
    ).toBeGreaterThanOrEqual(4);
  });

  it("defaults to JSON format", async () => {
    await verify({
      id: "def-1",
      action: "default",
      check: { type: "state", description: "yes", fn: () => true },
    });

    const trail = getAuditTrail();
    expect(() => JSON.parse(trail)).not.toThrow();
  });
});

describe("resetAuditTrail", () => {
  it("clears accumulated entries", async () => {
    await verify({
      id: "rst-1",
      action: "before reset",
      check: { type: "state", description: "yes", fn: () => true },
    });

    resetAuditTrail();

    const trail = getAuditTrail();
    const parsed = JSON.parse(trail);
    expect(parsed).toHaveLength(0);
  });
});

describe("end-to-end: file verification workflow", () => {
  it("verifies fixture files with full evidence chain", async () => {
    const requests: VerificationRequest[] = [
      {
        id: "e2e-1",
        action: "verify hello.txt content",
        check: {
          type: "file",
          path: HELLO,
          contentMatch: "Hello, World!",
          minSize: 1,
        },
      },
      {
        id: "e2e-2",
        action: "verify data.json structure",
        check: {
          type: "file",
          path: DATA,
          contentMatch: /"count":\s*42/,
        },
      },
      {
        id: "e2e-3",
        action: "verify empty.txt is empty",
        check: {
          type: "file",
          path: EMPTY,
          maxSize: 0,
        },
      },
    ];

    const report = await verifyBatch(requests, { format: "json" });
    const parsed = JSON.parse(report);

    expect(parsed.results.every((r: { status: string }) => r.status === "passed")).toBe(true);
    expect(parsed.passRate).toBe(100);

    // Verify evidence was collected
    for (const result of parsed.results) {
      expect(result.evidence.timestamp).toBeTruthy();
      expect(result.evidence.method).toBe("file");
    }

    // Verify audit trail
    const trail = getAuditTrail();
    const entries = JSON.parse(trail);
    expect(entries.length).toBeGreaterThanOrEqual(6); // 3 actions + 3 verifications
  });
});
