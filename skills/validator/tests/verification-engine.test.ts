import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import * as path from "node:path";
import {
  dispatchCheck,
  runVerification,
  runBatch,
} from "../src/engine/verification-engine.js";
import { AuditTrail } from "../src/audit/audit-trail.js";
import type { VerificationRequest } from "../src/types.js";

const FIXTURES = path.resolve(__dirname, "../fixtures/sample-files");
const HELLO = path.join(FIXTURES, "hello.txt");

describe("dispatchCheck", () => {
  it("dispatches file checks", async () => {
    const result = await dispatchCheck({ type: "file", path: HELLO });
    expect(result.passed).toBe(true);
  });

  it("dispatches api checks", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        status: 200,
        ok: true,
        text: () => Promise.resolve("ok"),
      }),
    );
    const result = await dispatchCheck({
      type: "api",
      url: "https://example.com",
      expectedStatus: 200,
    });
    expect(result.passed).toBe(true);
    vi.unstubAllGlobals();
  });

  it("dispatches command checks", async () => {
    const result = await dispatchCheck({
      type: "command",
      command: "echo",
      args: ["test"],
    });
    expect(result.passed).toBe(true);
  });

  it("dispatches state checks", async () => {
    const result = await dispatchCheck({
      type: "state",
      description: "always true",
      fn: () => true,
    });
    expect(result.passed).toBe(true);
  });

  it("dispatches composite checks", async () => {
    const result = await dispatchCheck({
      type: "composite",
      mode: "all",
      checks: [
        { type: "state", description: "a", fn: () => true },
        { type: "state", description: "b", fn: () => true },
      ],
    });
    expect(result.passed).toBe(true);
  });
});

describe("runVerification", () => {
  let audit: AuditTrail;

  beforeEach(() => {
    audit = new AuditTrail();
  });

  it("runs a passing verification", async () => {
    const request: VerificationRequest = {
      id: "v-1",
      action: "check file exists",
      check: { type: "file", path: HELLO },
    };

    const result = await runVerification(request, audit);

    expect(result.id).toBe("v-1");
    expect(result.status).toBe("passed");
    expect(result.attempts).toHaveLength(1);
    expect(result.evidence.method).toBe("file");
    expect(result.startedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(result.completedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(result.duration).toBeGreaterThanOrEqual(0);
  });

  it("runs a failing verification", async () => {
    const request: VerificationRequest = {
      id: "v-2",
      action: "check nonexistent file",
      check: { type: "file", path: "/nonexistent/path.txt" },
    };

    const result = await runVerification(request, audit);

    expect(result.status).toBe("failed");
    expect(result.attempts).toHaveLength(1);
  });

  it("retries and eventually passes", async () => {
    let callCount = 0;
    const request: VerificationRequest = {
      id: "v-3",
      action: "eventually true",
      check: {
        type: "state",
        description: "third time's the charm",
        fn: () => {
          callCount++;
          return callCount >= 3;
        },
      },
      retries: 3,
      retryDelayMs: 10,
    };

    const result = await runVerification(request, audit);

    expect(result.status).toBe("passed");
    expect(result.attempts.length).toBeGreaterThanOrEqual(3);
  });

  it("records audit entries", async () => {
    const request: VerificationRequest = {
      id: "v-4",
      action: "audit test",
      check: { type: "state", description: "true", fn: () => true },
    };

    await runVerification(request, audit);

    const entries = audit.getEntries({ verificationId: "v-4" });
    expect(entries.length).toBeGreaterThanOrEqual(2); // action + verification
  });

  it("records retry audit entries on failure", async () => {
    let callCount = 0;
    const request: VerificationRequest = {
      id: "v-5",
      action: "retry audit test",
      check: {
        type: "state",
        description: "fail then pass",
        fn: () => {
          callCount++;
          return callCount >= 2;
        },
      },
      retries: 2,
      retryDelayMs: 10,
    };

    await runVerification(request, audit);

    const retries = audit.getEntries({ type: "retry" });
    expect(retries.length).toBeGreaterThanOrEqual(1);
  });
});

describe("runBatch", () => {
  it("runs multiple verifications sequentially", async () => {
    const audit = new AuditTrail();
    const requests: VerificationRequest[] = [
      {
        id: "b-1",
        action: "check file",
        check: { type: "file", path: HELLO },
      },
      {
        id: "b-2",
        action: "check state",
        check: { type: "state", description: "true", fn: () => true },
      },
      {
        id: "b-3",
        action: "check command",
        check: { type: "command", command: "true" },
      },
    ];

    const results = await runBatch(requests, audit);

    expect(results).toHaveLength(3);
    expect(results[0].id).toBe("b-1");
    expect(results[1].id).toBe("b-2");
    expect(results[2].id).toBe("b-3");
    expect(results.every((r) => r.status === "passed")).toBe(true);
  });

  it("continues on failure", async () => {
    const audit = new AuditTrail();
    const requests: VerificationRequest[] = [
      {
        id: "b-4",
        action: "pass",
        check: { type: "state", description: "true", fn: () => true },
      },
      {
        id: "b-5",
        action: "fail",
        check: { type: "state", description: "false", fn: () => false },
      },
      {
        id: "b-6",
        action: "pass again",
        check: { type: "state", description: "true", fn: () => true },
      },
    ];

    const results = await runBatch(requests, audit);

    expect(results).toHaveLength(3);
    expect(results[0].status).toBe("passed");
    expect(results[1].status).toBe("failed");
    expect(results[2].status).toBe("passed");
  });

  it("handles empty batch", async () => {
    const audit = new AuditTrail();
    const results = await runBatch([], audit);
    expect(results).toHaveLength(0);
  });
});
