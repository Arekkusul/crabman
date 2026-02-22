import { describe, it, expect, vi } from "vitest";
import { verifyComposite } from "../src/checks/composite-verifier.js";
import type {
  CheckConfig,
  CheckDispatcher,
  VerificationOutcome,
} from "../src/types.js";

function makeDispatcher(
  results: VerificationOutcome[],
): { dispatcher: CheckDispatcher; callOrder: number[] } {
  let callIndex = 0;
  const callOrder: number[] = [];
  const dispatcher: CheckDispatcher = async () => {
    const idx = callIndex++;
    callOrder.push(idx);
    return results[idx];
  };
  return { dispatcher, callOrder };
}

const pass: VerificationOutcome = { passed: true, detail: "ok" };
const fail: VerificationOutcome = { passed: false, detail: "nope", error: "fail" };

const dummyChecks: CheckConfig[] = [
  { type: "state", description: "a", fn: () => true },
  { type: "state", description: "b", fn: () => true },
  { type: "state", description: "c", fn: () => true },
];

describe("verifyComposite", () => {
  describe("all mode", () => {
    it("passes when all sub-checks pass", async () => {
      const { dispatcher } = makeDispatcher([pass, pass, pass]);
      const result = await verifyComposite(
        { type: "composite", mode: "all", checks: dummyChecks },
        dispatcher,
      );
      expect(result.passed).toBe(true);
      expect(result.metadata?.passCount).toBe(3);
      expect(result.metadata?.failCount).toBe(0);
    });

    it("fails on first failure (short-circuit)", async () => {
      const { dispatcher, callOrder } = makeDispatcher([pass, fail, pass]);
      const result = await verifyComposite(
        { type: "composite", mode: "all", checks: dummyChecks },
        dispatcher,
      );
      expect(result.passed).toBe(false);
      expect(callOrder).toHaveLength(2); // short-circuited
      expect(result.metadata?.passCount).toBe(1);
      expect(result.metadata?.failCount).toBe(1);
    });

    it("fails immediately on first check failure", async () => {
      const { dispatcher, callOrder } = makeDispatcher([fail, pass, pass]);
      const result = await verifyComposite(
        { type: "composite", mode: "all", checks: dummyChecks },
        dispatcher,
      );
      expect(result.passed).toBe(false);
      expect(callOrder).toHaveLength(1);
    });

    it("includes error from failing sub-check", async () => {
      const { dispatcher } = makeDispatcher([fail]);
      const result = await verifyComposite(
        { type: "composite", mode: "all", checks: [dummyChecks[0]] },
        dispatcher,
      );
      expect(result.error).toBe("fail");
    });
  });

  describe("any mode", () => {
    it("passes on first success (short-circuit)", async () => {
      const { dispatcher, callOrder } = makeDispatcher([fail, pass, pass]);
      const result = await verifyComposite(
        { type: "composite", mode: "any", checks: dummyChecks },
        dispatcher,
      );
      expect(result.passed).toBe(true);
      expect(callOrder).toHaveLength(2); // short-circuited
    });

    it("passes immediately on first check success", async () => {
      const { dispatcher, callOrder } = makeDispatcher([pass, fail, fail]);
      const result = await verifyComposite(
        { type: "composite", mode: "any", checks: dummyChecks },
        dispatcher,
      );
      expect(result.passed).toBe(true);
      expect(callOrder).toHaveLength(1);
    });

    it("fails when all sub-checks fail", async () => {
      const { dispatcher } = makeDispatcher([fail, fail, fail]);
      const result = await verifyComposite(
        { type: "composite", mode: "any", checks: dummyChecks },
        dispatcher,
      );
      expect(result.passed).toBe(false);
      expect(result.metadata?.passCount).toBe(0);
      expect(result.metadata?.failCount).toBe(3);
    });
  });

  describe("metadata", () => {
    it("reports mode in metadata", async () => {
      const { dispatcher } = makeDispatcher([pass]);
      const result = await verifyComposite(
        { type: "composite", mode: "all", checks: [dummyChecks[0]] },
        dispatcher,
      );
      expect(result.metadata?.mode).toBe("all");
    });

    it("reports total count", async () => {
      const { dispatcher } = makeDispatcher([pass, pass, pass]);
      const result = await verifyComposite(
        { type: "composite", mode: "all", checks: dummyChecks },
        dispatcher,
      );
      expect(result.metadata?.total).toBe(3);
    });

    it("includes sub-results array", async () => {
      const { dispatcher } = makeDispatcher([pass, pass]);
      const result = await verifyComposite(
        { type: "composite", mode: "all", checks: dummyChecks.slice(0, 2) },
        dispatcher,
      );
      const subResults = result.metadata?.subResults as VerificationOutcome[];
      expect(subResults).toHaveLength(2);
      expect(subResults[0].passed).toBe(true);
    });
  });

  describe("edge cases", () => {
    it("handles empty checks in all mode", async () => {
      const { dispatcher } = makeDispatcher([]);
      const result = await verifyComposite(
        { type: "composite", mode: "all", checks: [] },
        dispatcher,
      );
      expect(result.passed).toBe(true); // vacuous truth
    });

    it("handles empty checks in any mode", async () => {
      const { dispatcher } = makeDispatcher([]);
      const result = await verifyComposite(
        { type: "composite", mode: "any", checks: [] },
        dispatcher,
      );
      expect(result.passed).toBe(false); // no successes
    });

    it("handles single check in all mode", async () => {
      const { dispatcher } = makeDispatcher([pass]);
      const result = await verifyComposite(
        { type: "composite", mode: "all", checks: [dummyChecks[0]] },
        dispatcher,
      );
      expect(result.passed).toBe(true);
    });

    it("handles single check in any mode", async () => {
      const { dispatcher } = makeDispatcher([fail]);
      const result = await verifyComposite(
        { type: "composite", mode: "any", checks: [dummyChecks[0]] },
        dispatcher,
      );
      expect(result.passed).toBe(false);
    });
  });
});
