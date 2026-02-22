import { describe, it, expect } from "vitest";
import { verifyState } from "../src/checks/state-verifier.js";

describe("verifyState", () => {
  describe("sync predicates", () => {
    it("passes when fn returns true", async () => {
      const result = await verifyState({
        type: "state",
        description: "always true",
        fn: () => true,
      });
      expect(result.passed).toBe(true);
      expect(result.detail).toContain("passed");
    });

    it("fails when fn returns false", async () => {
      const result = await verifyState({
        type: "state",
        description: "always false",
        fn: () => false,
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("failed");
    });

    it("treats truthy values as pass", async () => {
      const result = await verifyState({
        type: "state",
        description: "truthy number",
        fn: () => 1 as unknown as boolean,
      });
      expect(result.passed).toBe(true);
    });

    it("treats falsy values as fail", async () => {
      const result = await verifyState({
        type: "state",
        description: "falsy zero",
        fn: () => 0 as unknown as boolean,
      });
      expect(result.passed).toBe(false);
    });

    it("treats empty string as fail", async () => {
      const result = await verifyState({
        type: "state",
        description: "empty string",
        fn: () => "" as unknown as boolean,
      });
      expect(result.passed).toBe(false);
    });

    it("treats null as fail", async () => {
      const result = await verifyState({
        type: "state",
        description: "null value",
        fn: () => null as unknown as boolean,
      });
      expect(result.passed).toBe(false);
    });
  });

  describe("async predicates", () => {
    it("passes when async fn resolves true", async () => {
      const result = await verifyState({
        type: "state",
        description: "async true",
        fn: async () => true,
      });
      expect(result.passed).toBe(true);
    });

    it("fails when async fn resolves false", async () => {
      const result = await verifyState({
        type: "state",
        description: "async false",
        fn: async () => false,
      });
      expect(result.passed).toBe(false);
    });
  });

  describe("error handling", () => {
    it("fails when fn throws", async () => {
      const result = await verifyState({
        type: "state",
        description: "throws error",
        fn: () => {
          throw new Error("boom");
        },
      });
      expect(result.passed).toBe(false);
      expect(result.error).toBe("boom");
      expect(result.detail).toContain("threw");
    });

    it("fails when async fn rejects", async () => {
      const result = await verifyState({
        type: "state",
        description: "rejects",
        fn: async () => {
          throw new Error("async boom");
        },
      });
      expect(result.passed).toBe(false);
      expect(result.error).toBe("async boom");
    });

    it("handles non-Error thrown values", async () => {
      const result = await verifyState({
        type: "state",
        description: "throws string",
        fn: () => {
          throw "string error";
        },
      });
      expect(result.passed).toBe(false);
      expect(result.error).toBe("string error");
    });
  });

  describe("evidence", () => {
    it("includes description in detail", async () => {
      const result = await verifyState({
        type: "state",
        description: "database connected",
        fn: () => true,
      });
      expect(result.detail).toContain("database connected");
    });

    it("includes description and result in metadata", async () => {
      const result = await verifyState({
        type: "state",
        description: "cache warm",
        fn: () => true,
      });
      expect(result.metadata?.description).toBe("cache warm");
      expect(result.metadata?.result).toBe(true);
    });
  });
});
