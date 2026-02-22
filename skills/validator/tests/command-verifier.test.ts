import { describe, it, expect } from "vitest";
import { verifyCommand } from "../src/checks/command-verifier.js";

describe("verifyCommand", () => {
  describe("exit code", () => {
    it("passes when command exits 0 (default expected)", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "echo",
        args: ["hello"],
      });
      expect(result.passed).toBe(true);
      expect(result.metadata?.exitCode).toBe(0);
    });

    it("fails when command exits non-zero", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "false",
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("Expected exit code 0");
    });

    it("passes when expectedExitCode matches non-zero", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "false",
        expectedExitCode: 1,
      });
      expect(result.passed).toBe(true);
    });

    it("fails when expected non-zero but gets zero", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "true",
        expectedExitCode: 1,
      });
      expect(result.passed).toBe(false);
    });
  });

  describe("output matching", () => {
    it("matches string in stdout", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "echo",
        args: ["hello world"],
        outputMatch: "hello",
      });
      expect(result.passed).toBe(true);
    });

    it("fails when string not in stdout", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "echo",
        args: ["hello"],
        outputMatch: "goodbye",
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("does not match");
    });

    it("matches regex in stdout", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "echo",
        args: ["count: 42"],
        outputMatch: /count:\s*\d+/,
      });
      expect(result.passed).toBe(true);
    });

    it("fails on regex mismatch", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "echo",
        args: ["no numbers here"],
        outputMatch: /\d+/,
      });
      expect(result.passed).toBe(false);
    });
  });

  describe("shell mode (no args)", () => {
    it("runs shell commands when no args provided", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "echo hello && echo world",
      });
      expect(result.passed).toBe(true);
      expect(result.snapshot).toContain("hello");
      expect(result.snapshot).toContain("world");
    });
  });

  describe("args mode (execFile)", () => {
    it("uses execFile when args provided", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "echo",
        args: ["-n", "test"],
      });
      expect(result.passed).toBe(true);
      expect(result.snapshot).toBe("test");
    });
  });

  describe("timeout", () => {
    it("times out on long-running commands", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "sleep",
        args: ["30"],
        timeoutMs: 100,
      });
      expect(result.passed).toBe(false);
      expect(result.error).toBe("TIMEOUT");
    });
  });

  describe("evidence", () => {
    it("includes stdout snapshot", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "echo",
        args: ["snapshot data"],
      });
      expect(result.snapshot).toContain("snapshot data");
    });

    it("includes command in metadata", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "echo",
        args: ["test"],
      });
      expect(result.metadata?.command).toBe("echo");
      expect(result.metadata?.args).toEqual(["test"]);
    });

    it("includes timing in metadata", async () => {
      const result = await verifyCommand({
        type: "command",
        command: "true",
      });
      expect(typeof result.metadata?.timing).toBe("number");
    });
  });
});
