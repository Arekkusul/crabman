import { describe, it, expect } from "vitest";
import {
  hashContent,
  truncateSnapshot,
  collectEvidence,
} from "../src/engine/evidence-collector.js";
import type { VerificationOutcome } from "../src/types.js";

describe("hashContent", () => {
  it("returns a SHA-256 hex digest", () => {
    const hash = hashContent("Hello, World!\n");
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("returns deterministic results", () => {
    const a = hashContent("test");
    const b = hashContent("test");
    expect(a).toBe(b);
  });

  it("returns different hashes for different inputs", () => {
    const a = hashContent("hello");
    const b = hashContent("world");
    expect(a).not.toBe(b);
  });

  it("handles empty string", () => {
    const hash = hashContent("");
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("produces known SHA-256 for empty string", () => {
    const hash = hashContent("");
    expect(hash).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
  });
});

describe("truncateSnapshot", () => {
  it("returns content unchanged when under max length", () => {
    const content = "short";
    expect(truncateSnapshot(content)).toBe("short");
  });

  it("returns content unchanged at exact max length", () => {
    const content = "x".repeat(1024);
    expect(truncateSnapshot(content)).toBe(content);
  });

  it("truncates content over max length", () => {
    const content = "x".repeat(2000);
    const result = truncateSnapshot(content);
    expect(result).toHaveLength(1024 + "...[truncated]".length);
    expect(result.endsWith("...[truncated]")).toBe(true);
  });

  it("respects custom max length", () => {
    const content = "abcdefghij";
    const result = truncateSnapshot(content, 5);
    expect(result).toBe("abcde...[truncated]");
  });

  it("handles empty string", () => {
    expect(truncateSnapshot("")).toBe("");
  });
});

describe("collectEvidence", () => {
  it("creates evidence with timestamp", () => {
    const outcome: VerificationOutcome = {
      passed: true,
      detail: "File exists",
      snapshot: "content here",
      hash: "abc123",
      metadata: { size: 42 },
    };

    const evidence = collectEvidence("file-check", outcome);

    expect(evidence.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(evidence.method).toBe("file-check");
    expect(evidence.snapshot).toBe("content here");
    expect(evidence.hash).toBe("abc123");
    expect(evidence.metadata).toEqual({ size: 42 });
  });

  it("handles outcome with no optional fields", () => {
    const outcome: VerificationOutcome = {
      passed: false,
      detail: "Check failed",
    };

    const evidence = collectEvidence("api-check", outcome);

    expect(evidence.method).toBe("api-check");
    expect(evidence.snapshot).toBeUndefined();
    expect(evidence.hash).toBeUndefined();
    expect(evidence.metadata).toBeUndefined();
  });
});
