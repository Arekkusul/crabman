import { describe, it, expect, afterAll } from "vitest";
import * as path from "node:path";
import * as fs from "node:fs/promises";
import { createHash } from "node:crypto";
import { verifyFile } from "../src/checks/file-verifier.js";
import type { FileCheck } from "../src/types.js";

const FIXTURES = path.resolve(__dirname, "../fixtures/sample-files");
const HELLO = path.join(FIXTURES, "hello.txt");
const DATA = path.join(FIXTURES, "data.json");
const EMPTY = path.join(FIXTURES, "empty.txt");
const NONEXISTENT = path.join(FIXTURES, "does-not-exist.txt");

// Precompute known hashes
let helloHash: string;
let helloContent: string;

async function setup() {
  helloContent = await fs.readFile(HELLO, "utf-8");
  helloHash = createHash("sha256").update(helloContent).digest("hex");
}

const ready = setup();

describe("verifyFile", () => {
  // Existence checks
  describe("existence", () => {
    it("passes when file exists and shouldExist is true (default)", async () => {
      await ready;
      const result = await verifyFile({ type: "file", path: HELLO });
      expect(result.passed).toBe(true);
      expect(result.hash).toBe(helloHash);
    });

    it("fails when file does not exist", async () => {
      const result = await verifyFile({ type: "file", path: NONEXISTENT });
      expect(result.passed).toBe(false);
      expect(result.error).toBe("ENOENT");
    });

    it("passes when file should not exist and does not", async () => {
      const result = await verifyFile({
        type: "file",
        path: NONEXISTENT,
        shouldExist: false,
      });
      expect(result.passed).toBe(true);
    });

    it("fails when file should not exist but does", async () => {
      const result = await verifyFile({
        type: "file",
        path: HELLO,
        shouldExist: false,
      });
      expect(result.passed).toBe(false);
    });
  });

  // Content matching
  describe("contentMatch", () => {
    it("matches string content", async () => {
      await ready;
      const result = await verifyFile({
        type: "file",
        path: HELLO,
        contentMatch: "Hello, World!",
      });
      expect(result.passed).toBe(true);
    });

    it("fails on string mismatch", async () => {
      const result = await verifyFile({
        type: "file",
        path: HELLO,
        contentMatch: "Goodbye",
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("does not match");
    });

    it("matches regex content", async () => {
      const result = await verifyFile({
        type: "file",
        path: DATA,
        contentMatch: /"status":\s*"ok"/,
      });
      expect(result.passed).toBe(true);
    });

    it("fails on regex mismatch", async () => {
      const result = await verifyFile({
        type: "file",
        path: DATA,
        contentMatch: /"status":\s*"error"/,
      });
      expect(result.passed).toBe(false);
    });
  });

  // Hash verification
  describe("hash", () => {
    it("passes when hash matches", async () => {
      await ready;
      const result = await verifyFile({
        type: "file",
        path: HELLO,
        hash: helloHash,
      });
      expect(result.passed).toBe(true);
    });

    it("fails when hash does not match", async () => {
      const result = await verifyFile({
        type: "file",
        path: HELLO,
        hash: "0000000000000000000000000000000000000000000000000000000000000000",
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("Hash mismatch");
    });
  });

  // Size checks
  describe("size", () => {
    it("passes when size is within bounds", async () => {
      const result = await verifyFile({
        type: "file",
        path: HELLO,
        minSize: 1,
        maxSize: 10000,
      });
      expect(result.passed).toBe(true);
    });

    it("fails when file is too small", async () => {
      const result = await verifyFile({
        type: "file",
        path: EMPTY,
        minSize: 10,
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("below minimum");
    });

    it("fails when file is too large", async () => {
      const result = await verifyFile({
        type: "file",
        path: DATA,
        maxSize: 1,
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("exceeds maximum");
    });
  });

  // Evidence / snapshot
  describe("evidence", () => {
    it("includes snapshot of file content", async () => {
      const result = await verifyFile({ type: "file", path: HELLO });
      expect(result.snapshot).toContain("Hello, World!");
    });

    it("includes file path in metadata", async () => {
      const result = await verifyFile({ type: "file", path: HELLO });
      expect(result.metadata?.path).toBe(HELLO);
    });

    it("includes size in metadata", async () => {
      const result = await verifyFile({ type: "file", path: HELLO });
      expect(typeof result.metadata?.size).toBe("number");
    });
  });

  // Combined checks
  describe("combined checks", () => {
    it("checks all constraints together", async () => {
      await ready;
      const result = await verifyFile({
        type: "file",
        path: HELLO,
        contentMatch: "Hello",
        hash: helloHash,
        minSize: 1,
        maxSize: 10000,
      });
      expect(result.passed).toBe(true);
    });

    it("fails on first failing constraint (size before hash)", async () => {
      const result = await verifyFile({
        type: "file",
        path: HELLO,
        minSize: 999999,
        hash: helloHash,
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("below minimum");
    });
  });
});
