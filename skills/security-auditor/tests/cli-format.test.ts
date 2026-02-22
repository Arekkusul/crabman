import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { isColorSupported, colorBand, formatHelpText, formatVersionText, formatError, bandExceedsThreshold } from "../src/cli-format.js";

describe("isColorSupported", () => {
  const originalEnv = process.env;
  const originalIsTTY = process.stdout.isTTY;

  beforeEach(() => {
    process.env = { ...originalEnv };
    delete process.env.NO_COLOR;
    delete process.env.FORCE_COLOR;
  });

  afterEach(() => {
    process.env = originalEnv;
    Object.defineProperty(process.stdout, "isTTY", { value: originalIsTTY, writable: true });
  });

  it("returns false when NO_COLOR is set", () => {
    process.env.NO_COLOR = "";
    expect(isColorSupported()).toBe(false);
  });

  it("returns true when FORCE_COLOR is set", () => {
    process.env.FORCE_COLOR = "1";
    expect(isColorSupported()).toBe(true);
  });

  it("returns false when not a TTY and no env overrides", () => {
    Object.defineProperty(process.stdout, "isTTY", { value: undefined, writable: true });
    expect(isColorSupported()).toBe(false);
  });
});

describe("colorBand", () => {
  beforeEach(() => {
    // Force color for predictable output
    process.env.FORCE_COLOR = "1";
    delete process.env.NO_COLOR;
  });

  afterEach(() => {
    delete process.env.FORCE_COLOR;
  });

  it("SAFE band contains band name", () => {
    expect(colorBand("SAFE")).toContain("SAFE");
  });

  it("CAUTION band contains band name", () => {
    expect(colorBand("CAUTION")).toContain("CAUTION");
  });

  it("DANGEROUS band contains band name", () => {
    expect(colorBand("DANGEROUS")).toContain("DANGEROUS");
  });

  it("CRITICAL band contains band name", () => {
    expect(colorBand("CRITICAL")).toContain("CRITICAL");
  });
});

describe("formatHelpText", () => {
  it("includes commands: scan, sandbox, report", () => {
    const text = formatHelpText();
    expect(text).toContain("scan");
    expect(text).toContain("sandbox");
    expect(text).toContain("report");
  });

  it("includes flags: --format, --threshold, --env", () => {
    const text = formatHelpText();
    expect(text).toContain("--format");
    expect(text).toContain("--threshold");
    expect(text).toContain("--env");
  });

  it("includes exit codes 0, 1, 2", () => {
    const text = formatHelpText();
    expect(text).toMatch(/\b0\b.*Passed/);
    expect(text).toMatch(/\b1\b.*Failed/);
    expect(text).toMatch(/\b2\b.*Error/);
  });
});

describe("formatVersionText", () => {
  it("includes version number", () => {
    expect(formatVersionText()).toContain("0.1.0");
  });

  it("includes guardian name", () => {
    expect(formatVersionText()).toContain("guardian");
  });
});

describe("formatError", () => {
  it("includes the error message", () => {
    const text = formatError("something went wrong");
    expect(text).toContain("Error:");
    expect(text).toContain("something went wrong");
  });
});

describe("bandExceedsThreshold", () => {
  // Default threshold is DANGEROUS

  it("SAFE < DANGEROUS → exit 0 (does not exceed)", () => {
    expect(bandExceedsThreshold("SAFE", "DANGEROUS")).toBe(false);
  });

  it("CAUTION < DANGEROUS → exit 0 (does not exceed)", () => {
    expect(bandExceedsThreshold("CAUTION", "DANGEROUS")).toBe(false);
  });

  it("DANGEROUS >= DANGEROUS → exit 1 (exceeds)", () => {
    expect(bandExceedsThreshold("DANGEROUS", "DANGEROUS")).toBe(true);
  });

  it("CRITICAL >= DANGEROUS → exit 1 (exceeds)", () => {
    expect(bandExceedsThreshold("CRITICAL", "DANGEROUS")).toBe(true);
  });

  it("SAFE >= SAFE → exit 1 (strict: equal band meets threshold)", () => {
    expect(bandExceedsThreshold("SAFE", "SAFE")).toBe(true);
  });

  it("CAUTION >= CAUTION → exit 1", () => {
    expect(bandExceedsThreshold("CAUTION", "CAUTION")).toBe(true);
  });
});
