import { describe, it, expect } from "vitest";
import { parseCliArgs, parseEnvFlags, validateCommand, validateFormat, validateThreshold, BAND_ORDER } from "../src/cli-args.js";

// Helper: simulate process.argv (first two elements are node + script)
function argv(...args: string[]): string[] {
  return ["node", "guardian", ...args];
}

describe("parseCliArgs", () => {
  it("parses scan /path with defaults", () => {
    const result = parseCliArgs(argv("scan", "/some/path"));
    expect(result.command).toBe("scan");
    expect(result.path).toBe("/some/path");
    expect(result.format).toBe("markdown");
    expect(result.threshold).toBe("DANGEROUS");
    expect(result.skipSandbox).toBe(false);
    expect(result.envVars).toEqual({});
    expect(result.help).toBe(false);
    expect(result.version).toBe(false);
  });

  it("parses report /path -f json", () => {
    const result = parseCliArgs(argv("report", "/path", "-f", "json"));
    expect(result.command).toBe("report");
    expect(result.format).toBe("json");
  });

  it("parses --skip-sandbox", () => {
    const result = parseCliArgs(argv("report", "/path", "--skip-sandbox"));
    expect(result.skipSandbox).toBe(true);
  });

  it("parses -t CAUTION", () => {
    const result = parseCliArgs(argv("scan", "/path", "-t", "CAUTION"));
    expect(result.threshold).toBe("CAUTION");
  });

  it("parses -f json -t SAFE (multiple short flags)", () => {
    const result = parseCliArgs(argv("scan", "/path", "-f", "json", "-t", "SAFE"));
    expect(result.format).toBe("json");
    expect(result.threshold).toBe("SAFE");
  });

  it("parses multiple --env flags", () => {
    const result = parseCliArgs(argv("sandbox", "/path", "-e", "KEY=value", "-e", "OTHER=123"));
    expect(result.envVars).toEqual({ KEY: "value", OTHER: "123" });
  });

  it("parses --env with = in value", () => {
    const result = parseCliArgs(argv("sandbox", "/path", "-e", "TOKEN=abc=def=ghi"));
    expect(result.envVars).toEqual({ TOKEN: "abc=def=ghi" });
  });

  it("parses --image flag", () => {
    const result = parseCliArgs(argv("sandbox", "/path", "-i", "alpine:3.19"));
    expect(result.image).toBe("alpine:3.19");
  });

  it("parses --help without command", () => {
    const result = parseCliArgs(argv("--help"));
    expect(result.help).toBe(true);
  });

  it("parses --version without command", () => {
    const result = parseCliArgs(argv("--version"));
    expect(result.version).toBe(true);
  });

  it("parses -h (short help)", () => {
    const result = parseCliArgs(argv("-h"));
    expect(result.help).toBe(true);
  });

  it("parses -v (short version)", () => {
    const result = parseCliArgs(argv("-v"));
    expect(result.version).toBe(true);
  });

  it("throws on missing command", () => {
    expect(() => parseCliArgs(argv())).toThrow("Missing command");
  });

  it("throws on invalid command", () => {
    expect(() => parseCliArgs(argv("deploy", "/path"))).toThrow("Unknown command: deploy");
  });

  it("throws on missing path", () => {
    expect(() => parseCliArgs(argv("scan"))).toThrow("Missing skill path");
  });

  it("throws on invalid format", () => {
    expect(() => parseCliArgs(argv("scan", "/path", "-f", "xml"))).toThrow("Invalid format: xml");
  });

  it("throws on invalid threshold", () => {
    expect(() => parseCliArgs(argv("scan", "/path", "-t", "LOW"))).toThrow("Invalid threshold: LOW");
  });
});

describe("parseEnvFlags", () => {
  it("parses KEY=VALUE pairs", () => {
    expect(parseEnvFlags(["API_KEY=abc123", "DB=postgres"])).toEqual({
      API_KEY: "abc123",
      DB: "postgres",
    });
  });

  it("returns empty object for empty array", () => {
    expect(parseEnvFlags([])).toEqual({});
  });

  it("throws on malformed input (no =)", () => {
    expect(() => parseEnvFlags(["BADFORMAT"])).toThrow("Invalid env format");
  });

  it("throws on malformed input (starts with =)", () => {
    expect(() => parseEnvFlags(["=value"])).toThrow("Invalid env format");
  });
});

describe("validators", () => {
  it("validateCommand accepts scan, sandbox, report", () => {
    expect(validateCommand("scan")).toBe("scan");
    expect(validateCommand("sandbox")).toBe("sandbox");
    expect(validateCommand("report")).toBe("report");
  });

  it("validateCommand throws on unknown", () => {
    expect(() => validateCommand("lint")).toThrow("Unknown command: lint");
  });

  it("validateFormat accepts markdown, json, summary", () => {
    expect(validateFormat("markdown")).toBe("markdown");
    expect(validateFormat("json")).toBe("json");
    expect(validateFormat("summary")).toBe("summary");
  });

  it("validateFormat throws on unknown", () => {
    expect(() => validateFormat("html")).toThrow("Invalid format: html");
  });

  it("validateThreshold accepts all bands", () => {
    expect(validateThreshold("SAFE")).toBe("SAFE");
    expect(validateThreshold("CAUTION")).toBe("CAUTION");
    expect(validateThreshold("DANGEROUS")).toBe("DANGEROUS");
    expect(validateThreshold("CRITICAL")).toBe("CRITICAL");
  });

  it("validateThreshold throws on unknown", () => {
    expect(() => validateThreshold("HIGH")).toThrow("Invalid threshold: HIGH");
  });
});

describe("BAND_ORDER", () => {
  it("has ascending severity order", () => {
    expect(BAND_ORDER.SAFE).toBeLessThan(BAND_ORDER.CAUTION);
    expect(BAND_ORDER.CAUTION).toBeLessThan(BAND_ORDER.DANGEROUS);
    expect(BAND_ORDER.DANGEROUS).toBeLessThan(BAND_ORDER.CRITICAL);
  });
});
