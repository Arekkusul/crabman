import { describe, it, expect, vi, afterEach } from "vitest";
import { verifyApi, resolveJsonPath } from "../src/checks/api-verifier.js";

function mockFetch(
  status: number,
  body: string,
  ok: boolean = status >= 200 && status < 300,
) {
  return vi.fn().mockResolvedValue({
    status,
    ok,
    text: () => Promise.resolve(body),
  } as unknown as Response);
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("resolveJsonPath", () => {
  const data = {
    status: "ok",
    nested: { deep: { value: 42 } },
    items: [{ id: 1 }, { id: 2 }],
  };

  it("resolves top-level keys", () => {
    expect(resolveJsonPath(data, "status")).toBe("ok");
  });

  it("resolves nested paths", () => {
    expect(resolveJsonPath(data, "nested.deep.value")).toBe(42);
  });

  it("resolves array indices", () => {
    expect(resolveJsonPath(data, "items[0].id")).toBe(1);
    expect(resolveJsonPath(data, "items[1].id")).toBe(2);
  });

  it("returns undefined for missing paths", () => {
    expect(resolveJsonPath(data, "missing.path")).toBeUndefined();
  });

  it("returns undefined for null input", () => {
    expect(resolveJsonPath(null, "anything")).toBeUndefined();
  });

  it("returns undefined when traversing a primitive", () => {
    expect(resolveJsonPath(data, "status.nope")).toBeUndefined();
  });
});

describe("verifyApi", () => {
  describe("status checks", () => {
    it("passes when status matches expected", async () => {
      vi.stubGlobal("fetch", mockFetch(200, '{"ok":true}'));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        expectedStatus: 200,
      });
      expect(result.passed).toBe(true);
    });

    it("fails when status does not match", async () => {
      vi.stubGlobal("fetch", mockFetch(404, "Not Found"));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        expectedStatus: 200,
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("Expected status 200, got 404");
    });

    it("accepts array of expected statuses", async () => {
      vi.stubGlobal("fetch", mockFetch(201, "{}"));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        expectedStatus: [200, 201],
      });
      expect(result.passed).toBe(true);
    });

    it("fails when status not in array", async () => {
      vi.stubGlobal("fetch", mockFetch(500, "error"));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        expectedStatus: [200, 201],
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("200|201");
    });
  });

  describe("body matching", () => {
    it("matches string in body", async () => {
      vi.stubGlobal("fetch", mockFetch(200, '{"message":"Success"}'));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        bodyMatch: "Success",
      });
      expect(result.passed).toBe(true);
    });

    it("matches regex in body", async () => {
      vi.stubGlobal("fetch", mockFetch(200, '{"count":42}'));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        bodyMatch: /"count":\d+/,
      });
      expect(result.passed).toBe(true);
    });

    it("fails on body mismatch", async () => {
      vi.stubGlobal("fetch", mockFetch(200, '{"error":"fail"}'));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        bodyMatch: "Success",
      });
      expect(result.passed).toBe(false);
    });
  });

  describe("JSON path checks", () => {
    it("matches jsonPath + expectedValue", async () => {
      vi.stubGlobal(
        "fetch",
        mockFetch(200, '{"data":{"id":1,"created":true}}'),
      );
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        jsonPath: "data.id",
        expectedValue: 1,
      });
      expect(result.passed).toBe(true);
    });

    it("fails when jsonPath value does not match", async () => {
      vi.stubGlobal(
        "fetch",
        mockFetch(200, '{"data":{"id":2}}'),
      );
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        jsonPath: "data.id",
        expectedValue: 1,
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("expected 1, got 2");
    });

    it("fails when response is not JSON", async () => {
      vi.stubGlobal("fetch", mockFetch(200, "not json"));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        jsonPath: "data.id",
        expectedValue: 1,
      });
      expect(result.passed).toBe(false);
      expect(result.detail).toContain("not valid JSON");
    });

    it("passes jsonPath check without expectedValue", async () => {
      vi.stubGlobal("fetch", mockFetch(200, '{"data":{"id":1}}'));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
        jsonPath: "data.id",
      });
      expect(result.passed).toBe(true);
    });
  });

  describe("request config", () => {
    it("sends correct method and headers", async () => {
      const mockFn = mockFetch(200, "ok");
      vi.stubGlobal("fetch", mockFn);

      await verifyApi({
        type: "api",
        url: "https://example.com/api",
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: '{"key":"value"}',
      });

      expect(mockFn).toHaveBeenCalledWith("https://example.com/api", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: '{"key":"value"}',
      });
    });

    it("defaults to GET method", async () => {
      const mockFn = mockFetch(200, "ok");
      vi.stubGlobal("fetch", mockFn);

      await verifyApi({ type: "api", url: "https://example.com/api" });

      expect(mockFn).toHaveBeenCalledWith("https://example.com/api", {
        method: "GET",
        headers: undefined,
        body: undefined,
      });
    });
  });

  describe("error handling", () => {
    it("handles fetch rejection", async () => {
      vi.stubGlobal(
        "fetch",
        vi.fn().mockRejectedValue(new Error("Network error")),
      );
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
      });
      expect(result.passed).toBe(false);
      expect(result.error).toBe("Network error");
    });
  });

  describe("evidence", () => {
    it("includes status and timing in metadata", async () => {
      vi.stubGlobal("fetch", mockFetch(200, "body"));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
      });
      expect(result.metadata?.status).toBe(200);
      expect(typeof result.metadata?.timing).toBe("number");
    });

    it("includes body snapshot", async () => {
      vi.stubGlobal("fetch", mockFetch(200, '{"result":"data"}'));
      const result = await verifyApi({
        type: "api",
        url: "https://example.com/api",
      });
      expect(result.snapshot).toContain("result");
    });
  });
});
