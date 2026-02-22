import { describe, it, expect, beforeEach } from "vitest";
import { AuditTrail } from "../src/audit/audit-trail.js";

describe("AuditTrail", () => {
  let trail: AuditTrail;

  beforeEach(() => {
    trail = new AuditTrail();
  });

  describe("record", () => {
    it("creates an entry with a UUID", () => {
      const entry = trail.record("action", "deploy", "started deployment");
      expect(entry.id).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
      );
    });

    it("creates an entry with a timestamp", () => {
      const entry = trail.record("action", "deploy", "started");
      expect(entry.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    });

    it("stores type, action, and detail", () => {
      const entry = trail.record("verification", "file-check", "passed");
      expect(entry.type).toBe("verification");
      expect(entry.action).toBe("file-check");
      expect(entry.detail).toBe("passed");
    });

    it("stores optional verificationId and result", () => {
      const entry = trail.record(
        "verification",
        "api-check",
        "ok",
        "v-123",
        "passed",
      );
      expect(entry.verificationId).toBe("v-123");
      expect(entry.result).toBe("passed");
    });

    it("increments length", () => {
      expect(trail.length).toBe(0);
      trail.record("action", "a", "d");
      expect(trail.length).toBe(1);
      trail.record("action", "b", "d");
      expect(trail.length).toBe(2);
    });
  });

  describe("getEntries", () => {
    beforeEach(() => {
      trail.record("action", "deploy", "started");
      trail.record("verification", "file-check", "passed", "v-1", "passed");
      trail.record("retry", "file-check", "retrying", "v-1");
      trail.record("verification", "api-check", "failed", "v-2", "failed");
      trail.record("failure", "api-check", "gave up", "v-2", "failed");
    });

    it("returns all entries without filter", () => {
      expect(trail.getEntries()).toHaveLength(5);
    });

    it("returns a copy (not a reference)", () => {
      const entries = trail.getEntries();
      entries.pop();
      expect(trail.getEntries()).toHaveLength(5);
    });

    it("filters by type", () => {
      const verifications = trail.getEntries({ type: "verification" });
      expect(verifications).toHaveLength(2);
      expect(verifications.every((e) => e.type === "verification")).toBe(true);
    });

    it("filters by verificationId", () => {
      const v1 = trail.getEntries({ verificationId: "v-1" });
      expect(v1).toHaveLength(2);
    });

    it("filters by both type and verificationId", () => {
      const v1Verifications = trail.getEntries({
        type: "verification",
        verificationId: "v-1",
      });
      expect(v1Verifications).toHaveLength(1);
    });

    it("returns empty array for no matches", () => {
      const none = trail.getEntries({ verificationId: "nonexistent" });
      expect(none).toHaveLength(0);
    });
  });

  describe("getSummary", () => {
    it("returns correct summary for mixed results", () => {
      trail.record("verification", "a", "ok", "v-1", "passed");
      trail.record("verification", "b", "fail", "v-2", "failed");
      trail.record("verification", "c", "ok", "v-3", "passed");
      trail.record("retry", "b", "retrying", "v-2");
      trail.record("retry", "b", "retrying again", "v-2");

      const summary = trail.getSummary();
      expect(summary.total).toBe(3);
      expect(summary.passed).toBe(2);
      expect(summary.failed).toBe(1);
      expect(summary.retried).toBe(2);
    });

    it("returns zeros for empty trail", () => {
      const summary = trail.getSummary();
      expect(summary).toEqual({ total: 0, passed: 0, failed: 0, retried: 0 });
    });

    it("does not count action/failure types as verifications", () => {
      trail.record("action", "a", "d");
      trail.record("failure", "a", "d");
      const summary = trail.getSummary();
      expect(summary.total).toBe(0);
    });
  });

  describe("export", () => {
    beforeEach(() => {
      trail.record("action", "deploy", "started deployment");
      trail.record("verification", "file-check", "passed", "v-1", "passed");
    });

    it("exports as JSON", () => {
      const json = trail.export("json");
      const parsed = JSON.parse(json);
      expect(parsed).toHaveLength(2);
      expect(parsed[0].type).toBe("action");
      expect(parsed[1].type).toBe("verification");
    });

    it("exports as CSV with headers", () => {
      const csv = trail.export("csv");
      const lines = csv.split("\n");
      expect(lines[0]).toBe(
        "id,timestamp,type,action,detail,verificationId,result",
      );
      expect(lines).toHaveLength(3); // header + 2 rows
    });

    it("escapes CSV values containing commas", () => {
      trail.record("action", "test", "detail with, comma");
      const csv = trail.export("csv");
      expect(csv).toContain('"detail with, comma"');
    });

    it("escapes CSV values containing quotes", () => {
      trail.record("action", "test", 'detail with "quotes"');
      const csv = trail.export("csv");
      expect(csv).toContain('"detail with ""quotes"""');
    });
  });

  describe("clear", () => {
    it("removes all entries", () => {
      trail.record("action", "a", "d");
      trail.record("action", "b", "d");
      expect(trail.length).toBe(2);
      trail.clear();
      expect(trail.length).toBe(0);
      expect(trail.getEntries()).toHaveLength(0);
    });
  });
});
