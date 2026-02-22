import { randomUUID } from "node:crypto";
import type {
  AuditEntry,
  AuditEntryType,
  AuditSummary,
  VerificationStatus,
} from "../types.js";

export class AuditTrail {
  private entries: AuditEntry[] = [];

  record(
    type: AuditEntryType,
    action: string,
    detail: string,
    verificationId?: string,
    result?: VerificationStatus,
  ): AuditEntry {
    const entry: AuditEntry = {
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      type,
      action,
      detail,
      verificationId,
      result,
    };
    this.entries.push(entry);
    return entry;
  }

  getEntries(filter?: {
    type?: AuditEntryType;
    verificationId?: string;
  }): AuditEntry[] {
    if (!filter) return [...this.entries];

    return this.entries.filter((entry) => {
      if (filter.type && entry.type !== filter.type) return false;
      if (
        filter.verificationId &&
        entry.verificationId !== filter.verificationId
      )
        return false;
      return true;
    });
  }

  getSummary(): AuditSummary {
    const verifications = this.entries.filter(
      (e) => e.type === "verification",
    );
    return {
      total: verifications.length,
      passed: verifications.filter((e) => e.result === "passed").length,
      failed: verifications.filter((e) => e.result === "failed").length,
      retried: this.entries.filter((e) => e.type === "retry").length,
    };
  }

  export(format: "json" | "csv"): string {
    if (format === "json") {
      return JSON.stringify(this.entries, null, 2);
    }

    // CSV
    const headers = [
      "id",
      "timestamp",
      "type",
      "action",
      "detail",
      "verificationId",
      "result",
    ];
    const rows = this.entries.map((e) =>
      headers
        .map((h) => {
          const val = e[h as keyof AuditEntry] ?? "";
          const str = String(val);
          return str.includes(",") || str.includes('"') || str.includes("\n")
            ? `"${str.replace(/"/g, '""')}"`
            : str;
        })
        .join(","),
    );

    return [headers.join(","), ...rows].join("\n");
  }

  clear(): void {
    this.entries = [];
  }

  get length(): number {
    return this.entries.length;
  }
}
