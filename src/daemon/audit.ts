import { appendFileSync, readFileSync, existsSync, chmodSync } from "node:fs";
import { paths, ensureHome } from "../shared/paths";
import type { AuditEntry } from "../shared/types";

/** Append-only JSONL. Names and decisions only — never values. */

export function auditWrite(entry: Omit<AuditEntry, "ts">) {
  ensureHome();
  const line = JSON.stringify({ ts: new Date().toISOString(), ...entry });
  appendFileSync(paths.audit(), line + "\n", { mode: 0o600 });
  try {
    chmodSync(paths.audit(), 0o600);
  } catch {}
}

export function auditTail(n: number, opFilter?: string): AuditEntry[] {
  if (!existsSync(paths.audit())) return [];
  const lines = readFileSync(paths.audit(), "utf8").trimEnd().split("\n");
  const parsed: AuditEntry[] = [];
  for (let i = lines.length - 1; i >= 0 && parsed.length < n; i--) {
    try {
      const e = JSON.parse(lines[i]!) as AuditEntry;
      if (opFilter && e.op !== opFilter) continue;
      parsed.push(e);
    } catch {}
  }
  return parsed.reverse();
}
