import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, chmodSync } from "node:fs";
import { paths, ensureHome } from "./paths";

/**
 * Management capability token. Mutating/admin RPC methods (secret_add, db_add,
 * reload_policy, shutdown, …) require it; the agent-facing MCP surface never
 * sends one, so an agent that reaches the daemon only through MCP cannot
 * reconfigure the broker or shut it down.
 *
 * Honest scope: the token lives in a 0600 file, so an agent with a shell and
 * filesystem read as the same user can still read it — that is the same-user
 * code-execution case the threat model already concedes. The boundary this
 * closes is the common one: agents with no shell (or a sandboxed one) whose
 * only path to the daemon is the MCP tools.
 */

/** Daemon-side: create the token on first run, else load it. */
export function loadOrCreateMgmtToken(): string {
  ensureHome();
  const p = paths.mgmtToken();
  if (existsSync(p)) {
    const t = readFileSync(p, "utf8").trim();
    if (t.length >= 32) return t;
  }
  const token = randomBytes(32).toString("hex");
  writeFileSync(p, token, { mode: 0o600 });
  chmodSync(p, 0o600);
  return token;
}

/** Client-side (bf CLI): read the token if the daemon has written it. */
export function readMgmtToken(): string | undefined {
  const p = paths.mgmtToken();
  if (!existsSync(p)) return undefined;
  const t = readFileSync(p, "utf8").trim();
  return t.length >= 32 ? t : undefined;
}
