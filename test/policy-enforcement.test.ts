import { describe, expect, test, beforeAll, afterAll } from "bun:test";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { RpcClient } from "../src/shared/rpc";

/**
 * Policy denies must bite at the dispatch layer, not only inside the handlers
 * that self-gate. Previously a `deny` rule on a read op (env_diff, secrets_list)
 * was reported by policy_explain but never enforced at runtime.
 */

let home: string;
let daemon: ChildProcess;
let agent: RpcClient;

beforeAll(async () => {
  home = mkdtempSync(join(tmpdir(), "bf-policy-"));
  writeFileSync(
    join(home, "policy.toml"),
    `
[[rule]]
op = "secrets_list"
action = "deny"

[[rule]]
op = "db_list"
action = "allow"
`,
  );
  const env = {
    ...process.env,
    BLINDFOLD_HOME: home,
    BLINDFOLD_MASTER_KEY: randomBytes(32).toString("hex"),
    BLINDFOLD_APPROVE_ALL: "1",
  };
  const daemonEntry = join(import.meta.dir, "..", "src", "daemon", "index.ts");
  daemon = spawn(process.execPath, ["run", daemonEntry], { env, stdio: ["ignore", "pipe", "pipe"] });
  process.env.BLINDFOLD_HOME = home;
  agent = new RpcClient("policy-test");
  for (let i = 0; i < 50; i++) {
    await new Promise((r) => setTimeout(r, 100));
    try {
      await agent.connect();
      return;
    } catch {}
  }
  throw new Error("daemon never came up");
}, 15_000);

afterAll(() => {
  agent?.close();
  daemon?.kill("SIGTERM");
  delete process.env.BLINDFOLD_HOME;
  rmSync(home, { recursive: true, force: true });
});

describe("policy enforcement at dispatch", () => {
  test("a deny rule on a read op is enforced, not just reported", async () => {
    const explained = await agent.call<{ action: string }>("policy_explain", { op: "secrets_list" });
    expect(explained.action).toBe("deny");

    let code = "";
    try {
      await agent.call("secrets_list");
    } catch (e) {
      code = (e as { code?: string }).code ?? "";
    }
    // What policy_explain promises and what the daemon does must agree.
    expect(code).toBe("denied");
  });

  test("non-denied ops still pass", async () => {
    const aliases = await agent.call<unknown[]>("db_list");
    expect(Array.isArray(aliases)).toBe(true);
  });
});
