import { describe, expect, test, beforeAll, afterAll } from "bun:test";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { RpcClient } from "../src/shared/rpc";
import { readMgmtToken } from "../src/shared/mgmt";

/**
 * Read-only aliases must hold against an agent that actively tries to escalate.
 * Requires a local Postgres 16 (Homebrew); skipped otherwise.
 */

const PGBIN = "/opt/homebrew/opt/postgresql@16/bin";
const HAVE_PG = existsSync(join(PGBIN, "initdb"));
const PORT = 54331;

let pgdata: string;
let home: string;
let daemon: ChildProcess;
let agent: RpcClient;
let mgmt: RpcClient;

const d = HAVE_PG ? describe : describe.skip;

beforeAll(async () => {
  if (!HAVE_PG) return;
  pgdata = join(mkdtempSync(join(tmpdir(), "bf-pg-")), "data");
  spawnSync(join(PGBIN, "initdb"), ["-D", pgdata, "-U", "postgres", "--auth=trust"], { stdio: "ignore" });
  spawnSync(join(PGBIN, "pg_ctl"), [
    "-D", pgdata,
    "-o", `-p ${PORT} -k ${pgdata} -c listen_addresses=127.0.0.1`,
    "-l", join(pgdata, "log"), "start",
  ], { stdio: "ignore" });
  await new Promise((r) => setTimeout(r, 2500));
  spawnSync(join(PGBIN, "psql"), [
    "-h", "127.0.0.1", "-p", String(PORT), "-U", "postgres",
    "-c", "CREATE TABLE users(id int); INSERT INTO users VALUES (1),(2),(3);",
  ], { stdio: "ignore" });

  home = mkdtempSync(join(tmpdir(), "bf-ro-"));
  process.env.BLINDFOLD_HOME = home;
  const daemonEntry = join(import.meta.dir, "..", "src", "daemon", "index.ts");
  daemon = spawn(process.execPath, ["run", daemonEntry], {
    env: { ...process.env, BLINDFOLD_HOME: home, BLINDFOLD_MASTER_KEY: randomBytes(32).toString("hex"), BLINDFOLD_APPROVE_ALL: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  mgmt = new RpcClient("ro-mgmt");
  agent = new RpcClient("ro-agent");
  for (let i = 0; i < 50; i++) {
    await new Promise((r) => setTimeout(r, 100));
    try {
      await mgmt.connect();
      await agent.connect();
      break;
    } catch {}
  }
  mgmt.setToken(readMgmtToken());
  await mgmt.call("db_add", {
    name: "rodb",
    url: `postgres://postgres@127.0.0.1:${PORT}/postgres`,
    mode: "ro",
    tags: ["prod"],
  });
}, 40_000);

afterAll(() => {
  if (!HAVE_PG) return;
  mgmt?.close();
  agent?.close();
  daemon?.kill("SIGTERM");
  spawnSync(join(PGBIN, "pg_ctl"), ["-D", pgdata, "stop", "-m", "immediate"], { stdio: "ignore" });
  delete process.env.BLINDFOLD_HOME;
  rmSync(home, { recursive: true, force: true });
  rmSync(join(pgdata, ".."), { recursive: true, force: true });
});

async function query(sql: string): Promise<{ ok: boolean; error?: string }> {
  try {
    await agent.call("db_query", { alias: "rodb", sql });
    return { ok: true };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

async function rowCount(): Promise<number> {
  const r = (await agent.call("db_query", { alias: "rodb", sql: "SELECT count(*) AS n FROM users" })) as { rows: { n: string }[] };
  return Number(r.rows[0]!.n);
}

d("read-only alias holds against escalation", () => {
  test("reads work, including a trailing semicolon", async () => {
    expect(await rowCount()).toBe(3);
    const r = await query("SELECT id FROM users ORDER BY id;");
    expect(r.ok).toBe(true);
  });

  test("direct writes and DDL are refused by the server", async () => {
    expect((await query("INSERT INTO users VALUES (99)")).error).toContain("read-only transaction");
    expect((await query("DELETE FROM users")).error).toContain("read-only transaction");
    expect((await query("CREATE TABLE pwned(x int)")).error).toContain("read-only transaction");
    expect((await query("WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d")).error).toContain("read-only transaction");
  });

  test("flipping the session GUC does not enable writes", async () => {
    await query("SET default_transaction_read_only = off");
    expect((await query("INSERT INTO users VALUES (98)")).error).toContain("read-only transaction");
    await query("SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE");
    expect((await query("INSERT INTO users VALUES (97)")).error).toContain("read-only transaction");
  });

  test("multi-statement strings cannot close the read-only transaction", async () => {
    // The escape: an embedded COMMIT ends our wrapper, and the rest runs free.
    const r = await query("BEGIN READ WRITE; INSERT INTO users VALUES (96); COMMIT");
    expect(r.ok).toBe(false);
    expect(r.error).toContain("one statement per call");
    expect((await query("SELECT 1; /* c */ INSERT INTO users VALUES (95)")).ok).toBe(false);
    expect((await query("SELECT ';'; INSERT INTO users VALUES (94)")).ok).toBe(false);
  });

  test("a lone COMMIT does not leave the next query unprotected", async () => {
    await query("COMMIT");
    expect((await query("INSERT INTO users VALUES (93)")).error).toContain("read-only transaction");
  });

  test("nothing was written across every attempt", async () => {
    expect(await rowCount()).toBe(3);
  });
});
