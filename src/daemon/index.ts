import net from "node:net";
import { timingSafeEqual } from "node:crypto";
import { existsSync, unlinkSync, chmodSync, writeFileSync, realpathSync } from "node:fs";
import { paths, ensureHome } from "../shared/paths";
import type { RpcRequest, RpcResponse } from "../shared/rpc";
import { RpcError } from "../shared/rpc";
import { loadOrCreateMasterKey } from "./vault";
import { loadOrCreateMgmtToken } from "../shared/mgmt";
import { Store } from "./store";
import { Policy, type PolicyContext } from "./policy";
import { DaemonCtx } from "./ctx";
import { auditTail, auditWrite } from "./audit";
import * as secrets from "./handlers/secrets";
import * as db from "./handlers/db";
import * as cli from "./handlers/cli";
import * as env from "./handlers/env";
import type { SecretKind } from "../shared/types";

/**
 * blindfoldd — holds the unlocked vault, enforces policy, performs brokered
 * operations. Listens on a 0600 unix socket; protocol is newline-delimited
 * JSON (shared/rpc.ts).
 */

type Handler = (ctx: DaemonCtx, caller: string, params: Record<string, unknown>) => unknown | Promise<unknown>;

/**
 * Methods that reconfigure the broker or control its lifecycle. They require
 * the management capability token, which the agent-facing MCP surface never
 * holds — so an agent reaching the daemon only through MCP cannot register a
 * prod DB, edit which secrets exist, reload policy, or shut the daemon down.
 */
const MANAGEMENT_METHODS = new Set([
  "secret_add", "secret_rm", "db_add", "db_rm", "cli_add", "cli_pin",
  "project_add", "import_env", "reload_policy", "shutdown", "status",
]);

function tokenOk(given: string | undefined, expected: string): boolean {
  if (!given || given.length !== expected.length) return false;
  return timingSafeEqual(Buffer.from(given), Buffer.from(expected));
}

async function main() {
  ensureHome();
  const masterKey = loadOrCreateMasterKey();
  const mgmtToken = loadOrCreateMgmtToken();
  const store = new Store(masterKey);
  const policy = new Policy();
  policy.load();
  const ctx = new DaemonCtx(store, policy);

  const handlers: Record<string, Handler> = {
    // ---- agent surface (also reachable from bf) ----
    secrets_list: (c) => secrets.secretsList(c),
    secrets_meta: (c, _caller, p) => secrets.secretsMeta(c, p as { name: string }),
    secrets_generate: (c, caller, p) => secrets.secretsGenerate(c, caller, p as never),
    secrets_request: (c, caller, p) => secrets.secretsRequest(c, caller, p as never),

    db_list: (c) => db.dbList(c),
    db_query: (c, caller, p) => db.dbQuery(c, caller, p as never),
    db_explain: (c, caller, p) => db.dbExplain(c, caller, p as never),
    db_schema: (c, caller, p) => db.dbSchema(c, caller, p as never),

    cli_run: (c, caller, p) => cli.cliRun(c, caller, p as never),
    cli_list: (c) => c.store.listClis().map((r) => ({ name: r.name, binPath: r.binPath, safeSubcommands: r.safeSubcommands, injects: Object.keys(r.envMap) })),
    env_run: (c, caller, p) => cli.envRun(c, caller, p as never),

    env_list: (c, _caller, p) => env.envList(c, p as never),
    env_set: (c, caller, p) => env.envSet(c, caller, p as never),
    env_rm: (c, caller, p) => env.envRm(c, caller, p as never),
    env_pull: (c, caller, p) => env.envPull(c, caller, p as never),
    env_diff: (c, _caller, p) => env.envDiff(c, p as never),
    env_push: (c, caller, p) => env.envPush(c, caller, p as never),

    project_list: (c) => c.store.listProjects(),
    audit_tail: (_c, _caller, p) => auditTail(Math.min(Number(p.n ?? 50), 500), p.op as string | undefined),
    policy_explain: (c, _caller, p) => {
      const q = (p.ctx ?? p) as PolicyContext;
      const d = c.policy.decide(q);
      return { action: d.action, decidedBy: d.rule };
    },
    ping: () => ({ pong: true, pid: process.pid }),

    // ---- management surface (bf CLI; same-user trust) ----
    secret_add: (c, _caller, p) => {
      const { name, value, kind, tags } = p as { name: string; value: string; kind?: SecretKind; tags?: string[] };
      try {
        c.store.setSecret(name, value, kind ?? "api_key", tags ?? []);
      } catch (e) {
        throw new RpcError("bad_request", (e as Error).message);
      }
      // If this secret backs a db alias (e.g. rotating db_url:<alias>), drop the
      // cached postgres pool so the new connection string takes effect immediately.
      for (const a of c.store.listDbAliases()) if (a.secretName === name) db.dropDbConnection(a.name);
      c.refreshRedactor();
      return { ok: true };
    },
    secret_rm: (c, _caller, p) => {
      c.store.rmSecret((p as { name: string }).name);
      c.refreshRedactor();
      return { ok: true };
    },
    db_add: (c, _caller, p) => {
      const { name, url, mode, tags, rowLimit, timeoutMs } = p as {
        name: string; url: string; mode: "ro" | "rw"; tags?: string[]; rowLimit?: number; timeoutMs?: number;
      };
      const secretName = `db_url:${name}`;
      c.store.setSecret(secretName, url, "db_url", tags ?? []);
      c.store.addDbAlias({
        name, engine: "postgres", secretName, mode,
        tags: tags ?? [], rowLimit: rowLimit ?? 500, timeoutMs: timeoutMs ?? 30_000,
      });
      db.dropDbConnection(name);
      c.refreshRedactor();
      return { ok: true, secretName };
    },
    db_rm: (c, _caller, p) => {
      const { name } = p as { name: string };
      db.dropDbConnection(name);
      c.store.rmDbAlias(name);
      return { ok: true };
    },
    cli_add: (c, _caller, p) => {
      const { name, binPath, envMap, safeSubcommands } = p as {
        name: string; binPath: string; envMap: Record<string, string>; safeSubcommands?: string[];
      };
      if (!existsSync(binPath)) throw new RpcError("not_found", `binary not found: ${binPath}`);
      for (const secretName of Object.values(envMap)) {
        if (!c.store.hasSecret(secretName)) throw new RpcError("not_found", `no such secret: ${secretName} (add it first: bf add ${secretName})`);
      }
      const sha = cli.sha256File(realpathSync(binPath));
      c.store.addCli({ name, binPath, binSha256: sha, envMap, safeSubcommands: safeSubcommands ?? [] });
      return { ok: true, pinned: sha.slice(0, 12) };
    },
    cli_pin: (c, _caller, p) => {
      const { name } = p as { name: string };
      const reg = c.store.getCli(name);
      if (!reg) throw new RpcError("not_found", `no registered CLI "${name}"`);
      if (!existsSync(reg.binPath)) throw new RpcError("not_found", `binary not found: ${reg.binPath}`);
      const sha = cli.sha256File(realpathSync(reg.binPath));
      c.store.addCli({ ...reg, binSha256: sha });
      return { ok: true, pinned: sha.slice(0, 12) };
    },
    project_add: (c, _caller, p) => {
      const { name, path, providers } = p as { name: string; path?: string; providers?: Record<string, Record<string, string>> };
      const existing = c.store.getProject(name);
      c.store.addProject({
        name,
        paths: path ? Array.from(new Set([...(existing?.paths ?? []), path])) : existing?.paths ?? [],
        providers: { ...(existing?.providers ?? {}), ...(providers ?? {}) },
      });
      return { ok: true };
    },
    import_env: (c, _caller, p) => {
      const { project, environment, entries, tags } = p as {
        project: string; environment: string; entries: { key: string; value: string }[]; tags?: string[];
      };
      if (!c.store.getProject(project)) c.store.addProject({ name: project, paths: [], providers: {} });
      const imported: string[] = [];
      const skipped: string[] = [];
      // Production imports carry the "prod" tag so env_run's hard rule
      // (prod-tagged secrets never enter a locally spawned process) actually bites.
      const prodTag = environment === "production" ? ["prod"] : [];
      for (const e of entries) {
        const secretName = `local:${project}:${environment}:${e.key}`;
        const short = e.value.length < 6;
        c.store.setSecret(secretName, e.value, "generic", short ? ["plain", ...prodTag, ...(tags ?? [])] : ["local", ...prodTag, ...(tags ?? [])]);
        c.store.setEnvEntry({ project, provider: "local", environment, key: e.key, secretName, remoteFingerprint: null });
        (short ? skipped : imported).push(e.key);
      }
      c.refreshRedactor();
      return { imported, plainShort: skipped };
    },
    reload_policy: (c) => {
      c.policy.load();
      return { ok: true };
    },
    status: (c) => ({
      pid: process.pid,
      secrets: c.store.listSecrets().length,
      dbAliases: c.store.listDbAliases().length,
      clis: c.store.listClis().length,
      projects: c.store.listProjects().length,
      home: paths.home(),
    }),
    shutdown: async () => {
      setTimeout(() => shutdown(), 50);
      return { ok: true };
    },
  };

  const sockPath = paths.socket();
  if (existsSync(sockPath)) {
    // Don't hijack a socket that a live daemon is already serving (concurrent
    // cold-start from bf + MCP would otherwise orphan the first daemon while
    // both hold the vault key and the same SQLite file). Only unlink a stale one.
    const alive = await new Promise<boolean>((resolve) => {
      const probe = net.createConnection(sockPath);
      const done = (v: boolean) => {
        probe.destroy();
        resolve(v);
      };
      probe.once("connect", () => done(true));
      probe.once("error", () => done(false));
      setTimeout(() => done(false), 500);
    });
    if (alive) {
      console.log("blindfoldd already running; exiting");
      process.exit(0);
    }
    unlinkSync(sockPath);
  }

  const server = net.createServer((conn) => {
    let buf = "";
    conn.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let idx: number;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        if (line.trim()) void dispatch(line, conn);
      }
    });
    conn.on("error", () => {});
  });

  async function dispatch(line: string, conn: net.Socket) {
    let req: RpcRequest;
    try {
      req = JSON.parse(line);
    } catch {
      return;
    }
    const caller = req.caller ?? "unknown";
    let res: RpcResponse;
    try {
      const handler = handlers[req.method];
      if (!handler) throw new RpcError("no_method", `unknown method: ${req.method}`);

      // Capability gate: management methods require the token the MCP surface
      // never holds. Constant-time-ish compare avoids a length/prefix oracle.
      if (MANAGEMENT_METHODS.has(req.method)) {
        if (!tokenOk(req.token, mgmtToken)) {
          auditWrite({ caller, op: req.method, detail: {}, decision: "denied", status: "denied", error: "missing/invalid management token" });
          throw new RpcError("denied", `"${req.method}" is a management method — run it via the bf CLI, not the agent`);
        }
      } else if (req.method !== "ping") {
        // Policy deny short-circuit for the agent surface: an explicit deny
        // rule (or a catch-all headless-lockdown rule) must block reads and
        // env_diff too, not only the mutating ops that self-gate. Only "deny"
        // acts here; allow/approve stay with each handler's own ctx.gate so we
        // never double-prompt.
        // op comes LAST: params are caller-controlled, and letting an "op" key
        // in them override the method name would let policy_explain({op: …})
        // be judged as the op it is merely asking about.
        const decision = policy.decide({ ...(req.params ?? {}), op: req.method } as PolicyContext);
        if (decision.action === "deny") {
          auditWrite({ caller, op: req.method, detail: { ...(req.params ?? {}) }, decision: "denied", status: "denied", error: decision.rule });
          throw new RpcError("denied", `denied by policy (${decision.rule})`);
        }
      }

      const result = await handler(ctx, caller, req.params ?? {});
      res = { id: req.id, ok: true, result };
    } catch (e) {
      const err = e as RpcError;
      // Belt and braces: no secret value may ride out on an error message.
      res = {
        id: req.id, ok: false,
        error: { code: err.code ?? "error", message: ctx.redactor.scrub(err.message ?? String(e)) },
      };
    }
    if (!conn.destroyed) conn.write(JSON.stringify(res) + "\n");
  }

  server.listen(sockPath, () => {
    chmodSync(sockPath, 0o600);
    writeFileSync(paths.pid(), String(process.pid));
    console.log(`blindfoldd listening on ${sockPath}`);
  });

  async function shutdown() {
    await db.closeAllDb();
    server.close();
    store.close();
    try {
      unlinkSync(sockPath);
    } catch {}
    process.exit(0);
  }
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

main().catch((e) => {
  console.error(String(e));
  process.exit(1);
});
