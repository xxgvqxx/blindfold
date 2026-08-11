import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, existsSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import type { DaemonCtx } from "../ctx";
import { RpcError } from "../../shared/rpc";

/**
 * Tier 2: spawn processes with secrets injected into their environment.
 * Defense in depth: args array only (never a shell), binary pinning,
 * injection scoping (a CLI only gets its own registered env map; prod-tagged
 * secrets never enter env_run), output redaction, size + time caps.
 */

const OUTPUT_CAP = 200_000;
const DEFAULT_TIMEOUT_MS = 120_000;
const MAX_TIMEOUT_MS = 600_000;

export function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function baseEnv(): Record<string, string> {
  return {
    PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
    HOME: homedir(),
    TERM: "dumb",
    LANG: process.env.LANG ?? "en_US.UTF-8",
    NO_COLOR: "1",
  };
}

interface SpawnResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
  timedOut: boolean;
}

function runPinned(
  binPath: string,
  args: string[],
  env: Record<string, string>,
  cwd: string | undefined,
  timeoutMs: number,
): Promise<SpawnResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(binPath, args, { env, cwd, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let truncated = false;
    let timedOut = false;
    const cap = (cur: string, d: Buffer) => {
      if (cur.length >= OUTPUT_CAP) {
        truncated = true;
        return cur;
      }
      return cur + d.toString("utf8");
    };
    child.stdout.on("data", (d) => (stdout = cap(stdout, d)));
    child.stderr.on("data", (d) => (stderr = cap(stderr, d)));
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeoutMs);
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ exitCode: code, stdout, stderr, truncated, timedOut });
    });
  });
}

export async function cliRun(
  ctx: DaemonCtx,
  caller: string,
  params: { tool: string; args: string[]; cwd?: string; timeoutMs?: number },
) {
  const reg = ctx.store.getCli(params.tool);
  if (!reg) throw new RpcError("not_found", `no registered CLI "${params.tool}" — register with: bf cli add`);
  if (!Array.isArray(params.args) || params.args.some((a) => typeof a !== "string")) {
    throw new RpcError("bad_request", "args must be an array of strings");
  }
  if (!existsSync(reg.binPath)) throw new RpcError("pin_mismatch", `pinned binary missing: ${reg.binPath}`);
  const actual = sha256File(realpathSync(reg.binPath));
  if (actual !== reg.binSha256) {
    throw new RpcError(
      "pin_mismatch",
      `${params.tool} binary changed since it was pinned (updated CLI? re-pin with: bf cli pin ${params.tool})`,
    );
  }

  const subcommand = params.args[0] ?? "";
  const subClass = reg.safeSubcommands.includes(subcommand) ? "read" : "write";
  await ctx.gate(
    caller,
    { op: "cli_run", tool: params.tool, subcommand, subcommand_class: subClass },
    `Run (Tier 2 — token injected, output scrubbed):\n\n${params.tool} ${params.args.join(" ")}`,
  );

  const env = baseEnv();
  for (const [envVar, secretName] of Object.entries(reg.envMap)) {
    env[envVar] = ctx.store.getSecretValue(secretName);
  }
  const timeoutMs = Math.min(params.timeoutMs ?? DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS);
  const res = await runPinned(reg.binPath, params.args, env, params.cwd, timeoutMs);
  return {
    exitCode: res.exitCode,
    stdout: ctx.redactor.scrub(res.stdout),
    stderr: ctx.redactor.scrub(res.stderr),
    truncated: res.truncated,
    timedOut: res.timedOut,
  };
}

export async function envRun(
  ctx: DaemonCtx,
  caller: string,
  params: { project: string; cmd: string; args?: string[]; environment?: string; cwd?: string; timeoutMs?: number },
) {
  const project = ctx.store.getProject(params.project);
  if (!project) throw new RpcError("not_found", `no project "${params.project}" — register with: bf project add`);
  const environment = params.environment ?? "development";
  const entries = ctx.store.listEnvEntries(params.project, "local", environment);
  if (entries.length === 0) {
    throw new RpcError("not_found", `no local env for ${params.project}/${environment} — import one with: bf import <file> --project ${params.project}`);
  }

  // Hard rule, not policy: prod-tagged secrets never enter a locally spawned process.
  const injected: Record<string, string> = {};
  const refused: string[] = [];
  for (const e of entries) {
    const meta = ctx.store.secretMeta(e.secretName);
    if (meta?.tags.includes("prod")) {
      refused.push(e.key);
      continue;
    }
    injected[e.key] = ctx.store.getSecretValue(e.secretName);
  }

  await ctx.gate(
    caller,
    { op: "env_run", project: params.project, environment },
    `Run with ${Object.keys(injected).length} env vars from ${params.project}/${environment} (Tier 2):\n\n${params.cmd} ${(params.args ?? []).join(" ")}`,
  );

  const binPath = resolveOnPath(params.cmd);
  const env = { ...baseEnv(), ...injected };
  const cwd = params.cwd ?? project.paths[0];
  const timeoutMs = Math.min(params.timeoutMs ?? DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS);
  const res = await runPinned(binPath, params.args ?? [], env, cwd, timeoutMs);
  return {
    exitCode: res.exitCode,
    stdout: ctx.redactor.scrub(res.stdout),
    stderr: ctx.redactor.scrub(res.stderr),
    truncated: res.truncated,
    timedOut: res.timedOut,
    refusedProdKeys: refused,
  };
}

function resolveOnPath(cmd: string): string {
  if (cmd.includes("/")) {
    if (!existsSync(cmd)) throw new RpcError("not_found", `command not found: ${cmd}`);
    return cmd;
  }
  for (const dir of (baseEnv().PATH ?? "").split(":")) {
    const p = `${dir}/${cmd}`;
    if (existsSync(p)) return p;
  }
  throw new RpcError("not_found", `command not found on PATH: ${cmd}`);
}
