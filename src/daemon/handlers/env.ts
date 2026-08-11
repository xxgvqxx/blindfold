import type { DaemonCtx } from "../ctx";
import { RpcError } from "../../shared/rpc";
import { fingerprint } from "../vault";
import { vercelAdapter } from "../adapters/vercel";
import { railwayAdapter } from "../adapters/railway";
import type { EnvAdapter } from "../adapters/types";

const adapters: Record<string, EnvAdapter> = {
  vercel: vercelAdapter,
  railway: railwayAdapter,
};

function resolve(ctx: DaemonCtx, projectName: string, provider: string) {
  const project = ctx.store.getProject(projectName);
  if (!project) throw new RpcError("not_found", `no project "${projectName}" — register with: bf project add`);
  const adapter = adapters[provider];
  if (!adapter) throw new RpcError("bad_request", `unknown provider "${provider}" (have: ${Object.keys(adapters).join(", ")}; "local" env sets are managed via bf import)`);
  const cfg = project.providers[provider];
  if (!cfg) throw new RpcError("not_found", `project "${projectName}" has no ${provider} config — bf project set-provider`);
  const tokenSecret = cfg.tokenSecret ?? `provider:${provider}`;
  if (!ctx.store.hasSecret(tokenSecret)) {
    throw new RpcError("not_found", `missing token secret "${tokenSecret}" — add it with: bf add ${tokenSecret}`);
  }
  const token = ctx.store.getSecretValue(tokenSecret);
  return { project, adapter, cfg, token };
}

function pulledSecretName(provider: string, project: string, environment: string, key: string): string {
  return `${provider}:${project}:${environment}:${key}`;
}

export function envList(ctx: DaemonCtx, params: { project: string; provider: string; environment: string }) {
  const entries = ctx.store.listEnvEntries(params.project, params.provider, params.environment);
  return entries.map((e) => {
    let fp: string | null = null;
    try {
      fp = fingerprint(ctx.store.fpSalt, ctx.store.getSecretValue(e.secretName));
    } catch {}
    return { key: e.key, secretName: e.secretName, fingerprint: fp, lastSyncedFingerprint: e.remoteFingerprint };
  });
}

export async function envSet(
  ctx: DaemonCtx,
  caller: string,
  params: { project: string; provider: string; environment: string; key: string; ref: string },
) {
  await ctx.gate(caller, { op: "env_set", project: params.project, provider: params.provider, environment: params.environment }, "");
  let secretName: string;
  if (params.ref.startsWith("secret:")) {
    secretName = params.ref.slice("secret:".length);
    if (!ctx.store.hasSecret(secretName)) throw new RpcError("not_found", `no such secret: ${secretName}`);
  } else if (params.ref === "generate" || params.ref.startsWith("generate:")) {
    const len = params.ref.includes(":") ? parseInt(params.ref.split(":")[1] ?? "32", 10) : 32;
    secretName = pulledSecretName(params.provider, params.project, params.environment, params.key);
    const bytes = new Uint8Array(len);
    crypto.getRandomValues(bytes);
    const value = Buffer.from(bytes).toString("base64url").slice(0, len);
    ctx.store.setSecret(secretName, value, "generic", [params.provider, "generated"]);
    ctx.refreshRedactor();
  } else if (params.ref.startsWith("value:")) {
    // Plain literal the agent already knows (feature flags, hostnames).
    // Tagged "plain": excluded from redaction, exempt from min-length.
    secretName = pulledSecretName(params.provider, params.project, params.environment, params.key);
    ctx.store.setSecret(secretName, params.ref.slice("value:".length), "generic", ["plain", params.provider]);
  } else {
    throw new RpcError("bad_request", 'ref must be "secret:<name>", "generate[:len]", or "value:<literal>"');
  }
  ctx.store.setEnvEntry({
    project: params.project, provider: params.provider, environment: params.environment,
    key: params.key, secretName, remoteFingerprint: null,
  });
  return { staged: true, key: params.key, note: "local only — apply with env_push" };
}

export async function envRm(
  ctx: DaemonCtx,
  caller: string,
  params: { project: string; provider: string; environment: string; key: string },
) {
  await ctx.gate(caller, { op: "env_rm", project: params.project, provider: params.provider, environment: params.environment }, "");
  ctx.store.rmEnvEntry(params.project, params.provider, params.environment, params.key);
  return { staged: true, note: "removed locally — remote key untouched (env_push never deletes remotely unless deleteRemote is set)" };
}

export async function envPull(
  ctx: DaemonCtx,
  caller: string,
  params: { project: string; provider: string; environment: string },
) {
  await ctx.gate(caller, { op: "env_pull", project: params.project, provider: params.provider, environment: params.environment }, "");
  const { adapter, cfg, token } = resolve(ctx, params.project, params.provider);
  const remote = await adapter.list(cfg, token, params.environment);
  const imported: string[] = [];
  const undecryptable: string[] = [];
  const prodTag = params.environment === "production" ? ["prod"] : ["dev"];
  for (const r of remote) {
    if (r.value === null) {
      undecryptable.push(r.key);
      continue;
    }
    const name = pulledSecretName(params.provider, params.project, params.environment, r.key);
    ctx.store.setSecret(name, r.value, "api_key", [params.provider, "pulled", ...prodTag]);
    ctx.store.setEnvEntry({
      project: params.project, provider: params.provider, environment: params.environment,
      key: r.key, secretName: name, remoteFingerprint: fingerprint(ctx.store.fpSalt, r.value),
    });
    imported.push(r.key);
  }
  ctx.refreshRedactor();
  return { imported, undecryptable, count: imported.length };
}

export interface EnvDiff {
  toAdd: string[];
  toUpdate: string[];
  remoteOnly: string[];
  drifted: string[];
  unchanged: string[];
}

async function computeDiff(
  ctx: DaemonCtx,
  params: { project: string; provider: string; environment: string },
): Promise<{ diff: EnvDiff; remoteIds: Map<string, string> }> {
  const { adapter, cfg, token } = resolve(ctx, params.project, params.provider);
  const remote = await adapter.list(cfg, token, params.environment);
  const local = ctx.store.listEnvEntries(params.project, params.provider, params.environment);
  const remoteByKey = new Map(remote.map((r) => [r.key, r]));
  const remoteIds = new Map(remote.map((r) => [r.key, r.remoteId]));
  const diff: EnvDiff = { toAdd: [], toUpdate: [], remoteOnly: [], drifted: [], unchanged: [] };

  for (const e of local) {
    const r = remoteByKey.get(e.key);
    const localFp = fingerprint(ctx.store.fpSalt, ctx.store.getSecretValue(e.secretName));
    if (!r) {
      diff.toAdd.push(e.key);
      continue;
    }
    if (r.value === null) {
      // Remote value exists but the platform won't decrypt it for us (e.g. a
      // Vercel "sensitive" var). We cannot tell whether it drifted, so never
      // auto-clobber it — treat as drifted and skip on push.
      diff.drifted.push(e.key);
      continue;
    }
    const remoteFp = fingerprint(ctx.store.fpSalt, r.value);
    if (e.remoteFingerprint !== null && remoteFp !== e.remoteFingerprint) {
      // Remote moved since our last sync — someone else edited it.
      diff.drifted.push(e.key);
      continue;
    }
    if (remoteFp !== localFp) diff.toUpdate.push(e.key);
    else diff.unchanged.push(e.key);
  }
  const localKeys = new Set(local.map((e) => e.key));
  for (const r of remote) if (!localKeys.has(r.key)) diff.remoteOnly.push(r.key);
  return { diff, remoteIds };
}

export async function envDiff(ctx: DaemonCtx, params: { project: string; provider: string; environment: string }) {
  const { diff } = await computeDiff(ctx, params);
  return diff;
}

export async function envPush(
  ctx: DaemonCtx,
  caller: string,
  params: { project: string; provider: string; environment: string; deleteRemote?: boolean },
) {
  await ctx.gate(
    caller,
    { op: "env_push", project: params.project, provider: params.provider, environment: params.environment },
    `Push env changes to ${params.provider} ${params.project} [${params.environment}]`,
  );
  const { adapter, cfg, token } = resolve(ctx, params.project, params.provider);
  const { diff, remoteIds } = await computeDiff(ctx, params);
  const pushed: string[] = [];
  for (const key of [...diff.toAdd, ...diff.toUpdate]) {
    const entry = ctx.store.listEnvEntries(params.project, params.provider, params.environment).find((e) => e.key === key)!;
    const value = ctx.store.getSecretValue(entry.secretName);
    await adapter.upsert(cfg, token, params.environment, key, value);
    ctx.store.setEnvEntry({ ...entry, remoteFingerprint: fingerprint(ctx.store.fpSalt, value) });
    pushed.push(key);
  }
  const deleted: string[] = [];
  if (params.deleteRemote) {
    for (const key of diff.remoteOnly) {
      await adapter.remove(cfg, token, params.environment, key, remoteIds.get(key) ?? null);
      deleted.push(key);
    }
  }
  return {
    pushed, deleted,
    skippedDrifted: diff.drifted,
    note: diff.drifted.length
      ? "drifted keys were NOT pushed — someone changed them remotely since the last pull; env_pull to take remote, or env_set again to insist"
      : undefined,
  };
}
