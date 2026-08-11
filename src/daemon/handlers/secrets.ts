import { randomBytes } from "node:crypto";
import type { DaemonCtx } from "../ctx";
import { RpcError } from "../../shared/rpc";
import { askSecretValue } from "../approval";
import { auditWrite } from "../audit";
import type { SecretKind } from "../../shared/types";

export function secretsList(ctx: DaemonCtx) {
  return ctx.store.listSecrets().map((s) => ({
    name: s.name, kind: s.kind, tags: s.tags, created: s.created, rotated: s.rotated,
  }));
}

export function secretsMeta(ctx: DaemonCtx, params: { name: string }) {
  const meta = ctx.store.secretMeta(params.name);
  if (!meta) throw new RpcError("not_found", `no such secret: ${params.name}`);
  return meta;
}

export async function secretsGenerate(
  ctx: DaemonCtx,
  caller: string,
  params: { name: string; length?: number; format?: "hex" | "base64" | "base64url"; kind?: SecretKind; tags?: string[] },
) {
  await ctx.gate(caller, { op: "secrets_generate" }, "");
  if (ctx.store.hasSecret(params.name)) {
    throw new RpcError("conflict", `secret "${params.name}" already exists (rotation is a human action: bf add ${params.name})`);
  }
  const length = Math.min(Math.max(params.length ?? 32, 16), 256);
  const raw = randomBytes(length);
  const value =
    params.format === "hex" ? raw.toString("hex").slice(0, length)
    : params.format === "base64" ? raw.toString("base64").slice(0, length)
    : raw.toString("base64url").slice(0, length);
  ctx.store.setSecret(params.name, value, params.kind ?? "generic", params.tags ?? ["generated"]);
  ctx.refreshRedactor();
  return { name: params.name, length, note: "generated and stored; no one has seen this value" };
}

export async function secretsRequest(ctx: DaemonCtx, caller: string, params: { name: string; why: string; kind?: SecretKind; tags?: string[] }) {
  await ctx.gate(caller, { op: "secrets_request" }, "");
  if (ctx.store.hasSecret(params.name)) return { name: params.name, existed: true };
  const value = await askSecretValue(params.name, params.why ?? "(no reason given)");
  if (value === null) {
    auditWrite({ caller, op: "secrets_request", detail: { name: params.name }, decision: "denied", status: "denied", error: "user cancelled" });
    throw new RpcError("denied", "the user declined to provide this secret");
  }
  try {
    ctx.store.setSecret(params.name, value, params.kind ?? "api_key", params.tags ?? ["requested"]);
  } catch (e) {
    throw new RpcError("bad_request", (e as Error).message);
  }
  ctx.refreshRedactor();
  auditWrite({ caller, op: "secrets_request", detail: { name: params.name }, decision: "human", status: "ok" });
  return { name: params.name, existed: false, note: "stored — the value went straight from the user to the vault" };
}
