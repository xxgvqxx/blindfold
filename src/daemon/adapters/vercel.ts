import type { EnvAdapter, RemoteEnv } from "./types";
import { splitEnvironment } from "./types";

/**
 * Vercel REST adapter. cfg keys: projectId (required), teamId (optional).
 * Environment strings map to Vercel targets; "preview:<branch>" pins gitBranch.
 */

const API = "https://api.vercel.com";

async function vfetch(token: string, path: string, teamId: string | undefined, init?: RequestInit): Promise<unknown> {
  const url = new URL(API + path);
  if (teamId) url.searchParams.set("teamId", teamId);
  const res = await fetch(url, {
    ...init,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    const err = (body.error as { message?: string } | undefined)?.message ?? res.statusText;
    throw new Error(`vercel api ${res.status}: ${err}`);
  }
  return body;
}

interface VercelEnvRecord {
  id: string;
  key: string;
  value?: string;
  target: string[];
  gitBranch?: string;
  type: string;
}

async function listRaw(cfg: Record<string, string>, token: string): Promise<VercelEnvRecord[]> {
  const body = (await vfetch(token, `/v9/projects/${cfg.projectId}/env?decrypt=true`, cfg.teamId)) as { envs?: VercelEnvRecord[] };
  return body.envs ?? [];
}

function matchesEnvironment(rec: VercelEnvRecord, environment: string): boolean {
  const { target, gitBranch } = splitEnvironment(environment);
  if (!rec.target?.includes(target)) return false;
  if (gitBranch) return rec.gitBranch === gitBranch;
  // Plain "preview" means the unpinned preview var, not branch-specific ones.
  if (target === "preview") return !rec.gitBranch;
  return true;
}

export const vercelAdapter: EnvAdapter = {
  provider: "vercel",

  async list(cfg, token, environment): Promise<RemoteEnv[]> {
    const envs = await listRaw(cfg, token);
    return envs
      .filter((e) => matchesEnvironment(e, environment))
      .map((e) => ({ key: e.key, value: e.value ?? null, remoteId: e.id }));
  },

  async upsert(cfg, token, environment, key, value): Promise<void> {
    const { target, gitBranch } = splitEnvironment(environment);
    const body: Record<string, unknown> = { key, value, type: "encrypted", target: [target] };
    if (gitBranch) body.gitBranch = gitBranch;
    await vfetch(token, `/v10/projects/${cfg.projectId}/env?upsert=true`, cfg.teamId, {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  async remove(cfg, token, environment, key, remoteId): Promise<void> {
    let id = remoteId;
    if (!id) {
      const envs = await listRaw(cfg, token);
      const hit = envs.find((e) => e.key === key && matchesEnvironment(e, environment));
      if (!hit) return;
      id = hit.id;
    }
    await vfetch(token, `/v9/projects/${cfg.projectId}/env/${id}`, cfg.teamId, { method: "DELETE" });
  },
};
