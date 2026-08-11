import type { EnvAdapter, RemoteEnv } from "./types";

/**
 * Railway GraphQL adapter (best-effort; flagged untested against live API in
 * the README). cfg keys: projectId, serviceId (optional for shared vars), and
 * one "env:<name>" -> environmentId entry per environment, e.g.
 * env:production = "uuid".
 */

const API = "https://backboard.railway.app/graphql/v2";

async function gql(token: string, query: string, variables: Record<string, unknown>): Promise<Record<string, unknown>> {
  const res = await fetch(API, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables }),
  });
  const body = (await res.json().catch(() => ({}))) as { data?: Record<string, unknown>; errors?: { message: string }[] };
  if (!res.ok || body.errors?.length) {
    throw new Error(`railway api: ${body.errors?.map((e) => e.message).join("; ") ?? res.statusText}`);
  }
  return body.data ?? {};
}

function environmentId(cfg: Record<string, string>, environment: string): string {
  const id = cfg[`env:${environment}`];
  if (!id) throw new Error(`railway: no environmentId configured for "${environment}" (bf project set-provider ... env:${environment}=<uuid>)`);
  return id;
}

export const railwayAdapter: EnvAdapter = {
  provider: "railway",

  async list(cfg, token, environment): Promise<RemoteEnv[]> {
    const data = await gql(
      token,
      `query vars($projectId: String!, $environmentId: String!, $serviceId: String) {
        variables(projectId: $projectId, environmentId: $environmentId, serviceId: $serviceId)
      }`,
      { projectId: cfg.projectId, environmentId: environmentId(cfg, environment), serviceId: cfg.serviceId ?? null },
    );
    const vars = (data.variables ?? {}) as Record<string, string>;
    return Object.entries(vars).map(([key, value]) => ({ key, value, remoteId: key }));
  },

  async upsert(cfg, token, environment, key, value): Promise<void> {
    await gql(
      token,
      `mutation upsert($input: VariableUpsertInput!) { variableUpsert(input: $input) }`,
      {
        input: {
          projectId: cfg.projectId,
          environmentId: environmentId(cfg, environment),
          serviceId: cfg.serviceId ?? undefined,
          name: key,
          value,
        },
      },
    );
  },

  async remove(cfg, token, environment, key): Promise<void> {
    await gql(
      token,
      `mutation del($input: VariableDeleteInput!) { variableDelete(input: $input) }`,
      {
        input: {
          projectId: cfg.projectId,
          environmentId: environmentId(cfg, environment),
          serviceId: cfg.serviceId ?? undefined,
          name: key,
        },
      },
    );
  },
};
