import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import type { RpcClient } from "../shared/rpc";
import { RpcError } from "../shared/rpc";
import { connectOrStart } from "../shared/launch";

/**
 * blindfold-mcp — thin stdio MCP server. Zero secret handling: every tool is
 * a pass-through to the daemon socket, so the code that talks to the agent
 * stays trivial to audit. Auto-starts the daemon on first use.
 */

let client: RpcClient;

type ToolResult = { content: { type: "text"; text: string }[]; isError?: boolean };

async function call(method: string, params: Record<string, unknown>): Promise<ToolResult> {
  try {
    const result = await client.call(method, params);
    return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
  } catch (e) {
    const msg = e instanceof RpcError ? `[${e.code}] ${e.message}` : String(e);
    return { content: [{ type: "text", text: msg }], isError: true };
  }
}

const server = new McpServer({ name: "blindfold", version: "0.1.0" });

/**
 * Registration helper. registerTool's generic over the literal zod shape sends
 * tsc into unbounded instantiation across 20 tools; registering through an
 * explicit function type keeps the compiler out of it. Runtime-identical —
 * the SDK still validates against the schema.
 */
type RegisterFn = (
  name: string,
  cfg: { description: string; inputSchema: z.ZodRawShape },
  cb: (args: Record<string, unknown>) => Promise<ToolResult>,
) => void;

function tool(name: string, description: string, schema: z.ZodRawShape, method?: string) {
  (server.registerTool.bind(server) as unknown as RegisterFn)(
    name,
    { description, inputSchema: schema },
    (args) => call(method ?? name, args ?? {}),
  );
}

// ---- secrets ----

tool(
  "secrets_list",
  "List the names, kinds, and tags of all secrets in the Blindfold vault. Values are never returned by any tool — reference secrets by name.",
  {},
);

tool(
  "secrets_request",
  "Ask the user to provide a secret that does not exist yet (e.g. a new API key you need mid-task). A native dialog opens on their machine; they paste the value directly into the vault. You only learn that it now exists.",
  {
    name: z.string().describe("Secret name, convention kind:scope e.g. api_key:resend"),
    why: z.string().describe("One sentence shown to the user explaining why you need it"),
    tags: z.array(z.string()).optional().describe('Tags, e.g. ["prod"] or ["dev"]'),
  },
);

tool(
  "secrets_generate",
  "Generate a cryptographically random secret directly into the vault (JWT signing keys, webhook secrets). No one — including you — ever sees the value.",
  {
    name: z.string(),
    length: z.number().int().min(16).max(256).optional().describe("Default 32"),
    format: z.enum(["hex", "base64", "base64url"]).optional(),
    tags: z.array(z.string()).optional(),
  },
);

// ---- db ----

tool("db_list", "List registered database aliases with engine, mode (ro/rw), and tags.", {});

tool("db_schema", "Introspect a database: all tables, or columns+indexes of one table.", {
  alias: z.string(),
  table: z.string().optional(),
});

tool(
  "db_query",
  "Run SQL against a registered alias. The connection string stays in the daemon. Read-only aliases enforce read-only at the session level. Results are capped per alias and scrubbed of vault values. Use $1,$2 placeholders with params.",
  {
    alias: z.string(),
    sql: z.string(),
    params: z.array(z.union([z.string(), z.number(), z.boolean(), z.null()])).optional(),
  },
);

tool("db_explain", "EXPLAIN a statement (ANALYZE allowed on rw aliases only).", {
  alias: z.string(),
  sql: z.string(),
  analyze: z.boolean().optional(),
});

// ---- env management ----

const envTarget: z.ZodRawShape = {
  project: z.string(),
  provider: z.enum(["vercel", "railway"]),
  environment: z.string().describe('"production" | "preview" | "preview:<branch>" | "development"'),
};

tool(
  "env_list",
  "List the locally tracked env vars for (project, provider, environment): key names and value fingerprints only.",
  { ...envTarget },
);

tool(
  "env_pull",
  "Import the platform's current env vars for an environment into the vault (values go platform→vault directly). Reports imported key names.",
  { ...envTarget },
);

tool(
  "env_set",
  'Stage an env var locally (nothing hits the platform until env_push). ref: "secret:<name>" to bind an existing secret, "generate[:len]" for a fresh random value, or "value:<literal>" for a non-secret literal you already know.',
  { ...envTarget, key: z.string(), ref: z.string() },
);

tool(
  "env_rm",
  "Remove a key from the local env set (remote untouched; env_push only deletes remotely with deleteRemote=true).",
  { ...envTarget, key: z.string() },
);

tool(
  "env_diff",
  "Diff local env set vs the platform: toAdd, toUpdate, remoteOnly, drifted (remote changed since last pull — never auto-resolved), unchanged.",
  { ...envTarget },
);

tool(
  "env_push",
  "Apply staged env changes to the platform. Drifted keys are skipped, never clobbered. Pushes to production require user approval by default.",
  { ...envTarget, deleteRemote: z.boolean().optional().describe("Also delete remote-only keys (default false)") },
);

// ---- tier 2 ----

tool(
  "cli_run",
  "Run a registered provider CLI (vercel/railway/modal/supabase/…) with its token injected by the daemon. Args are an array — there is no shell. Output is scrubbed of all vault values. Gated by policy; may pop an approval dialog for the user (never simulate their answer). Prefer typed env_* / db_* tools when they cover the operation.",
  {
    tool: z.string().describe("Registered CLI name, see cli_list"),
    args: z.array(z.string()),
    cwd: z.string().optional(),
    timeoutMs: z.number().int().max(600_000).optional(),
  },
);

tool("cli_list", "List registered CLIs, their pinned binaries, and which env vars get injected (names only).", {});

tool(
  "env_run",
  "Run a local command (dev server, build, test) with a project's imported env injected (provider 'local', e.g. from bf import). prod-tagged secrets are never injected here, unconditionally. Output is scrubbed.",
  {
    project: z.string(),
    cmd: z.string(),
    args: z.array(z.string()).optional(),
    environment: z.string().optional().describe("Default: development"),
    cwd: z.string().optional(),
    timeoutMs: z.number().int().max(600_000).optional(),
  },
);

// ---- meta ----

tool("project_list", "List registered projects and their provider bindings.", {});

tool(
  "audit_tail",
  "Recent audit entries (operations, secret names, decisions — never values). Useful to explain why something was denied.",
  { n: z.number().int().max(500).optional(), op: z.string().optional() },
);

tool(
  "policy_explain",
  "Dry-run the policy for an operation: would it be allowed, need approval, or be denied — and which rule decides. Call before a cli_run/env_push you are unsure about to avoid surprising the user with dialogs.",
  {
    op: z.string(),
    tool: z.string().optional(),
    project: z.string().optional(),
    provider: z.string().optional(),
    environment: z.string().optional(),
    alias: z.string().optional(),
    subcommand: z.string().optional(),
  },
);

async function main() {
  client = await connectOrStart("mcp");
  await server.connect(new StdioServerTransport());
}

main().catch((e) => {
  console.error(String(e));
  process.exit(1);
});
