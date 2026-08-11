import postgres from "postgres";
import type { DaemonCtx } from "../ctx";
import { RpcError } from "../../shared/rpc";
import { isMultiStatement } from "../sqlscan";

/**
 * DB proxy. One cached connection per alias.
 *
 * Read-only enforcement is the server's job, not a SQL classifier's: every
 * query on a "ro" alias runs inside an explicit READ ONLY transaction, which
 * Postgres refuses to escalate no matter what the submitted SQL sets. The one
 * way out is submitting several statements in one string (an embedded COMMIT
 * closes our transaction and the rest runs outside it), so multi-statement
 * input is refused for ro aliases — a structural check, not a read/write
 * judgement. Strongest of all is a read-only DB role, which `bf db add`
 * prints the SQL for.
 */

type Sql = ReturnType<typeof postgres>;
const pools = new Map<string, Sql>();

function connFor(ctx: DaemonCtx, aliasName: string): { sql: Sql; alias: NonNullable<ReturnType<DaemonCtx["store"]["getDbAlias"]>> } {
  const alias = ctx.store.getDbAlias(aliasName);
  if (!alias) throw new RpcError("not_found", `no db alias "${aliasName}" — register with: bf db add`);
  let sql = pools.get(aliasName);
  if (!sql) {
    const url = ctx.store.getSecretValue(alias.secretName);
    const connection: Record<string, string> = { statement_timeout: String(alias.timeoutMs) };
    if (alias.mode === "ro") connection.default_transaction_read_only = "on";
    sql = postgres(url, { max: 1, prepare: false, connect_timeout: 15, idle_timeout: 300, connection });
    pools.set(aliasName, sql);
  }
  return { sql, alias };
}

export function dbList(ctx: DaemonCtx) {
  return ctx.store.listDbAliases().map((a) => ({
    name: a.name, engine: a.engine, mode: a.mode, tags: a.tags, rowLimit: a.rowLimit, timeoutMs: a.timeoutMs,
  }));
}

export async function dbQuery(ctx: DaemonCtx, caller: string, params: { alias: string; sql: string; params?: unknown[] }) {
  const { sql, alias } = connFor(ctx, params.alias);
  if (alias.mode === "ro" && isMultiStatement(params.sql)) {
    throw new RpcError(
      "bad_request",
      "read-only aliases accept one statement per call (a multi-statement string can close the read-only transaction) — send them as separate db_query calls",
    );
  }
  await ctx.gate(
    caller,
    { op: "db_query", alias: alias.name, alias_mode: alias.mode, alias_tag: alias.tags },
    `Run SQL on ${alias.name} (${alias.mode}${alias.tags.length ? ", " + alias.tags.join("/") : ""}):\n\n${params.sql.slice(0, 400)}`,
  );
  try {
    // For read-only aliases, run inside an explicit READ ONLY transaction. The
    // session-level default_transaction_read_only GUC is USERSET — an agent can
    // flip it off (it persists on the cached max:1 connection) and then write on
    // a supposedly "ro" alias. A transaction opened READ ONLY cannot be escalated
    // to read-write, so writes fail regardless of what the submitted SQL sets.
    const rows = (alias.mode === "ro"
      ? await (sql as unknown as { begin: (fn: (tx: Sql) => Promise<unknown>) => Promise<unknown> }).begin(async (tx) => {
          await tx.unsafe("SET TRANSACTION READ ONLY");
          return tx.unsafe(params.sql, (params.params as never[]) ?? []);
        })
      : await sql.unsafe(params.sql, (params.params as never[]) ?? [])) as unknown as Record<string, unknown>[];
    const truncated = Array.isArray(rows) && rows.length > alias.rowLimit;
    const out = Array.isArray(rows) ? rows.slice(0, alias.rowLimit) : rows;
    return ctx.redactor.scrubAny({
      rows: out,
      rowCount: Array.isArray(rows) ? rows.length : 0,
      truncated,
      note: truncated ? `showing first ${alias.rowLimit} of ${rows.length} rows` : undefined,
    });
  } catch (e) {
    throw new RpcError("db_error", ctx.redactor.scrub((e as Error).message));
  }
}

export async function dbExplain(ctx: DaemonCtx, caller: string, params: { alias: string; sql: string; analyze?: boolean }) {
  const { alias } = connFor(ctx, params.alias);
  if (params.analyze && alias.mode !== "rw") {
    throw new RpcError("denied", "EXPLAIN ANALYZE executes the statement — rw aliases only");
  }
  const prefix = params.analyze ? "EXPLAIN (ANALYZE, BUFFERS) " : "EXPLAIN ";
  return dbQuery(ctx, caller, { alias: params.alias, sql: prefix + params.sql });
}

export async function dbSchema(ctx: DaemonCtx, caller: string, params: { alias: string; table?: string }) {
  const { sql, alias } = connFor(ctx, params.alias);
  await ctx.gate(caller, { op: "db_schema", alias: alias.name, alias_mode: alias.mode, alias_tag: alias.tags }, "");
  try {
    if (params.table) {
      const cols = await sql.unsafe(
        `SELECT column_name, data_type, is_nullable, column_default
         FROM information_schema.columns
         WHERE table_name = $1 AND table_schema NOT IN ('pg_catalog','information_schema')
         ORDER BY ordinal_position`,
        [params.table] as never[],
      );
      const indexes = await sql.unsafe(
        `SELECT indexname, indexdef FROM pg_indexes WHERE tablename = $1`,
        [params.table] as never[],
      );
      return ctx.redactor.scrubAny({ table: params.table, columns: cols, indexes });
    }
    const tables = await sql.unsafe(
      `SELECT table_schema, table_name, table_type
       FROM information_schema.tables
       WHERE table_schema NOT IN ('pg_catalog','information_schema')
       ORDER BY table_schema, table_name`,
    );
    return ctx.redactor.scrubAny({ tables });
  } catch (e) {
    throw new RpcError("db_error", ctx.redactor.scrub((e as Error).message));
  }
}

export async function closeAllDb() {
  for (const sql of pools.values()) await sql.end({ timeout: 2 }).catch(() => {});
  pools.clear();
}

/** Drop a cached connection (after alias/secret change). */
export function dropDbConnection(alias: string) {
  const sql = pools.get(alias);
  if (sql) {
    void sql.end({ timeout: 2 }).catch(() => {});
    pools.delete(alias);
  }
}
