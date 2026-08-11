import { Database } from "bun:sqlite";
import { randomBytes } from "node:crypto";
import { chmodSync } from "node:fs";
import { paths, ensureHome } from "../shared/paths";
import { encryptValue, decryptValue } from "./vault";
import type { SecretMeta, SecretKind, DbAlias, CliReg, Project, EnvEntry } from "../shared/types";

/**
 * Metadata is plain SQLite; secret values are AES-256-GCM blobs.
 * The daemon is the only process that opens this file.
 */
export class Store {
  private db: Database;

  constructor(private masterKey: Buffer) {
    ensureHome();
    this.db = new Database(paths.store(), { create: true });
    chmodSync(paths.store(), 0o600);
    this.migrate();
  }

  private migrate() {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS secrets (
        name TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        value_enc TEXT NOT NULL,
        tags TEXT NOT NULL DEFAULT '[]',
        created TEXT NOT NULL,
        rotated TEXT
      );
      CREATE TABLE IF NOT EXISTS db_aliases (
        name TEXT PRIMARY KEY,
        engine TEXT NOT NULL DEFAULT 'postgres',
        secret_name TEXT NOT NULL REFERENCES secrets(name),
        mode TEXT NOT NULL CHECK (mode IN ('ro','rw')),
        tags TEXT NOT NULL DEFAULT '[]',
        row_limit INTEGER NOT NULL DEFAULT 500,
        timeout_ms INTEGER NOT NULL DEFAULT 30000
      );
      CREATE TABLE IF NOT EXISTS clis (
        name TEXT PRIMARY KEY,
        bin_path TEXT NOT NULL,
        bin_sha256 TEXT NOT NULL,
        env_map TEXT NOT NULL DEFAULT '{}',
        safe_subcommands TEXT NOT NULL DEFAULT '[]'
      );
      CREATE TABLE IF NOT EXISTS projects (
        name TEXT PRIMARY KEY,
        paths TEXT NOT NULL DEFAULT '[]',
        providers TEXT NOT NULL DEFAULT '{}'
      );
      CREATE TABLE IF NOT EXISTS env_sets (
        project TEXT NOT NULL,
        provider TEXT NOT NULL,
        environment TEXT NOT NULL,
        key TEXT NOT NULL,
        secret_name TEXT NOT NULL REFERENCES secrets(name),
        remote_fingerprint TEXT,
        PRIMARY KEY (project, provider, environment, key)
      );
    `);
    if (!this.getMeta("fp_salt")) this.setMeta("fp_salt", randomBytes(16).toString("hex"));
  }

  getMeta(k: string): string | null {
    const row = this.db.query<{ v: string }, [string]>("SELECT v FROM meta WHERE k = ?").get(k);
    return row?.v ?? null;
  }
  setMeta(k: string, v: string) {
    this.db.query("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").run(k, v);
  }
  get fpSalt(): string {
    return this.getMeta("fp_salt")!;
  }

  // ---- secrets ----

  setSecret(name: string, value: string, kind: SecretKind, tags: string[]) {
    // "plain"-tagged entries are agent-known literals (flags, hostnames):
    // exempt from the length floor and excluded from redaction patterns.
    if (value.length < 6 && !tags.includes("plain")) {
      throw new Error("refusing values under 6 characters (redaction would shred output); tag it 'plain' if it is not actually secret");
    }
    const now = new Date().toISOString();
    const enc = encryptValue(this.masterKey, value);
    const existing = this.db.query("SELECT name FROM secrets WHERE name = ?").get(name);
    if (existing) {
      this.db.query("UPDATE secrets SET value_enc = ?, kind = ?, tags = ?, rotated = ? WHERE name = ?")
        .run(enc, kind, JSON.stringify(tags), now, name);
    } else {
      this.db.query("INSERT INTO secrets (name, kind, value_enc, tags, created) VALUES (?, ?, ?, ?, ?)")
        .run(name, kind, enc, JSON.stringify(tags), now);
    }
  }

  getSecretValue(name: string): string {
    const row = this.db.query<{ value_enc: string }, [string]>("SELECT value_enc FROM secrets WHERE name = ?").get(name);
    if (!row) throw new Error(`no such secret: ${name}`);
    return decryptValue(this.masterKey, row.value_enc);
  }

  hasSecret(name: string): boolean {
    return !!this.db.query("SELECT 1 FROM secrets WHERE name = ?").get(name);
  }

  secretMeta(name: string): SecretMeta | null {
    const row = this.db
      .query<{ name: string; kind: SecretKind; tags: string; created: string; rotated: string | null }, [string]>(
        "SELECT name, kind, tags, created, rotated FROM secrets WHERE name = ?")
      .get(name);
    if (!row) return null;
    return { name: row.name, kind: row.kind, tags: JSON.parse(row.tags), created: row.created, rotated: row.rotated };
  }

  listSecrets(): SecretMeta[] {
    const rows = this.db
      .query<{ name: string; kind: SecretKind; tags: string; created: string; rotated: string | null }, []>(
        "SELECT name, kind, tags, created, rotated FROM secrets ORDER BY name")
      .all();
    return rows.map((r) => ({ name: r.name, kind: r.kind, tags: JSON.parse(r.tags), created: r.created, rotated: r.rotated }));
  }

  rmSecret(name: string) {
    this.db.query("DELETE FROM env_sets WHERE secret_name = ?").run(name);
    this.db.query("DELETE FROM secrets WHERE name = ?").run(name);
  }

  /** Every decrypted value with its name — feeds the redaction engine. */
  allValuesForRedaction(): { name: string; value: string }[] {
    const rows = this.db
      .query<{ name: string; value_enc: string; tags: string }, []>("SELECT name, value_enc, tags FROM secrets")
      .all();
    return rows
      .filter((r) => !(JSON.parse(r.tags) as string[]).includes("plain"))
      .map((r) => ({ name: r.name, value: decryptValue(this.masterKey, r.value_enc) }));
  }

  // ---- db aliases ----

  addDbAlias(a: DbAlias) {
    this.db.query(
      "INSERT INTO db_aliases (name, engine, secret_name, mode, tags, row_limit, timeout_ms) VALUES (?, ?, ?, ?, ?, ?, ?) " +
      "ON CONFLICT(name) DO UPDATE SET engine=excluded.engine, secret_name=excluded.secret_name, mode=excluded.mode, tags=excluded.tags, row_limit=excluded.row_limit, timeout_ms=excluded.timeout_ms",
    ).run(a.name, a.engine, a.secretName, a.mode, JSON.stringify(a.tags), a.rowLimit, a.timeoutMs);
  }

  getDbAlias(name: string): DbAlias | null {
    const r = this.db
      .query<{ name: string; engine: "postgres"; secret_name: string; mode: "ro" | "rw"; tags: string; row_limit: number; timeout_ms: number }, [string]>(
        "SELECT * FROM db_aliases WHERE name = ?")
      .get(name);
    if (!r) return null;
    return { name: r.name, engine: r.engine, secretName: r.secret_name, mode: r.mode, tags: JSON.parse(r.tags), rowLimit: r.row_limit, timeoutMs: r.timeout_ms };
  }

  listDbAliases(): DbAlias[] {
    const rows = this.db
      .query<{ name: string; engine: "postgres"; secret_name: string; mode: "ro" | "rw"; tags: string; row_limit: number; timeout_ms: number }, []>(
        "SELECT * FROM db_aliases ORDER BY name")
      .all();
    return rows.map((r) => ({ name: r.name, engine: r.engine, secretName: r.secret_name, mode: r.mode, tags: JSON.parse(r.tags), rowLimit: r.row_limit, timeoutMs: r.timeout_ms }));
  }

  rmDbAlias(name: string) {
    this.db.query("DELETE FROM db_aliases WHERE name = ?").run(name);
  }

  // ---- CLI registrations ----

  addCli(c: CliReg) {
    this.db.query(
      "INSERT INTO clis (name, bin_path, bin_sha256, env_map, safe_subcommands) VALUES (?, ?, ?, ?, ?) " +
      "ON CONFLICT(name) DO UPDATE SET bin_path=excluded.bin_path, bin_sha256=excluded.bin_sha256, env_map=excluded.env_map, safe_subcommands=excluded.safe_subcommands",
    ).run(c.name, c.binPath, c.binSha256, JSON.stringify(c.envMap), JSON.stringify(c.safeSubcommands));
  }

  getCli(name: string): CliReg | null {
    const r = this.db
      .query<{ name: string; bin_path: string; bin_sha256: string; env_map: string; safe_subcommands: string }, [string]>(
        "SELECT * FROM clis WHERE name = ?")
      .get(name);
    if (!r) return null;
    return { name: r.name, binPath: r.bin_path, binSha256: r.bin_sha256, envMap: JSON.parse(r.env_map), safeSubcommands: JSON.parse(r.safe_subcommands) };
  }

  listClis(): CliReg[] {
    const rows = this.db
      .query<{ name: string; bin_path: string; bin_sha256: string; env_map: string; safe_subcommands: string }, []>("SELECT * FROM clis ORDER BY name")
      .all();
    return rows.map((r) => ({ name: r.name, binPath: r.bin_path, binSha256: r.bin_sha256, envMap: JSON.parse(r.env_map), safeSubcommands: JSON.parse(r.safe_subcommands) }));
  }

  // ---- projects ----

  addProject(p: Project) {
    this.db.query(
      "INSERT INTO projects (name, paths, providers) VALUES (?, ?, ?) " +
      "ON CONFLICT(name) DO UPDATE SET paths=excluded.paths, providers=excluded.providers",
    ).run(p.name, JSON.stringify(p.paths), JSON.stringify(p.providers));
  }

  getProject(name: string): Project | null {
    const r = this.db.query<{ name: string; paths: string; providers: string }, [string]>("SELECT * FROM projects WHERE name = ?").get(name);
    if (!r) return null;
    return { name: r.name, paths: JSON.parse(r.paths), providers: JSON.parse(r.providers) };
  }

  listProjects(): Project[] {
    const rows = this.db.query<{ name: string; paths: string; providers: string }, []>("SELECT * FROM projects ORDER BY name").all();
    return rows.map((r) => ({ name: r.name, paths: JSON.parse(r.paths), providers: JSON.parse(r.providers) }));
  }

  // ---- env sets ----

  setEnvEntry(e: EnvEntry) {
    this.db.query(
      "INSERT INTO env_sets (project, provider, environment, key, secret_name, remote_fingerprint) VALUES (?, ?, ?, ?, ?, ?) " +
      "ON CONFLICT(project, provider, environment, key) DO UPDATE SET secret_name=excluded.secret_name, remote_fingerprint=excluded.remote_fingerprint",
    ).run(e.project, e.provider, e.environment, e.key, e.secretName, e.remoteFingerprint);
  }

  rmEnvEntry(project: string, provider: string, environment: string, key: string) {
    this.db.query("DELETE FROM env_sets WHERE project = ? AND provider = ? AND environment = ? AND key = ?").run(project, provider, environment, key);
  }

  listEnvEntries(project: string, provider: string, environment: string): EnvEntry[] {
    const rows = this.db
      .query<{ project: string; provider: string; environment: string; key: string; secret_name: string; remote_fingerprint: string | null }, [string, string, string]>(
        "SELECT * FROM env_sets WHERE project = ? AND provider = ? AND environment = ? ORDER BY key")
      .all(project, provider, environment);
    return rows.map((r) => ({ project: r.project, provider: r.provider, environment: r.environment, key: r.key, secretName: r.secret_name, remoteFingerprint: r.remote_fingerprint }));
  }

  close() {
    this.db.close();
  }
}
