export type SecretKind = "api_key" | "db_url" | "provider_token" | "generic";

export interface SecretMeta {
  name: string;
  kind: SecretKind;
  tags: string[];
  created: string;
  rotated: string | null;
}

export interface DbAlias {
  name: string;
  engine: "postgres";
  secretName: string;
  mode: "ro" | "rw";
  tags: string[];
  rowLimit: number;
  timeoutMs: number;
}

export interface CliReg {
  name: string;
  binPath: string;
  binSha256: string;
  /** ENV_VAR -> secret name injected when this CLI runs */
  envMap: Record<string, string>;
  /** first-arg subcommands considered read-only (auto-allowed) */
  safeSubcommands: string[];
}

export interface Project {
  name: string;
  paths: string[];
  /** provider-specific config, e.g. { vercel: { projectId, teamId, tokenSecret } } */
  providers: Record<string, Record<string, string>>;
}

export interface EnvEntry {
  project: string;
  provider: string; // "vercel" | "railway" | "local" | ...
  environment: string; // "production" | "preview" | "preview:<branch>" | "development"
  key: string;
  secretName: string;
  /** fingerprint of the remote value at last pull/push; null if never synced */
  remoteFingerprint: string | null;
}

export type PolicyAction = "allow" | "approve" | "deny";

export interface PolicyRule {
  op: string; // exact op name or "*"
  where?: Record<string, string>;
  action: PolicyAction;
  remember?: string; // e.g. "8h", "30m"
}

export interface PolicyDecision {
  action: PolicyAction;
  rule: string; // human description of which rule decided
  remembered?: boolean;
}

export interface AuditEntry {
  ts: string;
  caller: string;
  op: string;
  detail: Record<string, unknown>;
  decision: "auto" | "policy" | "human" | "remembered" | "denied";
  status: "ok" | "error" | "denied";
  error?: string;
}
