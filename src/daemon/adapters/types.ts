/** A remote env var as seen on the platform. Values stay inside the daemon. */
export interface RemoteEnv {
  key: string;
  /** null when the platform would not decrypt for us */
  value: string | null;
  remoteId: string;
}

export interface EnvAdapter {
  /** provider name, e.g. "vercel" */
  provider: string;
  list(cfg: Record<string, string>, token: string, environment: string): Promise<RemoteEnv[]>;
  upsert(cfg: Record<string, string>, token: string, environment: string, key: string, value: string): Promise<void>;
  remove(cfg: Record<string, string>, token: string, environment: string, key: string, remoteId: string | null): Promise<void>;
}

/** "production" | "preview" | "preview:<branch>" | "development" */
export function splitEnvironment(environment: string): { target: string; gitBranch: string | null } {
  if (environment.startsWith("preview:")) return { target: "preview", gitBranch: environment.slice("preview:".length) };
  return { target: environment, gitBranch: null };
}
