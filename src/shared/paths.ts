import { homedir } from "node:os";
import { join } from "node:path";
import { mkdirSync } from "node:fs";

/** All state lives under one directory so tests can point BLINDFOLD_HOME at a tempdir. */
export function bfHome(): string {
  return process.env.BLINDFOLD_HOME ?? join(homedir(), ".blindfold");
}

export function ensureHome(): string {
  const home = bfHome();
  mkdirSync(home, { recursive: true, mode: 0o700 });
  return home;
}

export const paths = {
  home: bfHome,
  socket: () => join(bfHome(), "blindfoldd.sock"),
  store: () => join(bfHome(), "store.db"),
  policy: () => join(bfHome(), "policy.toml"),
  audit: () => join(bfHome(), "audit.jsonl"),
  daemonLog: () => join(bfHome(), "daemon.log"),
  pid: () => join(bfHome(), "daemon.pid"),
  mgmtToken: () => join(bfHome(), "mgmt.token"),
};
