import { spawn } from "node:child_process";
import { join } from "node:path";
import { openSync } from "node:fs";
import { RpcClient } from "./rpc";
import { paths, ensureHome } from "./paths";

/** Connect to the daemon, starting it first if it is not running. */
export async function connectOrStart(caller: string): Promise<RpcClient> {
  const client = new RpcClient(caller);
  try {
    await client.connect();
    return client;
  } catch {}
  ensureHome();
  const daemonEntry = join(import.meta.dir, "..", "daemon", "index.ts");
  const log = openSync(paths.daemonLog(), "a");
  const child = spawn(process.execPath, ["run", daemonEntry], {
    detached: true,
    stdio: ["ignore", log, log],
    env: { ...process.env },
  });
  child.unref();
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 150));
    try {
      await client.connect();
      return client;
    } catch {}
  }
  throw new Error(`could not start blindfoldd — check ${paths.daemonLog()}`);
}
