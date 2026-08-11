import { spawn } from "node:child_process";

/**
 * Spawn a process, collect stdout/stderr with a size cap, and kill it on
 * timeout. Never goes through a shell: the caller passes an args array, so
 * nothing in a secret value or an agent-supplied argument can be interpreted
 * as shell syntax.
 */

export interface RunResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
  timedOut: boolean;
}

export interface RunOptions {
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  timeoutMs: number;
  /** stop accumulating output past this many characters per stream */
  outputCap?: number;
}

export function runCollect(binPath: string, opts: RunOptions): Promise<RunResult> {
  const cap = opts.outputCap ?? 200_000;
  return new Promise((resolve, reject) => {
    const child = spawn(binPath, opts.args ?? [], {
      env: opts.env,
      cwd: opts.cwd,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let truncated = false;
    let timedOut = false;
    const append = (cur: string, d: Buffer) => {
      if (cur.length >= cap) {
        truncated = true;
        return cur;
      }
      return cur + d.toString("utf8");
    };
    child.stdout.on("data", (d) => (stdout = append(stdout, d)));
    child.stderr.on("data", (d) => (stderr = append(stderr, d)));
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, opts.timeoutMs);
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on("close", (exitCode) => {
      clearTimeout(timer);
      resolve({ exitCode, stdout, stderr, truncated, timedOut });
    });
  });
}
