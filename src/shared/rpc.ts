import net from "node:net";
import { paths } from "./paths";

/** Newline-delimited JSON over a 0600 unix socket. */

export interface RpcRequest {
  id: number;
  method: string;
  params: Record<string, unknown>;
  caller: string;
  /** management capability token; present only for admin/mutating methods */
  token?: string;
}

export type RpcResponse =
  | { id: number; ok: true; result: unknown }
  | { id: number; ok: false; error: { code: string; message: string } };

export class RpcError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

/** Client used by the MCP server and bf CLI. */
export class RpcClient {
  private sock: net.Socket | null = null;
  private nextId = 1;
  private pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  private buf = "";
  private token: string | undefined;

  constructor(private caller: string, token?: string) {
    this.token = token;
  }

  /** Attach the management token (read after the daemon has created it). */
  setToken(token: string | undefined) {
    this.token = token;
  }

  connect(): Promise<void> {
    return new Promise((resolve, reject) => {
      const sock = net.createConnection(paths.socket());
      sock.once("connect", () => {
        this.sock = sock;
        sock.on("data", (chunk) => this.onData(chunk.toString("utf8")));
        sock.on("close", () => this.failAll(new Error("daemon connection closed")));
        resolve();
      });
      sock.once("error", (err) => reject(err));
    });
  }

  private onData(text: string) {
    this.buf += text;
    let idx: number;
    while ((idx = this.buf.indexOf("\n")) >= 0) {
      const line = this.buf.slice(0, idx);
      this.buf = this.buf.slice(idx + 1);
      if (!line.trim()) continue;
      let msg: RpcResponse;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      const p = this.pending.get(msg.id);
      if (!p) continue;
      this.pending.delete(msg.id);
      if (msg.ok) p.resolve(msg.result);
      else p.reject(new RpcError(msg.error.code, msg.error.message));
    }
  }

  private failAll(err: Error) {
    for (const p of this.pending.values()) p.reject(err);
    this.pending.clear();
  }

  call<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    if (!this.sock) return Promise.reject(new Error("not connected"));
    const id = this.nextId++;
    const req: RpcRequest = { id, method, params, caller: this.caller, token: this.token };
    this.sock.write(JSON.stringify(req) + "\n");
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
    });
  }

  close() {
    this.sock?.end();
    this.sock = null;
  }
}
