import net from "node:net";
import { StringDecoder } from "node:string_decoder";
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

/**
 * Reassembles newline-delimited JSON from arbitrarily chunked socket reads.
 * Both ends of the connection frame messages the same way, so they share this.
 *
 * Decoding goes through a StringDecoder rather than chunk.toString(): a socket
 * read can split a multi-byte UTF-8 character, and toString() would turn each
 * half into a replacement character. Redaction markers («») and any non-ASCII
 * in CLI output or query results are multi-byte, so this is a live concern on
 * large payloads, not a theoretical one.
 */
export class LineReader {
  private buf = "";
  private decoder = new StringDecoder("utf8");

  constructor(private onLine: (line: string) => void) {}

  push(chunk: string | Buffer) {
    this.buf += typeof chunk === "string" ? chunk : this.decoder.write(chunk);
    let idx: number;
    while ((idx = this.buf.indexOf("\n")) >= 0) {
      const line = this.buf.slice(0, idx);
      this.buf = this.buf.slice(idx + 1);
      if (line.trim()) this.onLine(line);
    }
  }
}

/** Client used by the MCP server and bf CLI. */
export class RpcClient {
  private sock: net.Socket | null = null;
  private nextId = 1;
  private pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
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
        const reader = new LineReader((line) => this.onLine(line));
        sock.on("data", (chunk) => reader.push(chunk));
        sock.on("close", () => this.failAll(new Error("daemon connection closed")));
        resolve();
      });
      sock.once("error", (err) => reject(err));
    });
  }

  private onLine(line: string) {
    let msg: RpcResponse;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    const p = this.pending.get(msg.id);
    if (!p) return;
    this.pending.delete(msg.id);
    if (msg.ok) p.resolve(msg.result);
    else p.reject(new RpcError(msg.error.code, msg.error.message));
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
