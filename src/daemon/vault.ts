import { randomBytes, createCipheriv, createDecipheriv, createHash } from "node:crypto";
import { spawnSync } from "node:child_process";

/**
 * Master key handling. The 32-byte key is generated once and wrapped by the
 * macOS Keychain (service "blindfold", account "master"). Tests and Linux/CI
 * bypass the Keychain by providing BLINDFOLD_MASTER_KEY (64 hex chars).
 *
 * Known limit, in-scope-honest: `security add-generic-password -w <hex>` puts
 * the key in argv for the lifetime of that one process. Same-user processes
 * that could read it are already outside the threat model (they could read
 * daemon memory anyway).
 */

const SERVICE = "blindfold";
const ACCOUNT = "master";

export function loadOrCreateMasterKey(): Buffer {
  const env = process.env.BLINDFOLD_MASTER_KEY;
  if (env) {
    const key = Buffer.from(env, "hex");
    if (key.length !== 32) throw new Error("BLINDFOLD_MASTER_KEY must be 64 hex chars");
    return key;
  }
  const found = spawnSync("/usr/bin/security", [
    "find-generic-password", "-s", SERVICE, "-a", ACCOUNT, "-w",
  ], { encoding: "utf8" });
  if (found.status === 0) {
    const key = Buffer.from(found.stdout.trim(), "hex");
    if (key.length === 32) return key;
    throw new Error("keychain item exists but is not a valid 32-byte key");
  }
  const key = randomBytes(32);
  const added = spawnSync("/usr/bin/security", [
    "add-generic-password", "-U", "-s", SERVICE, "-a", ACCOUNT,
    "-l", "Blindfold master key", "-w", key.toString("hex"),
  ], { encoding: "utf8" });
  if (added.status !== 0) {
    throw new Error(`could not store master key in Keychain: ${added.stderr}`);
  }
  return key;
}

/** AES-256-GCM. Blob layout: nonce(12) | tag(16) | ciphertext, base64. */
export function encryptValue(key: Buffer, plaintext: string): string {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([nonce, tag, ct]).toString("base64");
}

export function decryptValue(key: Buffer, blob: string): string {
  const raw = Buffer.from(blob, "base64");
  const nonce = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const ct = raw.subarray(28);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

/** Salted fingerprint for change detection — never reversible to the value. */
export function fingerprint(salt: string, value: string): string {
  return createHash("sha256").update(salt).update("\0").update(value).digest("hex").slice(0, 8);
}
