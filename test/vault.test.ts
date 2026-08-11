import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { encryptValue, decryptValue, fingerprint } from "../src/daemon/vault";

describe("vault crypto", () => {
  const key = randomBytes(32);

  test("roundtrip", () => {
    const blob = encryptValue(key, "postgres://u:p@h/db");
    expect(blob).not.toContain("postgres");
    expect(decryptValue(key, blob)).toBe("postgres://u:p@h/db");
  });

  test("unique nonces — same plaintext, different blobs", () => {
    expect(encryptValue(key, "same")).not.toBe(encryptValue(key, "same"));
  });

  test("tamper detection", () => {
    const blob = encryptValue(key, "value123");
    const raw = Buffer.from(blob, "base64");
    raw[raw.length - 1] = raw[raw.length - 1]! ^ 0xff;
    expect(() => decryptValue(key, raw.toString("base64"))).toThrow();
  });

  test("wrong key fails", () => {
    const blob = encryptValue(key, "value123");
    expect(() => decryptValue(randomBytes(32), blob)).toThrow();
  });

  test("fingerprint is salted and stable", () => {
    expect(fingerprint("salt1", "v")).toBe(fingerprint("salt1", "v"));
    expect(fingerprint("salt1", "v")).not.toBe(fingerprint("salt2", "v"));
    expect(fingerprint("salt1", "v")).toHaveLength(8);
  });
});
