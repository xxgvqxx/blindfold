import { describe, expect, test, beforeEach, afterEach } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { Store } from "../src/daemon/store";

let home: string;
let store: Store;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "bf-store-"));
  process.env.BLINDFOLD_HOME = home;
  store = new Store(randomBytes(32));
});

afterEach(() => {
  store.close();
  delete process.env.BLINDFOLD_HOME;
  rmSync(home, { recursive: true, force: true });
});

describe("store", () => {
  test("secret roundtrip with metadata", () => {
    store.setSecret("api_key:x", "value-123456", "api_key", ["dev"]);
    expect(store.getSecretValue("api_key:x")).toBe("value-123456");
    const meta = store.secretMeta("api_key:x")!;
    expect(meta.kind).toBe("api_key");
    expect(meta.tags).toEqual(["dev"]);
    expect(meta.rotated).toBeNull();
  });

  test("re-set marks rotated", () => {
    store.setSecret("s", "first-value", "generic", []);
    store.setSecret("s", "second-value", "generic", []);
    expect(store.getSecretValue("s")).toBe("second-value");
    expect(store.secretMeta("s")!.rotated).not.toBeNull();
  });

  test("short values refused unless plain", () => {
    expect(() => store.setSecret("t", "abc", "generic", [])).toThrow();
    store.setSecret("t", "abc", "generic", ["plain"]);
    expect(store.getSecretValue("t")).toBe("abc");
  });

  test("plain values excluded from redaction feed", () => {
    store.setSecret("real", "secret-value-1", "generic", []);
    store.setSecret("flag", "true-flag-value", "generic", ["plain"]);
    const names = store.allValuesForRedaction().map((v) => v.name);
    expect(names).toContain("real");
    expect(names).not.toContain("flag");
  });

  test("db alias + env entries", () => {
    store.setSecret("db_url:d", "postgres://u:longpass@h/db", "db_url", []);
    store.addDbAlias({ name: "d", engine: "postgres", secretName: "db_url:d", mode: "ro", tags: ["dev"], rowLimit: 100, timeoutMs: 5000 });
    expect(store.getDbAlias("d")!.mode).toBe("ro");

    store.setSecret("local:p:development:KEY", "some-value-1", "generic", []);
    store.setEnvEntry({ project: "p", provider: "local", environment: "development", key: "KEY", secretName: "local:p:development:KEY", remoteFingerprint: null });
    const entries = store.listEnvEntries("p", "local", "development");
    expect(entries).toHaveLength(1);
    expect(entries[0]!.key).toBe("KEY");
  });

  test("deleting a secret cascades env entries", () => {
    store.setSecret("local:p:development:K", "some-value-2", "generic", []);
    store.setEnvEntry({ project: "p", provider: "local", environment: "development", key: "K", secretName: "local:p:development:K", remoteFingerprint: null });
    store.rmSecret("local:p:development:K");
    expect(store.listEnvEntries("p", "local", "development")).toHaveLength(0);
  });
});
