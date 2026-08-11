import { describe, expect, test, beforeEach, afterEach } from "bun:test";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Policy } from "../src/daemon/policy";
import { paths } from "../src/shared/paths";

let home: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "bf-test-"));
  process.env.BLINDFOLD_HOME = home;
});

afterEach(() => {
  delete process.env.BLINDFOLD_HOME;
  rmSync(home, { recursive: true, force: true });
});

function policyWith(toml: string): Policy {
  writeFileSync(paths.policy(), toml);
  const p = new Policy();
  p.load();
  return p;
}

describe("policy defaults (no rules)", () => {
  const p = new Policy();

  test("reads allow", () => {
    expect(p.decide({ op: "secrets_list" }).action).toBe("allow");
    expect(p.decide({ op: "db_schema" }).action).toBe("allow");
  });

  test("db_query allows by default — alias mode is the gate", () => {
    expect(p.decide({ op: "db_query", alias_mode: "ro", alias_tag: ["dev"] }).action).toBe("allow");
    expect(p.decide({ op: "db_query", alias_mode: "rw", alias_tag: ["dev"] }).action).toBe("allow");
  });

  test("prod+rw db_query needs approval by default", () => {
    expect(p.decide({ op: "db_query", alias_mode: "rw", alias_tag: ["prod"] }).action).toBe("approve");
  });

  test("prod env_push needs approval; preview does not", () => {
    expect(p.decide({ op: "env_push", environment: "production" }).action).toBe("approve");
    expect(p.decide({ op: "env_push", environment: "preview" }).action).toBe("allow");
  });

  test("tier-2 needs approval; read subcommands pass", () => {
    expect(p.decide({ op: "cli_run", tool: "vercel", subcommand_class: "write" }).action).toBe("approve");
    expect(p.decide({ op: "cli_run", tool: "vercel", subcommand_class: "read" }).action).toBe("allow");
    expect(p.decide({ op: "env_run", project: "x" }).action).toBe("approve");
  });

  test("unknown ops deny", () => {
    expect(p.decide({ op: "made_up" }).action).toBe("deny");
  });
});

describe("policy rules", () => {
  test("first match wins, tag membership matching", () => {
    const p = policyWith(`
[[rule]]
op = "db_query"
where = { alias_tag = "prod", alias_mode = "rw" }
action = "deny"

[[rule]]
op = "db_query"
action = "allow"
`);
    expect(p.decide({ op: "db_query", alias_mode: "rw", alias_tag: ["prod", "eu"] }).action).toBe("deny");
    expect(p.decide({ op: "db_query", alias_mode: "ro", alias_tag: ["prod"] }).action).toBe("allow");
  });

  test("remember grants convert approval to allow after rememberGrant()", () => {
    const p = policyWith(`
[[rule]]
op = "cli_run"
where = { tool = "vercel" }
action = "approve"
remember = "1h"
`);
    const ctx = { op: "cli_run", tool: "vercel", subcommand_class: "write" };
    const first = p.decide(ctx);
    expect(first.action).toBe("approve");
    first.rememberGrant!();
    const second = p.decide(ctx);
    expect(second.action).toBe("allow");
    expect(second.remembered).toBe(true);
    // Different tool: separate grant scope.
    expect(p.decide({ op: "cli_run", tool: "railway", subcommand_class: "write" }).action).toBe("approve");
  });

  test("duration parsing", () => {
    expect(Policy.parseDuration("30s")).toBe(30_000);
    expect(Policy.parseDuration("8h")).toBe(8 * 3_600_000);
    expect(() => Policy.parseDuration("nope")).toThrow();
  });
});
