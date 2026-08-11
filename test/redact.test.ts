import { describe, expect, test } from "bun:test";
import { Redactor } from "../src/daemon/redact";

const values = [
  { name: "api_key:stripe", value: "sk_live_a1b2c3d4e5f6g7h8" },
  { name: "db_url:prod", value: "postgres://app_user:sup3r%40secret@db.example.com:5432/main" },
  { name: "token:vercel", value: "vc_tok_ABCDEF123456" },
];

describe("Redactor", () => {
  const r = new Redactor(values);

  test("raw value", () => {
    expect(r.scrub("key is sk_live_a1b2c3d4e5f6g7h8 ok")).toBe("key is «api_key:stripe» ok");
  });

  test("base64 transform", () => {
    const b64 = Buffer.from("sk_live_a1b2c3d4e5f6g7h8").toString("base64");
    expect(r.scrub(`encoded: ${b64}`)).toBe("encoded: «api_key:stripe»");
  });

  test("url-encoded transform", () => {
    const enc = encodeURIComponent("postgres://app_user:sup3r%40secret@db.example.com:5432/main");
    expect(r.scrub(enc)).toContain("«db_url:prod»");
  });

  test("connection-string password caught standalone, encoded and decoded", () => {
    expect(r.scrub("PGPASSWORD=sup3r%40secret psql")).toBe("PGPASSWORD=«db_url:prod#password» psql");
    expect(r.scrub("password is sup3r@secret here")).toBe("password is «db_url:prod#password» here");
  });

  test("connection-string user caught standalone", () => {
    expect(r.scrub("-U app_user")).toBe("-U «db_url:prod#user»");
  });

  test("full connection string wins over its own password", () => {
    const out = r.scrub("DATABASE_URL=postgres://app_user:sup3r%40secret@db.example.com:5432/main");
    expect(out).toBe("DATABASE_URL=«db_url:prod»");
  });

  test("multiple occurrences and multiple secrets in one text", () => {
    const out = r.scrub("a vc_tok_ABCDEF123456 b vc_tok_ABCDEF123456 c sk_live_a1b2c3d4e5f6g7h8");
    expect(out).toBe("a «token:vercel» b «token:vercel» c «api_key:stripe»");
  });

  test("deep scrub of structures, including keys", () => {
    const out = r.scrubAny({ rows: [{ note: "uses vc_tok_ABCDEF123456", "sk_live_a1b2c3d4e5f6g7h8": 1 }] });
    expect(JSON.stringify(out)).not.toContain("vc_tok_");
    expect(JSON.stringify(out)).not.toContain("sk_live_");
  });

  test("short values are never patterns", () => {
    const r2 = new Redactor([{ name: "tiny", value: "ab" }]);
    expect(r2.scrub("abcdef")).toBe("abcdef");
  });

  test("adjacent matches with no separator", () => {
    const r2 = new Redactor([{ name: "a", value: "aaaaaa" }, { name: "b", value: "bbbbbb" }]);
    expect(r2.scrub("aaaaaabbbbbb")).toBe("«a»«b»");
  });

  test("match at the very start and very end of the text", () => {
    expect(r.scrub("vc_tok_ABCDEF123456")).toBe("«token:vercel»");
    expect(r.scrub("x vc_tok_ABCDEF123456")).toBe("x «token:vercel»");
    expect(r.scrub("vc_tok_ABCDEF123456 x")).toBe("«token:vercel» x");
  });

  test("overlapping patterns: the earlier, longer match wins and the rest is broken", () => {
    const r2 = new Redactor([{ name: "long", value: "abcdefgh" }, { name: "short", value: "defghijk" }]);
    const out = r2.scrub("abcdefghijk");
    expect(out).toBe("«long»ijk");
    // The point is that no complete secret survives.
    expect(out).not.toContain("abcdefgh");
    expect(out).not.toContain("defghijk");
  });

  test("no patterns, or no matches, returns the input unchanged", () => {
    expect(new Redactor([]).scrub("nothing to do")).toBe("nothing to do");
    expect(r.scrub("nothing to do")).toBe("nothing to do");
  });

  test("stays fast with a large vault and large output", () => {
    // A naive scan-per-pattern is O(patterns x length); this must not be.
    const many = Array.from({ length: 800 }, (_, i) => ({ name: `s${i}`, value: `secret-value-${i}-padding` }));
    const big = new Redactor(many);
    const text = ("lorem ipsum dolor sit amet ".repeat(4000) + "secret-value-42-padding").repeat(2);
    const started = performance.now();
    const out = big.scrub(text);
    const elapsed = performance.now() - started;
    expect(out).toContain("«s42»");
    expect(out).not.toContain("secret-value-42-padding");
    expect(elapsed).toBeLessThan(1000);
  });

  test("json-escaped transform", () => {
    const r3 = new Redactor([{ name: "s", value: 'pa"ss\nword' }]);
    const escaped = JSON.stringify('pa"ss\nword').slice(1, -1);
    expect(r3.scrub(`x ${escaped} y`)).toBe("x «s» y");
  });
});
