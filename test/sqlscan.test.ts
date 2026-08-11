import { describe, expect, test } from "bun:test";
import { isMultiStatement } from "../src/daemon/sqlscan";

/**
 * Multi-statement detection guards the read-only boundary: an embedded COMMIT
 * would otherwise close the READ ONLY transaction and let the rest of the
 * string run unprotected.
 */

describe("isMultiStatement", () => {
  test("single statements, with or without a trailing semicolon", () => {
    expect(isMultiStatement("SELECT 1")).toBe(false);
    expect(isMultiStatement("SELECT 1;")).toBe(false);
    expect(isMultiStatement("SELECT 1;   \n  ")).toBe(false);
    expect(isMultiStatement("SELECT * FROM users WHERE name = 'a;b'")).toBe(false);
  });

  test("genuine multi-statement input", () => {
    expect(isMultiStatement("SELECT 1; SELECT 2")).toBe(true);
    expect(isMultiStatement("BEGIN READ WRITE; INSERT INTO users VALUES (1); COMMIT")).toBe(true);
    expect(isMultiStatement("COMMIT; DELETE FROM users")).toBe(true);
  });

  test("separators inside string literals are not separators", () => {
    expect(isMultiStatement("SELECT ';'")).toBe(false);
    expect(isMultiStatement("SELECT 'it''s; fine'")).toBe(false);
    expect(isMultiStatement(`SELECT ";" FROM t`)).toBe(false);
    // ...but a real statement after a quoted one still counts
    expect(isMultiStatement("SELECT ';'; INSERT INTO users VALUES (1)")).toBe(true);
  });

  test("dollar-quoted bodies are opaque", () => {
    expect(isMultiStatement("SELECT $$a; b$$")).toBe(false);
    expect(isMultiStatement("SELECT $tag$a; b$tag$")).toBe(false);
    expect(isMultiStatement("SELECT $tag$;$tag$; INSERT INTO users VALUES (1)")).toBe(true);
  });

  test("comments are skipped, including a hidden second statement", () => {
    expect(isMultiStatement("SELECT 1 -- ; not a statement")).toBe(false);
    expect(isMultiStatement("SELECT 1 /* ; nope */")).toBe(false);
    expect(isMultiStatement("SELECT 1; /* comment */ INSERT INTO users VALUES (1)")).toBe(true);
    expect(isMultiStatement("SELECT 1; -- trailing comment only")).toBe(false);
  });

  test("nested block comments", () => {
    expect(isMultiStatement("SELECT 1 /* a /* b */ ; */")).toBe(false);
  });
});
