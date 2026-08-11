/**
 * Structural SQL scanning — deliberately NOT a read/write classifier.
 *
 * Read-only aliases are enforced by the server (a READ ONLY transaction), but
 * that wrapper can be escaped by submitting several statements in one string:
 * an embedded COMMIT ends our transaction and the statements after it run
 * outside it. Postgres accepts multi-statement strings over the simple query
 * protocol, so the daemon refuses them for ro aliases.
 *
 * Counting statements is a lexical question with a definite answer (unlike
 * "does this SQL write?", which is why we never ask that). The scanner is
 * quote-, dollar-quote-, and comment-aware.
 */

/** True if the string contains more than one statement. */
export function isMultiStatement(sql: string): boolean {
  let i = 0;
  let seenSeparator = false;

  while (i < sql.length) {
    const c = sql[i]!;

    // line comment
    if (c === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i);
      i = nl === -1 ? sql.length : nl + 1;
      continue;
    }
    // block comment (nestable in postgres)
    if (c === "/" && sql[i + 1] === "*") {
      let depth = 1;
      i += 2;
      while (i < sql.length && depth > 0) {
        if (sql[i] === "/" && sql[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (sql[i] === "*" && sql[i + 1] === "/") {
          depth--;
          i += 2;
        } else i++;
      }
      continue;
    }
    // single-quoted string ('' escapes)
    if (c === "'") {
      i++;
      while (i < sql.length) {
        if (sql[i] === "'" && sql[i + 1] === "'") i += 2;
        else if (sql[i] === "'") {
          i++;
          break;
        } else i++;
      }
      continue;
    }
    // double-quoted identifier ("" escapes)
    if (c === '"') {
      i++;
      while (i < sql.length) {
        if (sql[i] === '"' && sql[i + 1] === '"') i += 2;
        else if (sql[i] === '"') {
          i++;
          break;
        } else i++;
      }
      continue;
    }
    // dollar-quoted string: $tag$ ... $tag$
    if (c === "$") {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (m) {
        const tag = m[0];
        const end = sql.indexOf(tag, i + tag.length);
        i = end === -1 ? sql.length : end + tag.length;
        continue;
      }
    }
    if (c === ";") {
      seenSeparator = true;
      i++;
      continue;
    }
    // Any real content after a separator means a second statement.
    if (seenSeparator && !/\s/.test(c)) return true;
    i++;
  }
  return false;
}
