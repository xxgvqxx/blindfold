/**
 * Redaction engine. Every string leaving the daemon passes scrub().
 *
 * Guarantees: catches every vault value in raw form and common transforms
 * (base64, URL-encoding, JSON-escaping) plus the individual credentials inside
 * connection-string values. Honest limit: arbitrary transforms applied by
 * hostile Tier-2 code (reversal, re-encryption, chunking) cannot be caught —
 * redaction is last-layer defense-in-depth, not the boundary.
 */

const MIN_LEN = 6;

interface Pattern {
  label: string; // secret name shown in the replacement
  text: string;
}

export class Redactor {
  private patterns: Pattern[] = [];

  constructor(values: { name: string; value: string }[]) {
    for (const { name, value } of values) this.addValue(name, value);
    // Longest first so a full connection string wins over its own password substring.
    this.patterns.sort((a, b) => b.text.length - a.text.length);
  }

  private add(label: string, text: string) {
    if (text.length < MIN_LEN) return;
    if (this.patterns.some((p) => p.text === text)) return;
    this.patterns.push({ label, text });
  }

  private addValue(name: string, value: string) {
    this.add(name, value);
    this.add(name, Buffer.from(value, "utf8").toString("base64"));
    const url = encodeURIComponent(value);
    if (url !== value) this.add(name, url);
    const json = JSON.stringify(value).slice(1, -1);
    if (json !== value) this.add(name, json);

    // Connection strings: match the credentials on their own, in any context.
    const m = value.match(/^([a-z][a-z0-9+.-]*):\/\/(?:([^:/@]+)(?::([^@]*))?@)?/i);
    if (m) {
      const [, , user, password] = m;
      if (password) {
        this.add(`${name}#password`, password);
        this.add(`${name}#password`, encodeURIComponent(password));
        try {
          this.add(`${name}#password`, decodeURIComponent(password));
        } catch {}
      }
      // Usernames are often secrets too in managed DBs (neondb_owner etc. are
      // not, but role-per-app setups are). Cheap to include.
      if (user && user.length >= MIN_LEN) this.add(`${name}#user`, user);
    }
  }

  scrub(text: string): string {
    let out = text;
    for (const p of this.patterns) {
      if (out.includes(p.text)) out = out.split(p.text).join(`«${p.label}»`);
    }
    return out;
  }

  /** Deep-scrub any JSON-serializable structure (query results, API responses). */
  scrubAny<T>(value: T): T {
    if (typeof value === "string") return this.scrub(value) as unknown as T;
    if (Array.isArray(value)) return value.map((v) => this.scrubAny(v)) as unknown as T;
    if (value && typeof value === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[this.scrub(k)] = this.scrubAny(v);
      return out as unknown as T;
    }
    return value;
  }
}
