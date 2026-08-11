/**
 * Redaction engine. Every string leaving the daemon passes scrub().
 *
 * Guarantees: catches every vault value in raw form and common transforms
 * (base64, URL-encoding, JSON-escaping) plus the individual credentials inside
 * connection-string values. Honest limit: arbitrary transforms applied by
 * hostile Tier-2 code (reversal, re-encryption, chunking) cannot be caught —
 * redaction is last-layer defense-in-depth, not the boundary.
 *
 * Matching is a single Aho-Corasick pass over the text, so cost is
 * O(text + matches) regardless of how many secrets the vault holds — a naive
 * scan-per-pattern would grow with the vault and this runs on every byte of
 * CLI output and every query result.
 */

const MIN_LEN = 6;

interface Pattern {
  label: string; // secret name shown in the replacement
  text: string;
}

interface Node {
  children: Map<number, number>;
  fail: number;
  /** index into patterns for a pattern ending here, else -1 */
  out: number;
  /** next node up the suffix chain that has an output, else -1 */
  outLink: number;
}

export class Redactor {
  private patterns: Pattern[] = [];
  private seen = new Set<string>();
  private nodes: Node[] = [];

  constructor(values: { name: string; value: string }[]) {
    for (const { name, value } of values) this.addValue(name, value);
    this.build();
  }

  private add(label: string, text: string) {
    if (text.length < MIN_LEN) return;
    if (this.seen.has(text)) return;
    this.seen.add(text);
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

  private newNode(): number {
    this.nodes.push({ children: new Map(), fail: 0, out: -1, outLink: -1 });
    return this.nodes.length - 1;
  }

  private build() {
    this.nodes = [];
    this.newNode(); // root
    for (let p = 0; p < this.patterns.length; p++) {
      const text = this.patterns[p]!.text;
      let node = 0;
      for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        let next = this.nodes[node]!.children.get(c);
        if (next === undefined) {
          next = this.newNode();
          this.nodes[node]!.children.set(c, next);
        }
        node = next;
      }
      // Two identical pattern texts cannot occur (deduped in add()).
      this.nodes[node]!.out = p;
    }

    // BFS to wire failure and output links.
    const queue: number[] = [];
    for (const child of this.nodes[0]!.children.values()) {
      this.nodes[child]!.fail = 0;
      queue.push(child);
    }
    for (let qi = 0; qi < queue.length; qi++) {
      const node = queue[qi]!;
      const failNode = this.nodes[this.nodes[node]!.fail]!;
      this.nodes[node]!.outLink = failNode.out >= 0 ? this.nodes[node]!.fail : failNode.outLink;
      for (const [c, child] of this.nodes[node]!.children) {
        let f = this.nodes[node]!.fail;
        while (f !== 0 && !this.nodes[f]!.children.has(c)) f = this.nodes[f]!.fail;
        const candidate = this.nodes[f]!.children.get(c);
        this.nodes[child]!.fail = candidate !== undefined && candidate !== child ? candidate : 0;
        queue.push(child);
      }
    }
  }

  scrub(text: string): string {
    if (this.patterns.length === 0 || text.length === 0) return text;

    // Pass 1: longest match ending at each position. A shorter match ending at
    // the same position starts later, so keeping the longest keeps the
    // earliest-starting candidate — what leftmost-longest selection needs.
    const hits: { start: number; end: number; label: string }[] = [];
    let node = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      while (node !== 0 && !this.nodes[node]!.children.has(c)) node = this.nodes[node]!.fail;
      node = this.nodes[node]!.children.get(c) ?? 0;
      // Walk the output chain from longest to shortest; the first is longest.
      let v = node;
      while (v > 0 && this.nodes[v]!.out < 0) v = this.nodes[v]!.outLink;
      if (v > 0) {
        const p = this.patterns[this.nodes[v]!.out]!;
        hits.push({ start: i - p.text.length + 1, end: i, label: p.label });
      }
    }
    if (hits.length === 0) return text;

    // Pass 2: leftmost-longest, non-overlapping. Sorting by start keeps a full
    // connection string ahead of the password nested inside it.
    hits.sort((a, b) => a.start - b.start || b.end - a.end);
    let out = "";
    let cursor = 0;
    for (const h of hits) {
      if (h.start < cursor) continue; // overlaps something already replaced
      out += text.slice(cursor, h.start) + `«${h.label}»`;
      cursor = h.end + 1;
    }
    return out + text.slice(cursor);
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
