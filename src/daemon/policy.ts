import { readFileSync, existsSync } from "node:fs";
import { parse as parseToml } from "smol-toml";
import { createHash } from "node:crypto";
import { paths } from "../shared/paths";
import type { PolicyRule, PolicyDecision, PolicyAction } from "../shared/types";

/**
 * Policy: ordered [[rule]] entries in ~/.blindfold/policy.toml, first match
 * wins, then built-in defaults. `remember = "8h"` turns a human approval into
 * a standing grant for that (rule, context) pair.
 *
 * Context fields rules can match on (strings; *_tag matches set membership):
 *   op, tool, project, provider, environment, alias, alias_mode, alias_tag,
 *   secret_tag, subcommand, subcommand_class
 */

export interface PolicyContext {
  op: string;
  [k: string]: string | string[] | undefined;
}

const READ_OPS = new Set([
  "secrets_list", "secrets_meta", "db_list", "db_schema", "db_explain",
  "env_list", "env_diff", "audit_tail", "policy_explain", "cli_list", "project_list",
]);

export class Policy {
  private rules: PolicyRule[] = [];
  private grants = new Map<string, number>(); // grant key -> expiry epoch ms

  load() {
    this.rules = [];
    // Grants are keyed by rule index; reloading can reorder/retire rules, so a
    // surviving grant could auto-allow under a different (or tightened) rule.
    // Drop remembered grants on reload — the policy has changed, re-approve.
    this.grants.clear();
    const p = paths.policy();
    if (!existsSync(p)) return;
    const doc = parseToml(readFileSync(p, "utf8")) as { rule?: unknown };
    const raw = Array.isArray(doc.rule) ? doc.rule : [];
    for (const r of raw as Record<string, unknown>[]) {
      const action = r.action as PolicyAction;
      if (!["allow", "approve", "deny"].includes(action)) continue;
      this.rules.push({
        op: String(r.op ?? "*"),
        where: (r.where as Record<string, string>) ?? undefined,
        action,
        remember: r.remember ? String(r.remember) : undefined,
      });
    }
  }

  private matches(rule: PolicyRule, ctx: PolicyContext): boolean {
    if (rule.op !== "*" && rule.op !== ctx.op) return false;
    for (const [k, want] of Object.entries(rule.where ?? {})) {
      const have = ctx[k];
      if (have === undefined) return false;
      if (Array.isArray(have)) {
        if (!have.includes(want)) return false;
      } else if (have !== want) return false;
    }
    return true;
  }

  private grantKey(ruleIdx: number, ctx: PolicyContext): string {
    // Grant scope: the rule plus the concrete tool/project/alias it fired on.
    const scope = [ctx.op, ctx.tool, ctx.project, ctx.alias, ctx.provider, ctx.environment]
      .map((v) => (Array.isArray(v) ? v.join(",") : v ?? ""))
      .join("|");
    return createHash("sha256").update(`${ruleIdx}|${scope}`).digest("hex").slice(0, 16);
  }

  static parseDuration(s: string): number {
    const m = s.match(/^(\d+)(s|m|h|d)$/);
    if (!m) throw new Error(`bad duration: ${s}`);
    const n = parseInt(m[1]!, 10);
    return n * { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[m[2] as "s" | "m" | "h" | "d"];
  }

  /**
   * Decide an operation. Returns the action plus, when the action is
   * "approve", a rememberGrant() callback the caller invokes after the human
   * says yes (if the rule carries `remember`).
   */
  decide(ctx: PolicyContext): PolicyDecision & { rememberGrant?: () => void } {
    for (let i = 0; i < this.rules.length; i++) {
      const rule = this.rules[i]!;
      if (!this.matches(rule, ctx)) continue;
      const desc = `rule ${i + 1}: ${rule.op}${rule.where ? " where " + JSON.stringify(rule.where) : ""} -> ${rule.action}`;
      if (rule.action === "approve") {
        const key = this.grantKey(i, ctx);
        const exp = this.grants.get(key);
        if (exp && exp > Date.now()) return { action: "allow", rule: desc + " (remembered)", remembered: true };
        const rememberGrant = rule.remember
          ? () => this.grants.set(key, Date.now() + Policy.parseDuration(rule.remember!))
          : undefined;
        return { action: "approve", rule: desc, rememberGrant };
      }
      return { action: rule.action, rule: desc };
    }
    // Built-in defaults when no rule matches.
    if (READ_OPS.has(ctx.op)) return { action: "allow", rule: "default: read op" };
    if (ctx.op === "db_query") {
      // Per-alias mode is the primary gate; default adds a human gate on the
      // dangerous quadrant only.
      const tags = ctx.alias_tag ?? [];
      const isProd = Array.isArray(tags) ? tags.includes("prod") : tags === "prod";
      if (isProd && ctx.alias_mode === "rw") return { action: "approve", rule: "default: prod+rw db_query" };
      return { action: "allow", rule: "default: db_query (alias mode is the gate)" };
    }
    if (["secrets_generate", "secrets_request", "env_set", "env_rm", "env_pull"].includes(ctx.op)) {
      return { action: "allow", rule: "default: staged/local op" };
    }
    if (ctx.op === "env_push") {
      if (ctx.environment === "production") return { action: "approve", rule: "default: prod env_push" };
      return { action: "allow", rule: "default: non-prod env_push" };
    }
    if (ctx.op === "cli_run" && ctx.subcommand_class === "read") {
      return { action: "allow", rule: "default: read-only subcommand" };
    }
    if (["cli_run", "env_run"].includes(ctx.op)) return { action: "approve", rule: "default: tier-2 op" };
    return { action: "deny", rule: "default: unknown op" };
  }
}
