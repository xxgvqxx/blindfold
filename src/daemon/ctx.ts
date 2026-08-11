import type { Store } from "./store";
import { Policy, type PolicyContext } from "./policy";
import { Redactor } from "./redact";
import { askApproval } from "./approval";
import { auditWrite } from "./audit";
import { RpcError } from "../shared/rpc";

export class DaemonCtx {
  private cachedRedactor: Redactor | null = null;

  constructor(public store: Store, public policy: Policy) {}

  /**
   * Rebuilding decrypts the whole vault, so it happens on first use after a
   * change rather than once per change — a 50-key import rebuilds once, and
   * only if something is scrubbed afterwards.
   */
  get redactor(): Redactor {
    if (!this.cachedRedactor) this.cachedRedactor = new Redactor(this.store.allValuesForRedaction());
    return this.cachedRedactor;
  }

  /** Invalidate redaction patterns after any secret change. */
  refreshRedactor() {
    this.cachedRedactor = null;
  }

  /**
   * Policy + approval gate. Throws RpcError("denied") unless the op may
   * proceed. Every decision is audited.
   */
  async gate(caller: string, ctx: PolicyContext, dialogMessage: string): Promise<void> {
    const decision = this.policy.decide(ctx);
    const detail = { ...ctx };
    if (decision.action === "allow") {
      auditWrite({
        caller, op: ctx.op, detail,
        decision: decision.remembered ? "remembered" : decision.rule.startsWith("default") ? "auto" : "policy",
        status: "ok",
      });
      return;
    }
    if (decision.action === "deny") {
      auditWrite({ caller, op: ctx.op, detail, decision: "denied", status: "denied", error: decision.rule });
      throw new RpcError("denied", `denied by policy (${decision.rule})`);
    }
    const approved = await askApproval("Blindfold", dialogMessage + `\n\nRequested by: ${caller}`);
    if (!approved) {
      auditWrite({ caller, op: ctx.op, detail, decision: "denied", status: "denied", error: "human denied or timeout" });
      throw new RpcError("denied", "the user denied this operation (or the approval dialog timed out)");
    }
    decision.rememberGrant?.();
    auditWrite({ caller, op: ctx.op, detail, decision: "human", status: "ok" });
  }
}
