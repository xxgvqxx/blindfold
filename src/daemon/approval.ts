import { spawn } from "node:child_process";

/**
 * Native approval dialogs via osascript. Phase-2 upgrade path: a small Swift
 * helper with LocalAuthentication for Touch ID. Dialogs time out to DENY so
 * unattended runs fail fast instead of hanging.
 */

const TIMEOUT_S = 120;

function runOsascript(script: string, timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn("/usr/bin/osascript", ["-e", script], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.on("close", (code) => {
      clearTimeout(timer);
      // osascript exits 1 when the user cancels; that is a deny, not an error.
      if (code === 0) resolve(out.trim());
      else resolve(`__CANCELLED__:${err.trim()}`);
    });
    child.on("error", reject);
  });
}

function esc(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
}

/** True if the human clicked Allow before the timeout. */
export async function askApproval(title: string, message: string): Promise<boolean> {
  if (process.env.BLINDFOLD_APPROVE_ALL === "1") return true; // tests only
  if (process.env.BLINDFOLD_HEADLESS === "1") return false; // policy-only mode
  const script =
    `display dialog "${esc(message)}" with title "${esc(title)}" ` +
    `buttons {"Deny", "Allow"} default button "Deny" cancel button "Deny" ` +
    `with icon caution giving up after ${TIMEOUT_S}`;
  const out = await runOsascript(script, (TIMEOUT_S + 10) * 1000);
  return out.includes("button returned:Allow") && !out.includes("gave up:true");
}

/**
 * secrets_request: the human pastes a value into a hidden-answer dialog.
 * The value flows human -> osascript -> daemon; the agent never sees it.
 */
export async function askSecretValue(name: string, why: string): Promise<string | null> {
  if (process.env.BLINDFOLD_HEADLESS === "1") return null;
  const test = process.env.BLINDFOLD_TEST_SECRET_VALUE;
  if (test !== undefined) return test; // tests only
  const script =
    `display dialog "The agent requests a new secret:\\n\\n  ${esc(name)}\\n\\nReason: ${esc(why)}\\n\\nPaste the value (stored encrypted; the agent never sees it):" ` +
    `with title "Blindfold — secret request" default answer "" with hidden answer ` +
    `buttons {"Cancel", "Save"} default button "Save" giving up after ${TIMEOUT_S * 2}`;
  const out = await runOsascript(script, (TIMEOUT_S * 2 + 10) * 1000);
  if (out.startsWith("__CANCELLED__") || out.includes("gave up:true") || !out.includes("button returned:Save")) return null;
  // osascript serializes the reply as "button returned:Save, text returned:<v>, gave up:false"
  // (button BEFORE text), so anchor the capture on the ", gave up:" suffix that always trails it.
  const m = out.match(/text returned:(.*), gave up:(?:true|false)\s*$/s) ?? out.match(/text returned:(.*)$/s);
  const value = m?.[1] ?? null;
  return value && value.length > 0 ? value : null;
}
