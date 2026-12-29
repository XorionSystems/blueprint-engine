/**
 * bp-gate CLI: executable Verification-to-Execution TOCTOU receipt gate (`verify-receipt`, W3E-08)
 * and Cross-Branch Semantic OCC merge gate (`check-merge`, W3E-12).
 * Uses env `BP_OVERLAY_URL` (or `--overlay-url`) to keep credentials out of process argv where possible.
 */
import { readFileSync } from "node:fs";
import { PgOverlayStore } from "../../overlay/src/pg-store.ts";
import { GovernanceLedger, type ActuationReceipt } from "./kernel.ts";

function readJsonArg(pathOrDash: string): unknown {
  const raw = pathOrDash === "-" ? readFileSync(0, "utf8") : readFileSync(pathOrDash, "utf8");
  return JSON.parse(raw);
}

export async function runBpGateCli(argv: string[]): Promise<{ exitCode: number; output: string }> {
  const cmd = argv[0];
  let overlayUrl = process.env.BP_OVERLAY_URL ?? "";
  let fileArg = "";
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--overlay-url") overlayUrl = argv[++i] ?? "";
    else if (a === "--receipt" || a === "--plan") fileArg = argv[++i] ?? "";
  }
  if (!overlayUrl || !fileArg || (cmd !== "verify-receipt" && cmd !== "check-merge")) {
    return {
      exitCode: 2,
      output: "FAIL observed: usage: bp-gate <verify-receipt --receipt FILE|- | check-merge --plan FILE|-> [--overlay-url URL]",
    };
  }

  if (cmd === "verify-receipt") {
    let receipt: ActuationReceipt;
    try {
      receipt = readJsonArg(fileArg) as ActuationReceipt;
      if (!receipt || typeof receipt !== "object" || typeof receipt.overlay_epoch_uuid !== "string" || !Array.isArray(receipt.read_set)) {
        return { exitCode: 1, output: 'FAIL observed: {"ok":false,"code":"INVALID_RECEIPT_JSON","detail":"malformed actuation receipt"}' };
      }
    } catch (e) {
      return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "INVALID_RECEIPT_JSON", detail: String((e as Error).message).slice(0, 160) })}` };
    }
    const ledger = new GovernanceLedger(overlayUrl);
    try {
      const res = await ledger.verifyActuationReceipt(receipt);
      return { exitCode: res.ok ? 0 : 1, output: `${res.ok ? "PASS" : "FAIL"} observed: ${JSON.stringify(res)}` };
    } catch (e) {
      return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "GATE_BACKEND_ERROR", detail: String((e as Error).message).slice(0, 160) })}` };
    } finally {
      await ledger.close().catch(() => {});
    }
  }

  let plan: Parameters<PgOverlayStore["checkBranchMergeOcc"]>[0];
  try {
    plan = readJsonArg(fileArg) as Parameters<PgOverlayStore["checkBranchMergeOcc"]>[0];
    if (!plan || typeof plan !== "object" || !plan.base_cursor || !plan.branch_a || !plan.branch_b) {
      return { exitCode: 1, output: 'FAIL observed: {"ok":false,"code":"INVALID_MERGE_PLAN_JSON","detail":"malformed merge plan"}' };
    }
  } catch (e) {
    return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "INVALID_MERGE_PLAN_JSON", detail: String((e as Error).message).slice(0, 160) })}` };
  }
  const overlay = new PgOverlayStore({ connectionUrl: overlayUrl });
  try {
    const res = await overlay.checkBranchMergeOcc(plan);
    return { exitCode: res.ok ? 0 : 1, output: `${res.ok ? "PASS" : "FAIL"} observed: ${JSON.stringify(res)}` };
  } catch (e) {
    return { exitCode: 1, output: `FAIL observed: ${JSON.stringify({ ok: false, code: "GATE_BACKEND_ERROR", detail: String((e as Error).message).slice(0, 160) })}` };
  } finally {
    await overlay.close().catch(() => {});
  }
}

if (import.meta.main) {
  const r = await runBpGateCli(process.argv.slice(2));
  console.log(r.output);
  process.exit(r.exitCode);
}
