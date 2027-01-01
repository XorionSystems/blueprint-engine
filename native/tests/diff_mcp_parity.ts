// End-to-end stdio MCP parity: real `bp-native mcp --stdio` process, JSON-RPC 2.0 over pipes, TS-signed override tokens.
// Run: `bun native/tests/diff_mcp_parity.ts` (after `make -C native release`).
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { signOverrideToken, type OverrideTokenClaims } from "../../packages/query-plane/src/mcp.ts";

const BIN = resolve(import.meta.dir, "../build/bp-native");
const dir = mkdtempSync(join(tmpdir(), "bp-mcp-parity-"));
const DB = join(dir, "g.db"), REPO = join(dir, "repo");
mkdirSync(join(REPO, "src"), { recursive: true });
writeFileSync(join(REPO, "src", "a.txt"), "alpha\nbeta\ngamma\n");
writeFileSync(join(REPO, ".env"), "TOP=1\n");
writeFileSync(join(REPO, "src", "cfg.txt"), `token = ${"sk_" + "live_"}abcdefghijklmnop1234567890\nok\n`);
symlinkSync("/etc/hosts", join(REPO, "src", "link.txt"));

const mk = (id: string, state: string) => ({ logical_node_id: id, file_path: "src/a.ts", symbol_name: id.slice(4), kind: "function", state, verdict: "OK", is_confirmed: true, canonical_sha256: "x", summary_text: "billing invoice", text_body: "billing", seq_updated: 1 });
const nodes = [mk("sym:ok", "CONFIRMED"), mk("sym:dis", "DISPUTED"), mk("sym:dep", "CONFIRMED")];
const edges = [{ from_node_id: "sym:dep", to_node_id: "sym:ok", edge_kind: "CALLS", precision_tier: "COMPILER_EXACT" }];
const ap = Bun.spawnSync([BIN, "index-apply", DB], { stdin: Buffer.from(JSON.stringify({ overlay_epoch_uuid: "ep-mcp", logical_seq: 5, nodes, edges })) });

let fail = 0, total = 0;
const ok = (name: string, cond: boolean, extra?: unknown) => { total++; if (!cond) { fail++; console.log(`FAIL ${name}`, extra ?? ""); } };
ok("index-apply", ap.exitCode === 0);

const SECRET = "ts-interop-secret";
const claims = (nonce: string, node = "sym:dis", exp = Date.now() + 3_600_000): [OverrideTokenClaims, number] =>
  [{ key_id: "k1", actor_id: "alice", method: "MCP", path: "/mcp", node_id: node, overlay_epoch_uuid: "ep-mcp", reason_code: "INCIDENT", expires_at_ms: exp, nonce }, exp];
const ovArgs = (nonce: string, tamper = false) => {
  const [c, exp] = claims(nonce);
  let token = signOverrideToken(SECRET, c);
  if (tamper) token = token.slice(0, -1) + (token.endsWith("0") ? "1" : "0");
  return { node_id: "sym:dis", override: { actor_id: "alice", reason_code: "INCIDENT", expires_at_ms: exp, token } };
};

const reqs: Array<{ label: string; body: unknown; raw?: string }> = [];
let nid = 0;
const rpc = (label: string, method: string, params?: unknown) => reqs.push({ label, body: { jsonrpc: "2.0", id: ++nid, method, params } });
const tool = (label: string, name: string, args: unknown) => rpc(label, "tools/call", { name, arguments: args });
rpc("initialize", "initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "t", version: "0" } });
reqs.push({ label: "initialized-notification", body: { jsonrpc: "2.0", method: "notifications/initialized" } });
rpc("tools/list", "tools/list");
tool("search", "bp_search", { query: "billing" });
tool("blast", "bp_blast_radius", { node_id: "sym:ok" });
tool("span-valid", "bp_read_span", { path: "src/a.txt", start_line: 2 });
tool("span-symlink", "bp_read_span", { path: "src/link.txt" });
tool("span-env", "bp_read_span", { path: ".env" });
tool("span-secret", "bp_read_span", { path: "src/cfg.txt" });
tool("span-dotdot", "bp_read_span", { path: "../etc/hosts" });
tool("contract-no-override", "bp_get_contract", { node_id: "sym:dis" });
tool("contract-tampered", "bp_get_contract", ovArgs("nonce-t", true));
const good = ovArgs("nonce-1");
tool("contract-override", "bp_get_contract", good);
tool("contract-replay", "bp_get_contract", good);
tool("validate-envelope-bad", "bp_validate_envelope", { envelope: "{}" });
reqs.push({ label: "malformed", body: null, raw: "{not json" });
rpc("unknown-method", "nope/nope");
tool("unknown-tool", "bp_nope", {});
reqs.push({ label: "long-id", body: { jsonrpc: "2.0", id: "x".repeat(129), method: "ping" } });

const lines = reqs.map((r) => r.raw ?? JSON.stringify(r.body));
const proc = Bun.spawnSync([BIN, "mcp", "--stdio", "--db", DB, "--repo", REPO], { stdin: Buffer.from(lines.join("\n") + "\n"), env: { ...process.env, BP_OVERRIDE_KEY: `k1:${SECRET}` } });
const stdout = proc.stdout.toString("utf8");
ok("exit 0", proc.exitCode === 0, proc.stderr.toString());
const outLines = stdout.split("\n").filter((l) => l.length > 0);
const expected = reqs.length - 1; // notification gets no response
ok("one stdout line per request (0 pollution)", outLines.length === expected && stdout.endsWith("\n"), { got: outLines.length, expected });
const parsed: any[] = outLines.map((l) => { try { return JSON.parse(l); } catch { ok(`stdout line is JSON: ${l.slice(0, 80)}`, false); return {}; } });
ok("every line is jsonrpc 2.0", parsed.every((p) => p.jsonrpc === "2.0"));
const by = new Map<string, any>();
const responders = reqs.filter((r) => r.label !== "initialized-notification");
responders.forEach((r, i) => by.set(r.label, parsed[i]));
const res = (l: string) => by.get(l)?.result;
const txt = (l: string) => res(l)?.content?.[0]?.text as string ?? "";

ok("initialize", res("initialize")?.serverInfo?.name === "bp-native" && res("initialize")?.protocolVersion === "2025-11-25" && !!res("initialize")?.capabilities?.tools);
const tools = res("tools/list")?.tools as Array<{ name: string }>;
const names = tools.map((t) => t.name);
ok("tools sorted + sha", JSON.stringify(names) === JSON.stringify([...names].sort()) && /^[0-9a-f]{64}$/.test(res("tools/list").tools_sha256) && names.length === 6, names);
for (const l of ["search", "blast"]) { const t = txt(l); ok(`${l}: _prefix-first envelope`, t.startsWith('{"_prefix":') && res(l).isError === false, t.slice(0, 80)); }
ok("search finds node", (res("search").structuredContent.result.hits as any[]).some((h) => h.node_id === "sym:ok"));
ok("blast finds dependent", (res("blast").structuredContent.result.dependents as any[]).some((d) => d.node_id === "sym:dep"));
ok("span valid", res("span-valid").isError === false && JSON.parse(txt("span-valid")).text === "beta\ngamma\n");
ok("span symlink fails closed", res("span-symlink").isError === true && txt("span-symlink").includes("E_SYMLINK_ESCAPE") && !txt("span-symlink").includes("localhost"));
ok("span .env denied", res("span-env").isError === true && txt("span-env").includes("SENSITIVE_PATH_DENIED") && !txt("span-env").includes("TOP=1"));
ok("span secret scrubbed", res("span-secret").isError === false && !txt("span-secret").includes("abcdefghijklmnop"), txt("span-secret"));
ok("span .. rejected", res("span-dotdot").isError === true);
ok("contract fail-closed w/o override", res("contract-no-override").isError === true && txt("contract-no-override").includes("FAIL_CLOSED"));
ok("contract tampered TS token rejected", res("contract-tampered").isError === true && txt("contract-tampered").includes("INVALID_HMAC"));
ok("contract TS-signed override accepted (interop)", res("contract-override").isError === false && txt("contract-override").startsWith('{"_prefix":') && txt("contract-override").includes("OVERRIDE_APPLIED"), txt("contract-override"));
ok("contract nonce replay -> REPLAY", res("contract-replay").isError === true && txt("contract-replay").includes("REPLAY"), txt("contract-replay"));
ok("validate-envelope delegates", JSON.parse(txt("validate-envelope-bad")).ok === false);
ok("malformed -32700", by.get("malformed")?.error?.code === -32700);
ok("unknown method -32601", by.get("unknown-method")?.error?.code === -32601);
ok("unknown tool -32602", by.get("unknown-tool")?.error?.code === -32602);
ok("long id -32600", by.get("long-id")?.error?.code === -32600 && by.get("long-id")?.id === null);

// stdin EOF closes cleanly; secret never on argv; stderr clean of secret
ok("secret absent from stderr/stdout", !proc.stderr.toString().includes(SECRET) && !stdout.includes(SECRET));

rmSync(dir, { recursive: true, force: true });
console.log(`diff_mcp_parity: ${total - fail}/${total} PASS`);
process.exit(fail ? 1 : 0);
