import { describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { checkVocabDrift } from "../governance/check-vocab-drift.ts";
import { decomposeSymbolKind, type SymbolNodeKind } from "../packages/ingest/src/symbol-graph.ts";
import { toActionVerdict, type TrustState } from "../packages/overlay/src/types.ts";
import { validateEnvelopeJson } from "../packages/shared/src/receipt-policy.ts";

const vocab = JSON.parse(readFileSync("schemas/vocab.json", "utf8"));
const FILES = ["schemas/vocab.json", "packages/overlay/src/types.ts", "packages/grounding/src/provisional-holds.ts", "packages/ingest/src/symbol-graph.ts"];
const copy = () => {
  const d = mkdtempSync(join(tmpdir(), "bp-vocab-"));
  for (const f of FILES) { mkdirSync(dirname(join(d, f)), { recursive: true }); cpSync(f, join(d, f)); }
  cpSync("migrations", join(d, "migrations"), { recursive: true });
  return d;
};
const edit = (d: string, f: string, from: string | RegExp, to: string) => { const p = join(d, f), s = readFileSync(p, "utf8"), n = s.replace(from, to); expect(n).not.toBe(s); writeFileSync(p, n); };

describe("V-TAX vocabulary drift gate", () => {
  test("live repo has zero drift", () => expect(checkVocabDrift(process.cwd())).toEqual([]));
  test("sabotage: unregistered TS union member -> VOCAB_TS_DRIFT", () => {
    const d = copy(); edit(d, "packages/overlay/src/types.ts", 'export type NodeVerdict = "FRESH"', 'export type NodeVerdict = "ROGUE" | "FRESH"');
    expect(checkVocabDrift(d).some((e) => e.startsWith("VOCAB_TS_DRIFT"))).toBe(true);
  });
  test("sabotage: reintroduced `| string` -> VOCAB_OPEN_UNION", () => {
    const d = copy(); edit(d, "packages/overlay/src/types.ts", '| "BASELINE_BUG_CANDIDATE";', '| "BASELINE_BUG_CANDIDATE"\n  | string;');
    expect(checkVocabDrift(d).some((e) => e.startsWith("VOCAB_OPEN_UNION: NonPassReceiptState"))).toBe(true);
  });
  test("sabotage: dropping RENEWED from HoldState -> VOCAB_TS_DRIFT", () => {
    const d = copy(); edit(d, "packages/grounding/src/provisional-holds.ts", '"ACTIVE" | "RENEWED" |', '"ACTIVE" |');
    expect(checkVocabDrift(d).some((e) => e.startsWith("VOCAB_TS_DRIFT: HoldState"))).toBe(true);
  });
  test("sabotage: SQL CHECK mismatch -> VOCAB_SQL_CHECK_DRIFT", () => {
    const d = copy(); edit(d, "migrations/overlay/0004_engine_wiring.sql", "'ACTIVE', 'ESCALATED_EXPIRED', 'RENEWED',", "'ACTIVE', 'ESCALATED_EXPIRED',");
    expect(checkVocabDrift(d).some((e) => e.startsWith("VOCAB_SQL_CHECK_DRIFT"))).toBe(true);
  });
  test("sabotage: new migration with CREATE TYPE AS ENUM -> VOCAB_NEW_SQL_ENUM_FORBIDDEN", () => {
    const d = copy(); writeFileSync(join(d, "migrations/overlay/0099_x.sql"), "CREATE TYPE foo AS ENUM ('a');\n");
    expect(checkVocabDrift(d).some((e) => e.startsWith("VOCAB_NEW_SQL_ENUM_FORBIDDEN"))).toBe(true);
  });
  test("sabotage: duplicate / bad code / bad version in registry", () => {
    const d = copy(); edit(d, "schemas/vocab.json", '"bp-vocab/1"', '"bp-vocab/2"');
    expect(checkVocabDrift(d).some((e) => e.startsWith("VOCAB_SCHEMA_VERSION"))).toBe(true);
    const d2 = copy(); edit(d2, "schemas/vocab.json", '"PASS",', '"PASS", "PASS", "not-upper",');
    const errs = checkVocabDrift(d2); expect(errs.some((e) => e.startsWith("VOCAB_DUPLICATE"))).toBe(true); expect(errs.some((e) => e.startsWith("VOCAB_BAD_CODE"))).toBe(true);
  });
});

describe("V-TAX orthogonal taxonomy + verdict mapping + flag grammar", () => {
  const kinds = [...readFileSync("packages/ingest/src/symbol-graph.ts", "utf8").match(/export type SymbolNodeKind = ([^;]*);/)![1]!.matchAll(/"([^"]+)"/g)].map((m) => m[1]!) as SymbolNodeKind[];
  test("decomposeSymbolKind covers all 35 kinds with registered values; unknown throws", () => {
    expect(kinds.length).toBe(35);
    for (const k of kinds) { const d = decomposeSymbolKind(k); expect(vocab.languages).toContain(d.language); expect(vocab.symbol_kinds).toContain(d.symbol_kind); }
    expect(() => decomposeSymbolKind("bogus" as SymbolNodeKind)).toThrow("UNKNOWN_SYMBOL_KIND");
    expect(() => decomposeSymbolKind("constructor" as SymbolNodeKind)).toThrow("UNKNOWN_SYMBOL_KIND");
  });
  test("toActionVerdict maps all 10 TrustStates into 5 verdicts + closed reason_code, equal to registry", () => {
    expect(vocab.trust_states.length).toBe(10);
    for (const s of vocab.trust_states as TrustState[]) { const a = toActionVerdict(s); expect(vocab.verdicts).toContain(a.verdict); expect(vocab.reason_codes).toContain(a.reason_code); expect(a).toEqual(vocab.trust_state_to_verdict[s]); }
  });
  const env = (taint: string[], drift: string[]) => JSON.stringify({ _prefix: { overlay_cursor: { overlay_epoch_uuid: "e", logical_seq: 1 }, contract_sha256: `sha256:${"0".repeat(64)}`, ir_schema_version: "1.0.0", freshness_state: "FRESH", taint_flags: taint, non_omittable_risks: [], drift_flags: drift, omitted_sections_count: 0, retrieval_precedence: "CONFIRMED_FIRST", advisory_headers: [] }, summary: "s", handles: {} });
  test("validateEnvelopeJson accepts closed codes + namespace:id, rejects prose", () => {
    expect(validateEnvelopeJson(env(["TAINTED_PENDING_REVERIFY", "assumption:a-1"], ["LOSSY_COMPRESSION", `bcsha:${"a".repeat(64)}`, "drift:x1"])).errors).toEqual([]);
    expect(validateEnvelopeJson(env(["something went wrong"], [])).errors).toContain("INVALID_TAINT_FLAGS");
    expect(validateEnvelopeJson(env([], ["lower case", "A"])).errors).toContain("INVALID_DRIFT_FLAGS");
  });
});

describe("V-TAX R1 sabotage-red bypasses", () => {
  const T = "packages/overlay/src/types.ts", H = "packages/grounding/src/provisional-holds.ts";
  const has = (d: string, c: string) => checkVocabDrift(d).some((e) => e.startsWith(c));
  for (const [label, to] of [["single-quoted", `| 'ROGUE'`], ["alias", "| Wide"], ["string&{}", "| (string & {})"], ["template", "| `${string}`"], ["Uppercase<string>", "| Uppercase<string>"]] as const)
    test(`open union fails closed: ${label}`, () => { const d = copy(); edit(d, T, '| "BASELINE_BUG_CANDIDATE";', `| "BASELINE_BUG_CANDIDATE" ${to};`); expect(has(d, "VOCAB_OPEN_UNION: NonPassReceiptState")).toBe(true); });
  test("decoy comment declaration + duplicate declaration rejected", () => {
    const d = copy(); edit(d, H, "export type HoldState =", '/** export type HoldState = "ACTIVE" | "RENEWED" | "ESCALATED_EXPIRED" | "RESOLVED_S1" | "DISMISSED"; */\nexport type HoldState =');
    expect(checkVocabDrift(d)).toEqual([]); // comment is stripped, real decl still checked
    const d2 = copy(); edit(d2, H, "export type HoldState =", 'export type HoldState = "ACTIVE";\nexport type HoldState =');
    expect(has(d2, "VOCAB_TS_DRIFT: HoldState")).toBe(true);
    const d3 = copy(); edit(d3, H, /export type HoldState =[^;]*;/, '/* export type HoldState = "ACTIVE" | "RENEWED" | "ESCALATED_EXPIRED" | "RESOLVED_S1" | "DISMISSED"; */ export type HoldState = "ACTIVE";');
    expect(has(d3, "VOCAB_TS_DRIFT: HoldState")).toBe(true);
  });
  test("SQL enum bypasses: comment-split CREATE TYPE, ALTER TYPE ADD VALUE, basename decoy", () => {
    for (const [name, sql] of [["migrations/overlay/0098_a.sql", "CREATE TYPE foo/**/AS ENUM ('a');"], ["migrations/overlay/0098_b.sql", 'CREATE TYPE "my type" AS ENUM (\'a\');'], ["migrations/overlay/0098_c.sql", "ALTER TYPE trust_state ADD VALUE 'X';"], ["migrations/other/0001_init.sql", "CREATE TYPE foo AS ENUM ('a');"]] as const) {
      const d = copy(); mkdirSync(dirname(join(d, name)), { recursive: true }); writeFileSync(join(d, name), sql + "\n");
      expect(has(d, "VOCAB_NEW_SQL_ENUM_FORBIDDEN")).toBe(true);
    }
    const d = copy(); writeFileSync(join(d, "migrations/overlay/0098_d.sql"), "-- CREATE TYPE x AS ENUM\nSELECT 1;\n"); expect(checkVocabDrift(d)).toEqual([]);
  });
  test("renamed provisional_holds constraint still checked (latest wins)", () => {
    const d = copy(); writeFileSync(join(d, "migrations/overlay/0098_e.sql"), "ALTER TABLE provisional_holds DROP CONSTRAINT provisional_holds_status_check;\nALTER TABLE provisional_holds ADD CONSTRAINT renamed_ck CHECK (status IN ('ACTIVE'));\n");
    expect(has(d, "VOCAB_SQL_CHECK_DRIFT")).toBe(true);
  });
  test("append-only ratchet: removing a released code vs base -> VOCAB_REMOVAL_FORBIDDEN", () => {
    const base = copy(), d = copy(); const p = join(base, "schemas/vocab.json"), j = JSON.parse(readFileSync(p, "utf8")); j.hold_states.push("EXTRA_RELEASED"); writeFileSync(p, JSON.stringify(j));
    expect(has(d, "VOCAB_REMOVAL_FORBIDDEN")).toBe(false);
    expect(checkVocabDrift(d, base).some((e) => e.startsWith("VOCAB_REMOVAL_FORBIDDEN: hold_states.EXTRA_RELEASED"))).toBe(true);
    expect(checkVocabDrift(d, d)).toEqual([]);
  });
  test("R2 P1-A: TS scanner sabotage-red (generic+namespace, declare, deferred export, regex-hidden rogue)", () => {
    const REAL = 'export type HoldState = "ACTIVE" | "RENEWED" | "ESCALATED_EXPIRED" | "RESOLVED_S1" | "DISMISSED";';
    for (const [label, from, to] of [
      ["generic+namespace", /export type HoldState =[^;]*;/, `export type HoldState<_ = 0> = string;\nexport namespace Legacy { ${REAL.replace("HoldState", "HoldState")} }`],
      ["declare", /export type HoldState =[^;]*;/, "export declare type HoldState = string;"],
      ["deferred export", /export type HoldState =[^;]*;/, "type HoldState = string; export type { HoldState };"],
      ["regex class", /export type HoldState =[^;]*;/, "const r1 = /[/*]/;\nexport type HoldState = string;"],
      ["regex quote", /export type HoldState =[^;]*;/, "const r2 = /'/;\nexport type HoldState = string;"],
    ] as const) { const d = copy(); edit(d, H, from, to); expect([label, has(d, "VOCAB_OPEN_UNION")]).toEqual([label, true]); }
    const d0 = copy(); edit(d0, H, /export type HoldState =[^;]*;/, `if (x) /export type HoldState = "ACTIVE"|"RENEWED"|"ESCALATED_EXPIRED"|"RESOLVED_S1"|"DISMISSED";'/.test(s); export type HoldState = string; // '`); expect(has(d0, "VOCAB_TS_LEX_ERROR")).toBe(true);
    const d = copy(); edit(d, H, /export type HoldState =[^;]*;/, "export type HoldState = 'x';\nconst r = /unterminated\n"); expect(has(d, "VOCAB_TS_LEX_ERROR")).toBe(true);
  });
  test("R2 P1-B: PG SQL lexer sabotage-red (dollar-quote, E'' escape, lex errors, dropped hold CHECK)", () => {
    const run = (sql: string, code: string) => { const d = copy(); writeFileSync(join(d, "migrations/overlay/0097_x.sql"), sql + "\n"); expect([sql, has(d, code)]).toEqual([sql, true]); };
    run("SELECT $$--$$; CREATE TYPE foo AS ENUM ('a');", "VOCAB_NEW_SQL_ENUM_FORBIDDEN");
    run("SELECT E'\\'--'; ALTER TYPE trust_state ADD VALUE 'X';", "VOCAB_NEW_SQL_ENUM_FORBIDDEN");
    run("/* a /* nested */ still comment */ CREATE TYPE foo AS ENUM ('a');", "VOCAB_NEW_SQL_ENUM_FORBIDDEN");
    run("SELECT $tag$ never closed;", "VOCAB_SQL_LEX_ERROR");
    run("SELECT 'open;", "VOCAB_SQL_LEX_ERROR");
    run("/* open /* nested */", "VOCAB_SQL_LEX_ERROR");
    run("ALTER TABLE provisional_holds DROP CONSTRAINT provisional_holds_status_check;", "VOCAB_SQL_CHECK_DRIFT");
    run("CREATE FUNCTION f() RETURNS void AS $$ BEGIN CREATE TYPE foo AS ENUM ('a'); END $$ LANGUAGE plpgsql; SELECT f();", "VOCAB_NEW_SQL_ENUM_FORBIDDEN");
    run('CREATE TYPE "x;y" AS ENUM (\'a\');', "VOCAB_NEW_SQL_ENUM_FORBIDDEN");
    run("DO $$ BEGIN EXECUTE E'CREATE TYPE foo AS ENUM (\\'a\\')'; END $$;", "VOCAB_NEW_SQL_ENUM_FORBIDDEN");
    run("ALTER TABLE provisional_holds DROP CONSTRAINT weird_name;", "VOCAB_SQL_CHECK_DRIFT");
    const d = copy(); writeFileSync(join(d, "migrations/overlay/0097_ok.sql"), "SELECT $$hello$$, E'it''s', 'CREATE TYPE';\n"); expect(checkVocabDrift(d)).toEqual([]);
  });
  test("R4 P1: dollar bodies / string literals / dropped table cannot spoof provisional_holds CHECK", () => {
    const BAD = "ALTER TABLE provisional_holds DROP CONSTRAINT provisional_holds_status_check;\nALTER TABLE provisional_holds ADD CONSTRAINT bad_ck CHECK (status IN ('ACTIVE','BOGUS'));\n";
    const GOOD = "provisional_holds CHECK (status IN ('ACTIVE','RENEWED','ESCALATED_EXPIRED','RESOLVED_S1','DISMISSED'))";
    for (const spoof of [`SELECT $$${GOOD}$$;`, `SELECT '${GOOD.replace(/'/g, "''")}';`, `DO $f$ BEGIN PERFORM 1; SELECT $$${GOOD}$$; END $f$;`]) {
      const d = copy(); writeFileSync(join(d, "migrations/overlay/0097_a.sql"), BAD); writeFileSync(join(d, "migrations/overlay/0097_b.sql"), spoof + "\n");
      expect([spoof, has(d, "VOCAB_SQL_CHECK_DRIFT")]).toEqual([spoof, true]);
    }
    const d = copy(); writeFileSync(join(d, "migrations/overlay/0097_c.sql"), "DROP TABLE provisional_holds;\nCREATE TABLE provisional_holds (status TEXT);\n"); expect(has(d, "VOCAB_SQL_CHECK_DRIFT")).toBe(true);
    const e = copy(); writeFileSync(join(e, "migrations/overlay/0097_d.sql"), "DO $$ BEGIN EXECUTE 'select 1'; END $$;\n"); expect(has(e, "VOCAB_NEW_SQL_ENUM_FORBIDDEN")).toBe(true);
    const f = copy(); writeFileSync(join(f, "migrations/overlay/0097_e.sql"), "SELECT 'execute';\n"); expect(checkVocabDrift(f)).toEqual([]);
  });
  test("R5 P1/P2: routine bodies, non-dollar code, decoy DDL, unsupported status CHECKs fail closed", () => {
    const GOOD = "'ACTIVE','RENEWED','ESCALATED_EXPIRED','RESOLVED_S1','DISMISSED'";
    const BAD = "ALTER TABLE provisional_holds DROP CONSTRAINT provisional_holds_status_check;\nALTER TABLE provisional_holds ADD CONSTRAINT bad_ck CHECK (status IN ('ACTIVE','BOGUS'));\n";
    const MUT = "ALTER TABLE provisional_holds DROP CONSTRAINT c; ALTER TABLE provisional_holds ADD CONSTRAINT x CHECK (status IN ('ACTIVE','BOGUS'));";
    const run = (sql: string, code: string, pre = "") => { const d = copy(); if (pre) writeFileSync(join(d, "migrations/overlay/0096_pre.sql"), pre); writeFileSync(join(d, "migrations/overlay/0097_x.sql"), sql + "\n"); expect([sql, has(d, code)]).toEqual([sql, true]); };
    const has = (d: string, c: string) => checkVocabDrift(d).some((e) => e.startsWith(c));
    run(`CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ BEGIN ${MUT} END $$; SELECT f();`, "VOCAB_SQL_CHECK_DRIFT"); // P1-A
    run(`DO LANGUAGE 'plpgsql' $$ BEGIN ${MUT} END $$;`, "VOCAB_SQL_CHECK_DRIFT"); // P1-B
    run("DO 'BEGIN EXECUTE ''CREATE TYPE t AS ENUM (A)''; END';", "VOCAB_SQL_LEX_ERROR"); // P1-C
    run("DO E'BEGIN ALTER TABLE provisional_holds DROP CONSTRAINT c; END';", "VOCAB_SQL_LEX_ERROR");
    run("CREATE FUNCTION f() RETURNS void AS 'BEGIN CREATE TYPE t AS ENUM (''A''); END' LANGUAGE plpgsql;", "VOCAB_SQL_LEX_ERROR");
    run(`DO $$ BEGIN RETURN; ALTER TABLE provisional_holds ADD CONSTRAINT c CHECK (status IN (${GOOD})); END $$;`, "VOCAB_SQL_CHECK_DRIFT", BAD); // P1-D
    run(`CREATE TABLE IF NOT EXISTS provisional_holds (status text CHECK (status IN (${GOOD})));`, "VOCAB_SQL_CHECK_DRIFT", BAD);
    run(`CREATE TABLE decoy (h int REFERENCES provisional_holds, status text CHECK (status IN (${GOOD})));`, "VOCAB_SQL_CHECK_DRIFT", BAD);
    run("ALTER TABLE provisional_holds DROP status;", "VOCAB_SQL_CHECK_DRIFT"); // P2-1
    run(`ALTER TABLE provisional_holds ADD CONSTRAINT extra CHECK ("status" <> 'DISMISSED');`, "VOCAB_SQL_CHECK_DRIFT"); // P2-2
  });
  test("R6: fail-closed provisional_holds allowlist + U& / non-dollar routine rejection", () => {
    const GOOD = "'ACTIVE','RENEWED','ESCALATED_EXPIRED','RESOLVED_S1','DISMISSED'", G4 = "migrations/overlay/0004_engine_wiring.sql", L4 = "'ACTIVE', 'ESCALATED_EXPIRED', 'RENEWED', 'RESOLVED_S1', 'DISMISSED'";
    const run = (sql: string, code: string) => { const d = copy(); writeFileSync(join(d, "migrations/overlay/0097_x.sql"), sql + "\n"); expect([sql, has(d, code)]).toEqual([sql, true]); };
    run(`ALTER TABLE provisional_holds ADD CONSTRAINT narrow CHECK (status IN ('ACTIVE'));\nALTER TABLE provisional_holds ADD CONSTRAINT good CHECK (status IN (${GOOD}));`, "VOCAB_SQL_CHECK_DRIFT"); // NP1-1
    const d1 = copy(); edit(d1, G4, `status IN (${L4})`, `status IN (${L4}) AND status <> 'DISMISSED'`); expect(has(d1, "VOCAB_SQL_CHECK_DRIFT")).toBe(true);
    run("DO LANGUAGE $l$plpgsql$l$ 'BEGIN EXECUTE ''CREATE TYPE t AS ENUM (A)''; END';", "VOCAB_SQL_LEX_ERROR"); // NP1-2
    run("CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS'BEGIN CREATE TYPE t AS ENUM (''A''); END';", "VOCAB_SQL_LEX_ERROR");
    run("CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS U&'BEGIN END';", "VOCAB_SQL_LEX_ERROR");
    run(`CREATE SCHEMA d; CREATE TABLE d.provisional_holds (status text CHECK (status IN (${GOOD})));`, "VOCAB_SQL_CHECK_DRIFT"); // NP1-3
    run("DROP TABLE decoy, provisional_holds; CREATE TABLE provisional_holds (id int, status text);", "VOCAB_SQL_CHECK_DRIFT"); // NP1-4
    run('ALTER TABLE U&"provisional\\005fholds" DROP CONSTRAINT c;', "VOCAB_SQL_LEX_ERROR"); // NP1-5
    const d2 = copy(); edit(d2, G4, L4, "'ACTIVE', 'BOGUS'"); expect(has(d2, "VOCAB_SQL_CHECK_DRIFT")).toBe(true); // P2-d
  });
  test("R7: non-ASCII dollar tags, nested non-dollar routines, CHECK token parity, released-file immutability", () => {
    const G2 = "migrations/overlay/0002_operational_tables.sql", G4 = "migrations/overlay/0004_engine_wiring.sql", G5 = "migrations/overlay/0005_hosted_hardening.sql";
    const run = (sql: string, code: string) => { const d = copy(); writeFileSync(join(d, "migrations/overlay/0097_x.sql"), sql + "\n"); expect([sql, has(d, code)]).toEqual([sql, true]); };
    const bare = (f: string, from: string | RegExp, to: string) => { const d = copy(); rmSync(join(d, "migrations/RELEASED")); edit(d, f, from, to); return d; }; // without the ledger only structure/pins can catch it
    run("SELECT $é$ ' $é$; ALTER TABLE provisional_holds DROP CONSTRAINT provisional_holds_status_check; SELECT $é$ ' $é$;", "VOCAB_SQL_LEX_ERROR"); // P1-A: body `'` is lexed, unterminated -> fail closed (was a silent quote desync)
    run("SELECT $é$ x $é$; ALTER TABLE provisional_holds DROP CONSTRAINT provisional_holds_status_check; SELECT $é$ y $é$;", "VOCAB_SQL_CHECK_DRIFT"); // well-formed non-ASCII tags: DROP is a real statement
    run("SELECT $x;", "VOCAB_SQL_LEX_ERROR");
    const ok = copy(); writeFileSync(join(ok, "migrations/overlay/0097_ok.sql"), "SELECT $1, $2, $é$x$é$;\n"); expect(checkVocabDrift(ok)).toEqual([]);
    run("DO $$ BEGIN CREATE FUNCTION g() RETURNS void LANGUAGE plpgsql AS 'BEGIN ALTER TABLE provisional_holds DROP CONSTRAINT provisional_holds_status_check; END'; PERFORM g(); END $$;", "VOCAB_SQL_LEX_ERROR"); // P1-B
    run("SELECT format('%s', 'provisional_holds');", "VOCAB_SQL_CHECK_DRIFT");
    expect(has(bare(G4, /CHECK \(\n(\s+status IN)/, "CHECK ((status <> 'DISMISSED')) CHECK (\n$1"), "VOCAB_SQL_CHECK_DRIFT")).toBe(true); // P1-C nested parens / token parity
    const d4 = copy(); edit(d4, G4, "DROP CONSTRAINT IF EXISTS provisional_holds_status_check;", "DROP CONSTRAINT IF EXISTS provisional_holds_status_check; ALTER TABLE provisional_holds ADD CONSTRAINT narrow CHECK ((status <> 'DISMISSED'));"); expect(has(d4, "VOCAB_SQL_CHECK_DRIFT")).toBe(true);
    expect(has(bare(G5, "ALTER COLUMN allowed_humans", "DROP CONSTRAINT provisional_holds_status_check,\n  ALTER COLUMN allowed_humans"), "VOCAB_SQL_CHECK_DRIFT")).toBe(true);
    expect(has(bare(G5, "ALTER COLUMN allowed_humans", "ALTER COLUMN status TYPE narrow_dom,\n  ALTER COLUMN allowed_humans"), "VOCAB_SQL_CHECK_DRIFT")).toBe(true);
    expect(has(bare(G2, "mode                 text NOT NULL CHECK", "mode text NOT NULL CONSTRAINT extra CHECK (status <> 'DISMISSED') CHECK"), "VOCAB_SQL_CHECK_DRIFT")).toBe(true);
    for (const f of [G2, G4, G5, "migrations/overlay/0001_init.sql"]) { const d = copy(); writeFileSync(join(d, f), readFileSync(join(d, f), "utf8") + "\n-- x\n"); expect([f, has(d, "VOCAB_SQL_CHECK_DRIFT")]).toEqual([f, true]); }
    const d5 = copy(); rmSync(join(d5, "migrations/RELEASED")); writeFileSync(join(d5, G5), readFileSync(join(d5, G5), "utf8") + "\n-- x\n"); expect(has(d5, "VOCAB_SQL_CHECK_DRIFT: released migration")).toBe(true); // SHA pin without ledger
  });
  test("R8: E'' routine bodies, trailing DROP on 0004, ledger append-only/strict, structural messages", () => {
    const G2 = "migrations/overlay/0002_operational_tables.sql", G4 = "migrations/overlay/0004_engine_wiring.sql", G5 = "migrations/overlay/0005_hosted_hardening.sql";
    const errsOf = (d: string, base?: string) => checkVocabDrift(d, base);
    const lex = (d: string) => errsOf(d).some((e) => e.startsWith("VOCAB_SQL_LEX_ERROR"));
    const w = (sql: string) => { const d = copy(); writeFileSync(join(d, "migrations/overlay/0097_x.sql"), sql + "\n"); return d; };
    expect(lex(w("CREATE FUNCTION g() RETURNS void LANGUAGE plpgsql SET search_path = $$public$$ AS E'BEGIN ALTER TABLE provisional\\x5fholds DROP CONSTRAINT provisional\\x5fholds\\x5fstatus\\x5fcheck; END'; SELECT g();"))).toBe(true);
    expect(lex(w("SELECT E'a\\\\b';"))).toBe(true);
    expect(lex(w("SET standard_conforming_strings = off;"))).toBe(true);
    expect(errsOf(w("DO $$ BEGIN PERFORM 1; END $$ LANGUAGE plpgsql;"))).toEqual([]);
    const d = copy(); rmSync(join(d, "migrations/RELEASED")); writeFileSync(join(d, G4), readFileSync(join(d, G4), "utf8") + "\nALTER TABLE provisional_holds DROP CONSTRAINT provisional_holds_status_check;\n");
    const r = errsOf(d); expect(r.some((e) => e.includes(`released migration ${G4} hash mismatch`))).toBe(true); expect(r.some((e) => e.includes("exactly one DROP CONSTRAINT before the single ADD CONSTRAINT"))).toBe(true);
    const base = copy(), del = copy(); rmSync(join(del, "migrations/RELEASED")); expect(errsOf(del, base).some((e) => e.includes("append-only violation"))).toBe(true);
    const alt = copy(), lp = join(alt, "migrations/RELEASED"); writeFileSync(lp, readFileSync(lp, "utf8").replace(/^[0-9a-f]{64}/m, "0".repeat(64))); expect(errsOf(alt, base).some((e) => e.includes("append-only violation"))).toBe(true);
    const bad = copy(); writeFileSync(join(bad, "migrations/RELEASED"), readFileSync(join(bad, "migrations/RELEASED"), "utf8") + "garbage line\n"); expect(errsOf(bad)).toContain("VOCAB_SQL_CHECK_DRIFT: invalid RELEASED line");
    const crlf = copy(), cp = join(crlf, "migrations/RELEASED"); writeFileSync(cp, readFileSync(cp, "utf8").replace(/\n/g, "\r\n")); expect(errsOf(crlf)).toEqual([]);
    const s2 = copy(); rmSync(join(s2, "migrations/RELEASED")); edit(s2, G2, "mode                 text NOT NULL CHECK", "mode text NOT NULL CONSTRAINT extra CHECK (status <> 'DISMISSED') CHECK"); expect(errsOf(s2).some((e) => e.includes(`${G2} provisional_holds is not the single released CREATE TABLE with exactly 2 CHECKs`))).toBe(true);
    const s5 = copy(); rmSync(join(s5, "migrations/RELEASED")); edit(s5, G5, "ALTER COLUMN allowed_humans", "ALTER COLUMN status TYPE narrow_dom,\n  ALTER COLUMN allowed_humans"); expect(errsOf(s5).some((e) => e.includes(`unexpected DDL/CHECK on provisional_holds in ${G5}`))).toBe(true);
  });
  test("R9: backslash in any literal, set_config, routine bodies, duplicate RELEASED", () => {
    const lex = (d: string) => checkVocabDrift(d).some((e) => e.startsWith("VOCAB_SQL_LEX_ERROR"));
    const w = (...sqls: string[]) => { const d = copy(); sqls.forEach((q, k) => writeFileSync(join(d, `migrations/overlay/${String(97 + k).padStart(4, "0")}_${"ab"[k]}.sql`), q + "\n")); return d; };
    const A = "SELECT set_config('standard_conforming' || '_strings', 'off', false);";
    const B = "SELECT 'a\\''; DO $b$BEGIN EXECUTE $q$ALTER TABLE provisional$q$ || $q$_holds DROP CONSTRAINT provisional$q$ || $q$_holds_status_check$q$; END$b$; --';";
    expect(lex(w(A, B))).toBe(true);
    expect(lex(w(A))).toBe(true);
    expect(lex(w(B))).toBe(true);
    expect(lex(w("SELECT 'a\\b';"))).toBe(true);
    expect(lex(w("SELECT 1 \\gexec"))).toBe(true);
    expect(lex(w("SELECT name FROM pg_settings;"))).toBe(true);
    expect(lex(w("CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS E'BEGIN NULL; END';"))).toBe(true);
    expect(lex(w("CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql SET x = $$v$$ AS 'BEGIN NULL; END';"))).toBe(true);
    const d = copy(), lp = join(d, "migrations/RELEASED"); writeFileSync(lp, readFileSync(lp, "utf8") + readFileSync(lp, "utf8").split("\n").find((l) => /^[0-9a-f]{64} /.test(l)) + "\n");
    expect(checkVocabDrift(d)).toContain("VOCAB_SQL_CHECK_DRIFT: duplicate RELEASED entry");
  });
});
