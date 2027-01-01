import { describe, expect, test } from "bun:test";
import { evaluateContractPacks, stripComments } from "../packages/governance/src/contract-packs.ts";

const run = (pack: string, path: string, text: string) => evaluateContractPacks([{ path, text }], [pack]).map((f) => `${f.pack}:${f.rule}`);
const PG = "pg-pgbouncer-tx", ST = "stripe-webhook-idempotency", AWS = "aws-iam-ddb-eb", RX = "react-next-boundary";

describe("packs rigor: bad fixtures fail with exact pack@rule", () => {
  test("pg-pgbouncer-tx no-session-state", () => {
    const id = `${PG}@1.0.0:no-session-state`;
    for (const [p, t] of [
      ["a.sql", "SET app.tenant_id = 't1';"], ["a.ts", "db.query(`SET app.tenant_id = '${tid}'`)"], ["a.go", 'db.Exec("SET search_path TO public")'],
      ["a.py", "cur.execute('SET work_mem = 1')"], ["a.sql", "SET SESSION statement_timeout = 5;"], ["a.sql", "CREATE TEMP TABLE x(a int);"], ["a.sql", "CREATE TEMPORARY TABLE x(a int);"],
      ["a.sql", "RESET ALL;"], ["a.sql", "DEALLOCATE ALL;"], ["a.sql", "DEALLOCATE p1;"], ["a.sql", "LISTEN chan;"], ["a.sql", "select pg_advisory_lock (1)"],
    ] as const) expect([p, t, run(PG, p, t)]).toEqual([p, t, [id]]);
  });
  test("stripe verify-signature + dedupe-event-id (comment spoofs still fail)", () => {
    const ver = `${ST}@1.0.0:verify-signature`, ded = `${ST}@1.0.0:dedupe-event-id`;
    expect(run(ST, "bad_stripe.ts", "const stripe = 1; export function webhook(body) { return { ok: true, id: body.id }; }")).toEqual([ver, ded]);
    expect(run(ST, "wh.ts", "// TODO: constructEvent, check event.id seen\nconst stripe = 1; function webhook(){}")).toEqual([ver, ded]);
    expect(run(ST, "wh.ts", "stripe webhook constructEvent(); return { id: ev.id }")).toEqual([ded]);
    expect(run(ST, "stripe-webhook.ts", "constructEvent(); /* seen.has(event.id) */")).toEqual([ded]);
  });
  test("aws putevents-failed (camelCase + comment spoof)", () => {
    const id = `${AWS}@1.0.0:putevents-failed`;
    expect(run(AWS, "e.ts", "await eb.putEvents(x)")).toEqual([id]);
    expect(run(AWS, "e.ts", "await client.send(new PutEventsCommand(x))")).toEqual([id]);
    expect(run(AWS, "e.ts", "await eb.putEvents(x) // FailedEntryCount\n/* FailedEntryCount */")).toEqual([id]);
    expect(run(AWS, "e.py", "eb.PutEvents(Entries=e)")).toEqual([id]);
  });
  test("react client-server-leak", () => {
    const id = `${RX}@1.0.0:client-server-leak`;
    for (const t of [
      'import { q } from "../server/db"', 'import q from "./server/db"', 'import * as s from "../server/db"', 'import d, { type T } from "../server/db"',
      'import { randomBytes } from "crypto"', 'import cp from "node:child_process"', 'import { Pool } from "pg"', 'import postgres from "postgres"',
      'import { Database } from "bun:sqlite"', 'import fs from "fs/promises"', 'import "fs"', 'const x = require("child_process")', 'import "server-only"', "const k = process.env.SECRET_KEY",
    ]) expect([t, run(RX, "c.tsx", `"use client";\n${t}`)]).toEqual([t, [id]]);
    expect(run(RX, "c.tsx", '"use client"\n// import "server-only"\nexport const a = 1')).toEqual([]);
  });
});

describe("packs rigor: benign fixtures pass with 0 findings", () => {
  test("pg", () => {
    for (const [p, t] of [
      ["a.sql", "SET LOCAL app.tenant_id = 't1';"], ["a.ts", "db.query(\"SELECT set_config('app.tenant_id', $1, true)\")"], ["a.ts", "const s = new Set(); const set = 1; map.set(k, v);"],
      ["a.ts", 'res.setHeader("Set-Cookie", c)'], ["a.ts", "// SET app.tenant_id = 'x'\n/* SET a = 1 */"], ["a.sql", "-- SET app.tenant_id = 'x'\nselect 1;"], ["a.sql", "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;"],
      ["a.sql", "UPDATE t SET col = 1 WHERE id = 2"], ["a.sql", "select pg_advisory_xact_lock(1)"],
    ] as const) expect([p, t, run(PG, p, t)]).toEqual([p, t, []]);
  });
  test("stripe", () => {
    expect(run(ST, "price.ts", "import Stripe from 'stripe'; export const fmt = (c) => c / 100;")).toEqual([]);
    expect(run(ST, "checkout.tsx", "const stripe = loadStripe(k); // webhook elsewhere")).toEqual([]);
    expect(run(ST, "good_stripe.ts", "const ev = stripe.webhooks.constructEvent(b, s, k); if (seen.has(ev.id)) return { deduped: true }; seen.add(ev.id);")).toEqual([]);
    expect(run(ST, "wh.ts", "stripe webhook constructEvent(); INSERT INTO processed_events")).toEqual([]);
    expect(run(ST, "wh.ts", "stripe webhook constructEvent(); INSERT INTO t VALUES (1) ON CONFLICT DO NOTHING")).toEqual([]);
  });
  test("aws", () => {
    expect(run(AWS, "e.ts", "const r = await eb.putEvents(x); if (r.FailedEntryCount) throw 1;")).toEqual([]);
    expect(run(AWS, "e.ts", "const r = await c.send(new PutEventsCommand(x)); r.FailedEntryCount")).toEqual([]);
  });
  test("react", () => {
    for (const t of [
      'import type { DbRow } from "../server/db";', 'import { type DbRow } from "../server/db";', 'import { type A, type B } from "../server/db";', "const n = process.env.NEXT_PUBLIC_APP_NAME",
      "const e = process.env.NODE_ENV", 'import { useState } from "react";', 'import type { Pool } from "pg";', 'import { x } from "./servers/db";',
    ]) expect([t, run(RX, "c.tsx", `"use client";\n${t}`)]).toEqual([t, []]);
    expect(run(RX, "s.ts", 'import { q } from "../server/db"')).toEqual([]);
  });
  test("stripComments is linear and string-aware", () => {
    expect(stripComments('a = "http://x" // c\nb')).toBe('a = "http://x"  \nb');
    const big = "SET x ".repeat(50000) + ";" + " ".repeat(50000);
    const t0 = performance.now(); run(PG, "a.sql", big); stripComments(big.repeat(4)); expect(performance.now() - t0).toBeLessThan(2000);
  });
});

describe("packs rigor R2: ReDoS, plain-English FPs, regex-literal spoofing, stripe signals", () => {
  const LEAK = `${RX}@1.0.0:client-server-leak`, NS = `${PG}@1.0.0:no-session-state`;
  test("clientLeak is linear on unclosed import braces", () => {
    for (const t of ['"use client"\n' + "import {".repeat(32768), '"use client"\n' + "import a,{".repeat(32768)]) {
      const t0 = performance.now(); run(RX, "c.tsx", t); expect(performance.now() - t0).toBeLessThan(200);
    }
  });
  test("pg: plain English is benign in non-.sql; SQL still flagged", () => {
    for (const p of ["a.tsx", "a.ts", "a.cpp"]) for (const t of ["<button>Reset all</button>", 'toast("Set status to active")', '"Set up to 5 users"', '"Failed to deallocate buffer"', '"Listen to podcasts"'])
      expect([p, t, run(PG, p, t)]).toEqual([p, t, []]);
    expect(run(PG, "a.sql", "set search_path to x;")).toEqual([NS]);
    expect(run(PG, "a.ts", "db.query(`SET app.tenant_id = '${tid}'`)")).toEqual([NS]);
    expect(run(PG, "a.ts", "await db.query('select pg_advisory_LOCK(1)')")).toEqual([NS]);
  });
  test("regex literals cannot spoof comments", () => {
    for (const re of ["/\\/*$/", "/\\/\\//", "/[/*]/g"])
      expect([re, run(RX, "c.tsx", `"use client";\nconst t = (s: string) => s.replace(${re}, "");\nconst k = process.env.SECRET_KEY;`)]).toEqual([re, [LEAK]]);
    expect(stripComments("a = 1 // c\nb = x / y / z")).toBe("a = 1  \nb = x / y / z");
    expect(stripComments("q = a // b", false, true)).toBe("q = a // b");
  });
  test("stripe: unsigned handler without the word webhook", () => {
    expect(run(ST, "app/api/stripe/route.ts", 'switch (e.type) { case "checkout.session.completed": break; }').includes(`${ST}@1.0.0:verify-signature`)).toBe(true);
    expect(run(ST, "app/api/stripe/route.ts", 'const ev = stripe.webhooks.constructEvent(b,s,k); case "checkout.session.completed"; seen.has(ev.id)')).toEqual([]);
  });
});

describe("packs rigor R3: perf + stripe quoting", () => {
  const ms = (f: () => unknown) => { const t = performance.now(); f(); return performance.now() - t; };
  test("stripComments is linear (no rope flatten)", () => {
    for (const s of ["a/".repeat(131072), "x</".repeat(87381)]) { const d = ms(() => stripComments(s)); console.log(`perf stripComments len=${s.length} ${d.toFixed(1)}ms`); expect(d).toBeLessThan(200); }
  });
  test("evaluateContractPacks big client file is linear", () => {
    const d = ms(() => evaluateContractPacks([{ path: "big.tsx", text: '"use client";\n' + "a/".repeat(131072) }]));
    console.log(`perf evaluateContractPacks ${d.toFixed(1)}ms`); expect(d).toBeLessThan(200);
  });
  test("stripe: event-type literals must be quoted", () => {
    expect(evaluateContractPacks([{ path: "lib/billing.ts", text: 'import Stripe from "stripe"; const stripe = new Stripe(k); export async function due(id: string) { const invoice = await stripe.invoices.retrieve(id); return invoice.amount_due; }' }])).toEqual([]);
    expect(run(ST, "app/api/stripe/route.ts", 'switch (e.type) { case "checkout.session.completed": break; }')).toContain(`${ST}@1.0.0:verify-signature`);
    expect(run(ST, "app/api/stripe/route.ts", 'switch (e.type) { case "invoice.paid": break; }')).toContain(`${ST}@1.0.0:verify-signature`);
  });
  test("stripe: expand paths are not event handlers; handler contexts still flag", () => {
    const pg = (expand: string) => 'import Stripe from "stripe"; const stripe = new Stripe(k); export default async function P({ id }: { id: string }) { const s = await stripe.checkout.sessions.retrieve(id, { expand: [' + expand + '] }); return s.status; }';
    expect(evaluateContractPacks([{ path: "app/success/page.tsx", text: pg('"payment_intent.payment_method"') }])).toEqual([]);
    expect(evaluateContractPacks([{ path: "app/success/page.tsx", text: pg('"customer.subscriptions"') }])).toEqual([]);
    expect(run(ST, "app/api/stripe/route.ts", 'if (event.type === "charge.refunded") {}')).toContain(`${ST}@1.0.0:verify-signature`);
    expect(run(ST, "app/api/stripe/route.ts", 'const handlers = { "invoice.paid": fn }')).toContain(`${ST}@1.0.0:verify-signature`);
  });
  test("code cache is not stale after mutating a reused PackFile", () => {
    const f = { path: "a.ts", text: "// x\nconst a = 1" };
    expect(stripComments(f.text)).not.toContain("// x");
    const g = { path: "app/api/stripe/route.ts", text: '// case "invoice.paid":\nconst a = 1' };
    expect(evaluateContractPacks([g])).toEqual([]);
    g.text = 'switch (e.type) { case "invoice.paid": break; }';
    expect(evaluateContractPacks([g]).length).toBeGreaterThan(0);
  });
});
