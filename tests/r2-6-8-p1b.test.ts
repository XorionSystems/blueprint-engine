import { describe, expect, test } from "bun:test";
import { generateKeyPairSync, sign } from "node:crypto";
import { detectChangePointsHunter, evaluatePairedRegressionGate, seededPrng } from "../packages/shared/src/stats.ts";
import { parseGithubRelease } from "../packages/grounding/src/s1-parsers.ts";
import { personalizedPageRank } from "../packages/query-plane/src/retriever.ts";

const noisy = (n: number, base: number, amp: number, seed: number) => { const r = seededPrng(seed); return Array.from({ length: n }, () => base + (r() - 0.5) * amp); };

describe("R2-6 variance-spike guard", () => {
  test("equal-median tail spike FAILs", () => {
    const baseline = noisy(40, 100, 2, 1);
    const candidate = [...noisy(30, 100, 2, 2), ...Array(10).fill(160)];
    const r = evaluatePairedRegressionGate({ baseline, candidate, budget: 0.1 });
    expect(r.status).toBe("FAIL");
    expect(r.reason).toBe("variance/tail spike exceeds budget");
    expect(r.p95_ratio!).toBeGreaterThan(1.1);
    expect(r.p95_ci95![0]).toBeGreaterThan(1.1);
  });
  test("clean stable series PASSes", () => {
    const r = evaluatePairedRegressionGate({ baseline: noisy(40, 100, 2, 3), candidate: noisy(40, 100, 2, 4), budget: 0.1 });
    expect(r.status).toBe("PASS");
  });
  test("straddling p95 CI is INCONCLUSIVE, never PASS", () => {
    const baseline = noisy(40, 100, 2, 11), candidate = [...noisy(38, 100, 2, 12), 130, 130];
    const r = evaluatePairedRegressionGate({ baseline, candidate, budget: 0.1 });
    expect(r.ci95![1]).toBeLessThanOrEqual(1.1);
    expect(r.p95_ci95![1]).toBeGreaterThan(1.1);
    expect(r.status).toBe("INCONCLUSIVE");
  });
  test("clean shift still FAILs on median", () => {
    expect(evaluatePairedRegressionGate({ baseline: noisy(30, 100, 2, 5), candidate: noisy(30, 140, 2, 6), budget: 0.1 }).reason).toBe("regression exceeds budget");
  });
});

describe("R2-6 Hunter change points", () => {
  test("detects step in noisy series", () => {
    const r = detectChangePointsHunter([...noisy(50, 100, 4, 7), ...noisy(50, 130, 4, 8)]);
    expect(r.ok && r.change_points.length).toBe(1);
    if (r.ok) { expect(Math.abs(r.change_points[0]!.index - 50)).toBeLessThanOrEqual(2); expect(r.change_points[0]!.zero_variance_step).toBe(false); }
  });
  test("zero-stddev step is finite and flagged", () => {
    const r = detectChangePointsHunter([...Array(20).fill(10), ...Array(20).fill(20)]);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.change_points).toHaveLength(1);
      const c = r.change_points[0]!;
      expect(c.index).toBe(20); expect(c.zero_variance_step).toBe(true); expect(Number.isFinite(c.t_stat)).toBe(true);
      expect(c.before_mean).toBe(10); expect(c.after_mean).toBe(20); expect(c.relative_delta).toBe(1);
    }
  });
  test("constant, stationary noise, short -> []; invalid rejected", () => {
    expect(detectChangePointsHunter(Array(30).fill(10))).toEqual({ ok: true, change_points: [] });
    const n = detectChangePointsHunter(noisy(100, 100, 4, 9));
    expect(n.ok && n.change_points).toEqual([]);
    expect(detectChangePointsHunter([1, 2, 3])).toEqual({ ok: true, change_points: [] });
    expect(detectChangePointsHunter([1, NaN, 3])).toEqual({ ok: false, error: "INVALID_SERIES" });
    expect(detectChangePointsHunter([1, Infinity, 3])).toEqual({ ok: false, error: "INVALID_SERIES" });
  });
  test("sparse arrays and invalid options rejected", () => {
    const bad = { ok: false, error: "INVALID_SERIES" }, good = [...Array(20).fill(10), ...Array(20).fill(20)];
    expect(detectChangePointsHunter(new Array(20))).toEqual(bad);
    expect(detectChangePointsHunter(good, { zThreshold: NaN })).toEqual(bad);
    expect(detectChangePointsHunter(good, { zThreshold: 0 })).toEqual(bad);
    expect(detectChangePointsHunter(good, { maxPoints: NaN })).toEqual(bad);
    expect(detectChangePointsHunter(good, { minRelativeDelta: -1 })).toEqual(bad);
    expect(detectChangePointsHunter(good).ok).toBe(true);
  });
  test("multiple steps found sorted", () => {
    const r = detectChangePointsHunter([...Array(15).fill(10), ...Array(15).fill(20), ...Array(15).fill(40)]);
    expect(r.ok && r.change_points.map((c) => c.index)).toEqual([15, 30]);
  });
});

describe("R2-8 DSSE provenance", () => {
  const SHA = "a".repeat(40), D = "b".repeat(64), PT = "application/vnd.in-toto+json";
  const kp = generateKeyPairSync("ed25519");
  const trusted = { k1: kp.publicKey.export({ type: "spki", format: "pem" }) as string };
  const stmt = (digest = D, type = "https://in-toto.io/Statement/v1", pt = "https://slsa.dev/provenance/v1", commit = SHA, subs?: unknown[]) =>
    JSON.stringify({ _type: type, subject: subs ?? [{ name: "a.tgz", digest: { sha256: digest } }], predicateType: pt, predicate: { buildDefinition: { resolvedDependencies: [{ digest: { gitCommit: commit } }] } } });
  const pae = (type: string, p: Buffer) => Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(type)} ${type} ${p.length} `), p]);
  const env = (o: { digest?: string; type?: string; stType?: string; keyid?: string; pt?: string; commit?: string; subs?: unknown[] } = {}) => {
    const payload = Buffer.from(stmt(o.digest, o.stType, o.pt, o.commit, o.subs)), type = o.type ?? PT;
    return { payloadType: type, payload: payload.toString("base64"), signatures: [{ keyid: o.keyid ?? "k1", sig: sign(null, pae(type, payload), kp.privateKey).toString("base64") }] };
  };
  const rel = (dsse?: unknown, verified?: unknown) => JSON.stringify({ tag_name: "v1", commit_sha: SHA, assets: [{ name: "a.tgz", sha256: D }], provenance: { type: "sigstore", ...(verified !== undefined ? { verified } : {}), ...(dsse !== undefined ? { dsse } : {}) } });

  test("caller boolean without DSSE is false (sabotage-red)", () => {
    expect(parseGithubRelease(rel(undefined, true)).provenance_verified).toBe(false);
    expect(parseGithubRelease(rel(undefined, true), { trustedKeys: trusted }).provenance_verified).toBe(false);
    expect(parseGithubRelease(rel(env(), true)).provenance_verified).toBe(false); // no trustedKeys
  });
  test("valid signed envelope verifies (dsse and bundle)", () => {
    expect(parseGithubRelease(rel(env()), { trustedKeys: trusted }).provenance_verified).toBe(true);
    const b = JSON.stringify({ tag_name: "v1", commit_sha: SHA, assets: [{ name: "a.tgz", sha256: D }], provenance: { type: "slsa", bundle: { dsseEnvelope: env() } } });
    expect(parseGithubRelease(b, { trustedKeys: trusted }).provenance_verified).toBe(true);
  });
  test("tampering / untrusted / wrong types all fail closed", () => {
    const t = { trustedKeys: trusted }, ok = env();
    expect(parseGithubRelease(rel({ ...ok, payload: Buffer.from(stmt("c".repeat(64))).toString("base64") }), t).provenance_verified).toBe(false);
    expect(parseGithubRelease(rel(env({ digest: "c".repeat(64) })), t).provenance_verified).toBe(false); // validly signed, unbound digest
    expect(parseGithubRelease(rel(env({ type: "text/plain" })), t).provenance_verified).toBe(false);
    expect(parseGithubRelease(rel(env({ stType: "https://in-toto.io/Statement/v0.1" })), t).provenance_verified).toBe(false);
    expect(parseGithubRelease(rel(env({ keyid: "evil" })), t).provenance_verified).toBe(false);
    expect(parseGithubRelease(rel(env({ keyid: "__proto__" })), t).provenance_verified).toBe(false);
    expect(parseGithubRelease(rel(env({ keyid: "toString" })), t).provenance_verified).toBe(false);
    expect(parseGithubRelease(rel({ ...ok, signatures: [{ keyid: "k1", sig: Buffer.alloc(64).toString("base64") }] }), t).provenance_verified).toBe(false);
    const other = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }) as string;
    expect(parseGithubRelease(rel(ok), { trustedKeys: { k1: other } }).provenance_verified).toBe(false);
    expect(parseGithubRelease(rel(ok), { trustedKeys: { k1: "not a pem" } }).provenance_verified).toBe(false);
  });
  test("Opus R1 closure: every binding is sabotage-red", () => {
    const t = { trustedKeys: trusted }, ok = env(), ver = (json: string, o: typeof t = t) => parseGithubRelease(json, o).provenance_verified;
    const raw = (assets: unknown[], dsse: unknown, type = "sigstore") => JSON.stringify({ tag_name: "v1", commit_sha: SHA, assets, provenance: { type, dsse } });
    expect(() => ver(raw([], ok))).toThrow(); // parser rejects empty assets; verifyDsse also returns false on []
    const two = [{ name: "a.tgz", sha256: D }, { name: "b.tgz", sha256: D }];
    expect(ver(raw(two, ok))).toBe(false); // partial coverage
    expect(ver(raw(two, env({ subs: two.map((a) => ({ name: a.name, digest: { sha256: D } })) })))).toBe(true);
    expect(ver(rel(env({ pt: "https://spdx.dev/Document" })))).toBe(false);
    expect(ver(rel(env({ commit: "d".repeat(40) })))).toBe(false); // replay onto another commit
    expect(ver(rel(ok).replace('"sigstore"', '"gpg"'))).toBe(false);
    expect(ver(rel(env()).replace('"sigstore"', '"slsa"'))).toBe(true);
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" }) as string;
    expect(ver(rel(ok), { trustedKeys: { k1: rsa } })).toBe(false);
  });
  test("oversized envelope fails closed", () => {
    expect(parseGithubRelease(rel({ ...env(), pad: "x".repeat(262_200) }), { trustedKeys: trusted }).provenance_verified).toBe(false);
    expect(parseGithubRelease(rel(env()), { trustedKeys: trusted, maxDsseBytes: 50 }).provenance_verified).toBe(false);
  });
});

describe("Probe 1B personalizedPageRank", () => {
  const E = (from: string, to: string, precision: "COMPILER_EXACT" | "LEXICAL_CANDIDATE" = "COMPILER_EXACT", weight?: number) => ({ from, to, precision, ...(weight !== undefined ? { weight } : {}) });
  test("tight 1-hop outranks peripheral 2-hop leaf; sums to 1", () => {
    const edges = [E("s", "a"), E("s", "b"), E("a", "b"), E("b", "a"), E("a", "s"), E("b", "s"), E("a", "leaf"), E("s", "x")];
    const r = personalizedPageRank([{ id: "s" }], edges);
    const idx = (id: string) => r.findIndex((x) => x.id === id);
    expect(idx("a")).toBeLessThan(idx("leaf")); expect(idx("b")).toBeLessThan(idx("leaf"));
    expect(r.reduce((a, b) => a + b.score, 0)).toBeCloseTo(1, 9);
  });
  test("LEXICAL_CANDIDATE edges ignored (sabotage-red)", () => {
    const sem = personalizedPageRank([{ id: "s" }], [E("s", "a")]);
    const withLex = personalizedPageRank([{ id: "s" }], [E("s", "a"), E("s", "lex", "LEXICAL_CANDIDATE"), E("lex", "s", "LEXICAL_CANDIDATE", 100)]);
    expect(withLex).toEqual(sem);
    expect(withLex.find((x) => x.id === "lex")).toBeUndefined();
  });
  test("ties keep input order; non-integer weights order-independent", () => {
    const edges = [E("s", "a", "COMPILER_EXACT", 0.1), E("s", "b", "COMPILER_EXACT", 0.2), E("s", "c", "COMPILER_EXACT", 0.3), E("a", "c", "COMPILER_EXACT", 0.7), E("b", "c", "COMPILER_EXACT", 0.1)];
    const seeds = [{ id: "s", weight: 0.1 }, { id: "t", weight: 0.2 }, { id: "u", weight: 0.3 }];
    expect(personalizedPageRank(seeds, edges)).toEqual(personalizedPageRank([...seeds].reverse(), [...edges].reverse()));
    expect(personalizedPageRank([{ id: "s" }], []).map((x) => x.id)).toEqual(["s"]);
  });
  test("dangling + cycles deterministic regardless of edge order; clamps", () => {
    const edges = [E("s", "a"), E("a", "b"), E("b", "a"), E("b", "dead")];
    const a = personalizedPageRank([{ id: "s" }, { id: "z", weight: 3 }], edges), b = personalizedPageRank([{ id: "z", weight: 3 }, { id: "s" }], [...edges].reverse());
    expect(a).toEqual(b);
    expect(a.reduce((x, y) => x + y.score, 0)).toBeCloseTo(1, 9);
    expect(personalizedPageRank([{ id: "s" }], edges, { damping: 5, iterations: 9999 }).reduce((x, y) => x + y.score, 0)).toBeCloseTo(1, 9);
    expect(personalizedPageRank([], edges)).toEqual([]);
  });
});
