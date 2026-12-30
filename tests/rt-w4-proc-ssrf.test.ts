import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { buildEvidenceEnvelope, isPrivateOrReservedIpv6 } from "../packages/grounding/src/s2-exa-broker.ts";
import { spawnIsolatedGroup } from "../packages/shared/src/proc.ts";

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ESRCH") return false;
    throw err;
  }
  // A SIGKILLed orphan is a zombie until init reaps it; it is no longer running.
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    return stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3) !== "Z";
  } catch {
    return false;
  }
}

async function expectDeadSoon(pid: number) {
  expect(Number.isInteger(pid) && pid > 0).toBe(true);
  // SIGKILL is sent before spawnIsolatedGroup resolves; the kernel finishes it (and init reaps the zombie)
  // within scheduler latency, so poll briefly. Pre-fix, `sleep 30` stays running and this times out.
  const deadline = Date.now() + 1_000;
  let esrch = false;
  while (Date.now() < deadline) {
    if (!isAlive(pid)) {
      try {
        process.kill(pid, 0);
      } catch (err) {
        esrch = (err as NodeJS.ErrnoException).code === "ESRCH";
      }
      if (esrch) break;
    }
    await Bun.sleep(2);
  }
  expect(esrch).toBe(true);
}

describe("RT-W4-BP-01 proc.ts reaps -pgid on every settle path", () => {
  test("normal exit (0) with a stdio-detached grandchild: grandchild is killed when the call resolves", async () => {
    const res = await spawnIsolatedGroup("sh", ["-c", "sleep 30 </dev/null >/dev/null 2>&1 & echo $!"], { timeoutMs: 10_000 });
    expect(res.exitCode).toBe(0);
    expect(res.timedOut).toBe(false);
    expect(res.errorCode).toBeNull();
    await expectDeadSoon(Number.parseInt(res.stdout.trim(), 10));
  });

  test("non-zero exit with a stdio-detached grandchild also reaps it", async () => {
    const res = await spawnIsolatedGroup("sh", ["-c", "sleep 30 </dev/null >/dev/null 2>&1 & echo $!; exit 3"], { timeoutMs: 10_000 });
    expect(res.exitCode).toBe(3);
    await expectDeadSoon(Number.parseInt(res.stdout.trim(), 10));
  });

  test("normal exit keeps multi-chunk stdout intact", async () => {
    const script = "for (let i = 0; i < 64; i++) { process.stdout.write(String(i).padStart(4, '0') + 'x'.repeat(8187) + '\\n'); }";
    const res = await spawnIsolatedGroup("bun", ["-e", script], { timeoutMs: 20_000 });
    expect(res.exitCode).toBe(0);
    expect(res.stdoutTruncated).toBe(false);
    const lines = res.stdout.split("\n").filter(Boolean);
    expect(lines.length).toBe(64);
    expect(res.stdoutBuf.length).toBe(64 * 8192);
    lines.forEach((l, i) => expect(l).toBe(String(i).padStart(4, "0") + "x".repeat(8187)));
  });

  test("timeout with a grandchild holding stdout open: timedOut and grandchild killed", async () => {
    const res = await spawnIsolatedGroup("sh", ["-c", "sleep 30 & echo $!; wait"], { timeoutMs: 250 });
    expect(res.timedOut).toBe(true);
    await expectDeadSoon(Number.parseInt(res.stdout.trim(), 10));
  });

  test("spawn error (ENOENT) settles without signalling anything", async () => {
    const res = await spawnIsolatedGroup("no-such-rt-w4-cmd-xyz", [], { timeoutMs: 2_000 });
    expect(res.errorCode).toBe("ENOENT");
    expect(res.exitCode).toBeNull();
  });
});

const base = { verbatim_quote: "q", context_window: "q", dom_anchor: "#a", snapshot: "ok", redirect_chain: [] as string[], fetched_at: "2026-12-29T00:00:00Z" };

const RESERVED_V6 = [
  "::", "::1", "0:0:0:0:0:0:0:1", "0000:0000:0000:0000:0000:0000:0000:0001",
  "::7f00:1", "::8.8.8.8", "::127.0.0.1", // ::/96 IPv4-compatible (deprecated)
  "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:169.254.169.254", "::ffff:a9fe:a9fe", "::ffff:10.0.0.1", "0:0:0:0:0:ffff:c0a8:0101",
  "::ffff:0:127.0.0.1", "::ffff:0:8.8.8.8", // ::ffff:0:0:0/96 IPv4-translated
  "64:ff9b::a9fe:a9fe", "64:ff9b::8.8.8.8", "64:ff9b:1::1", "0064:ff9b:0001::1",
  "100::1", "0100::1", "100:0:0:0:ffff::1",
  "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:0000::1", // Teredo
  "2001:1::1", "2001:2::1", "2001:0002:0000::1", "2001:3::1", "2001:4:112::1",
  "2001:10::1", "2001:1f::1", "2001:20::1", "2001:2f::1", "2001:1ff::1",
  "2001:db8::1", "2001:0db8::1", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
  "2002::1", "2002:7f00:1::1", "2002:ffff::1",
  "3fff::1", "5f00::1",
  "fc00::1", "fd12:3456::1", "fdff::1",
  "fe80::1", "febf::1", "fec0::1", "feff::1",
  "ff00::1", "ff02::1", "ffff::1",
  "4000::1", "e000::1", "1fff::1", // outside 2000::/3
];
const PUBLIC_V6 = ["2606:4700:4700::1111", "2001:4860:4860::8888", "2620:fe::fe", "2a00:1450:4001:81a::200e", "2400:cb00::1", "::ffff:8.8.8.8"];
const MALFORMED_V6 = [
  "fe80::1%eth0", "fe80::1%25eth0", "::1%lo", ":::", "1::2::3", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", ":1:2:3:4:5:6:7",
  "1:2:3:4:5:6:7:", "12345::1", "g::1", "::ffff:256.0.0.1", "::ffff:1.2.3", "::ffff:01.2.3.4", "1.2.3.4::", "::1.2.3.4:5",
  "1:2:3:4:5:6:7::8", "2606:4700:4700::1111 ",
];

describe("RT-W4-BP-01 S2 SSRF guard: exact 8-hextet IPv6 parser + CIDR matcher", () => {
  test("every IANA special-purpose / reserved IPv6 block is rejected (compressed and expanded forms)", () => {
    for (const ip of RESERVED_V6) expect(isPrivateOrReservedIpv6(ip), ip).toBe(true);
  });

  test("malformed literals and zone IDs fail closed", () => {
    for (const ip of MALFORMED_V6) expect(isPrivateOrReservedIpv6(ip), ip).toBe(true);
  });

  test("genuine public IPv6 (and IPv4-mapped public IPv4) stays allowed", () => {
    for (const ip of PUBLIC_V6) expect(isPrivateOrReservedIpv6(ip), ip).toBe(false);
    expect(isPrivateOrReservedIpv6("2606:4700:4700:0000:0000:0000:0000:1111")).toBe(false);
    expect(isPrivateOrReservedIpv6("example.com")).toBe(false); // not IPv6: left to the hostname checks
  });

  test("buildEvidenceEnvelope rejects reserved IPv6 as canonical_url and in redirect_chain", () => {
    for (const ip of RESERVED_V6) {
      expect(() => buildEvidenceEnvelope({ ...base, canonical_url: `https://[${ip}]/x` }), ip).toThrow(/S2_BAD_CANONICAL_URL/);
      expect(
        () => buildEvidenceEnvelope({ ...base, canonical_url: "https://example.com/", redirect_chain: [`https://[${ip}]/x`] }),
        ip,
      ).toThrow(/S2_BAD_REDIRECT_CHAIN/);
    }
    expect(() => buildEvidenceEnvelope({ ...base, canonical_url: "https://[fe80::1%25eth0]/x" })).toThrow(/S2_BAD_CANONICAL_URL/);
  });

  test("buildEvidenceEnvelope allows public IPv6 literals", () => {
    for (const ip of PUBLIC_V6) {
      expect(() => buildEvidenceEnvelope({ ...base, canonical_url: `https://[${ip}]/`, redirect_chain: [`https://[${ip}]/r`] }), ip).not.toThrow();
    }
  });
});
