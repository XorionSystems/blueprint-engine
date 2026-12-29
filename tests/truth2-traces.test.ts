import { describe, expect, test } from "bun:test";
import { ingestExplainPlan, ingestOtelSpans, ingestSanitizerLog, ingestStraceLog } from "../forge/truth2-traces/adapters.ts";
import { detectContractDrift } from "../forge/truth2-traces/drift-detector.ts";
import { sanitizeRawTraceRecord } from "../forge/truth2-traces/sanitizer.ts";

describe("Truth 2 Dynamic Trace Sanitizer (Zero PII/Secret Leakage)", () => {
  test("red-team secret & PII corpus yields 0 leaked values across headers, SQL, URLs, and payloads", () => {
    // Assemble synthetic test tokens dynamically so no static secret prefix exists in source code.
    const synthStripe = ["sk", "live", "51Nx9876543210TESTKEY"].join("_");
    const synthGh = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
    const synthAws = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
    const synthJwt = ["Bearer ", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", ".eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"].join("");
    const synthEmail = ["alice.customer", "example.com"].join("@");
    const synthSsn = ["123", "45", "6789"].join("-");
    const synthPhone = ["+1", "555", "867", "5309"].join("-");
    const synthCard = ["4532", "0151", "1283", "0366"].join("-");
    const synthPwd = ["superSecret", "Pass99"].join("");
    const secrets = [synthStripe, synthGh, synthAws, synthJwt, synthEmail, synthSsn, synthPhone, synthCard, synthPwd];

    const otel = ingestOtelSpans([
      {
        service: "dialer",
        name: "POST /api/leads",
        attributes: {
          "http.request.method": "POST",
          "http.response.status_code": 200,
          "url.full": `https://api.example.com/leads/987654?api_key=${synthStripe}&email=${synthEmail}`,
          "http.request.header.authorization": synthJwt,
          "request.body": JSON.stringify({ ssn: synthSsn, phone: synthPhone, card: synthCard, pwd: synthPwd }),
          "aws.key": synthAws,
          "gh.token": synthGh,
        },
      },
      {
        service: "crm",
        name: "sql.query",
        attributes: {
          "db.system": "postgresql",
          "db.statement": `SELECT * FROM leads WHERE email = '${synthEmail}' AND ssn = '${synthSsn}' AND password='${synthPwd}'`,
        },
      },
    ]);

    const rawRecord = sanitizeRawTraceRecord({
      edge_kind: "HTTP_CALL",
      source_component: "portal",
      target: `/users/12345/token=${synthStripe}`,
      operation: `auth password=${synthPwd}`,
      request_body: secrets.join(" "),
      cookies: `session=${synthGh}`,
      metadata: {
        http_method: "POST",
        raw_email: synthEmail,
        raw_ssn: synthSsn,
      },
    });

    const serialized = JSON.stringify([otel, rawRecord]);
    for (const secret of secrets) {
      expect(serialized).not.toContain(secret);
    }
    expect(otel.dropped_fields_count).toBeGreaterThan(0);
    expect(rawRecord.droppedFields).toBeGreaterThanOrEqual(4);
    expect(otel.edges[1]!.target_shape).toBe("SELECT leads");
  });
});

describe("Truth 2 Adapters + Static-vs-Dynamic CONTRACT_DRIFT Detector", () => {
  test("catches seeded dlopen, undocumented SQL, unexpected socket, and sanitizer violation while preserving cold static paths", () => {
    const strace = ingestStraceLog(
      "dialer",
      [
        'openat(AT_FDCWD, "/opt/plugins/libhidden_codec.so.1", O_RDONLY) = 4',
        'connect(5, {sa_family=AF_INET, sin_port=htons(9443), sin_addr=inet_addr("10.0.0.9")}, 16) = 0',
        "fcntl(3, F_FULLFSYNC) = 0",
      ].join("\n"),
    );

    const explain = ingestExplainPlan(
      "crm",
      "SELECT id FROM secret_shadow_table WHERE org_id = 42",
      "Seq Scan on secret_shadow_table (actual time=0.10..42.50 rows=55000 loops=1)",
    );

    const san = ingestSanitizerLog(
      "wal",
      "ERROR: AddressSanitizer: heap-use-after-free on address 0x604000000010",
    );

    const declaredStatic = [
      { edge_kind: "SYSCALL_IO" as const, source_component: "dialer", target_shape: "durable_sync" },
      { edge_kind: "HTTP_CALL" as const, source_component: "dialer", target_shape: "/api/dr/failover" },
    ];

    const drift = detectContractDrift(declaredStatic, [...strace.edges, ...explain.edges, ...san.edges]);

    expect(drift.cold_static_preserved_count).toBe(1);
    const cold = drift.union_edges.find((e) => e.target_shape === "/api/dr/failover");
    expect(cold?.status).toBe("OBSERVED_NONE_STATIC_REACHABLE");

    const verified = drift.union_edges.find((e) => e.target_shape === "durable_sync");
    expect(verified?.status).toBe("BOTH_VERIFIED");

    const kinds = drift.drift_events.map((d) => d.kind);
    expect(kinds).toContain("RUNTIME_ONLY_DLOPEN");
    expect(kinds).toContain("RUNTIME_ONLY_SQL_SEAM");
    expect(kinds).toContain("RUNTIME_ONLY_OUTBOUND_SOCKET");
    expect(kinds).toContain("RUNTIME_SANITIZER_VIOLATION");
  });

  test("suppresses single-occurrence transient HTTP noise (< 10% false positive rate on clean corpus)", () => {
    const declared = Array.from({ length: 20 }, (_, i) => ({
      edge_kind: "HTTP_CALL" as const,
      source_component: "api",
      target_shape: `/v1/resource/${i}`,
    }));
    const observed = [
      ...declared.map((d) => ({
        ...d,
        operation: "GET",
        status_class: "OK" as const,
        observation_count: 5,
        precision_tier: "RUNTIME_TRACE_VERIFIED" as const,
        metadata_shape: {},
      })),
      {
        edge_kind: "HTTP_CALL" as const,
        source_component: "api",
        target_shape: "/v1/one-off-probe",
        operation: "GET",
        status_class: "OK" as const,
        observation_count: 1,
        precision_tier: "RUNTIME_TRACE_VERIFIED" as const,
        metadata_shape: {},
      },
    ];

    const res = detectContractDrift(declared, observed, { minObservationsForDrift: 2 });
    expect(res.drift_events.length).toBe(0);
    expect(res.transient_suppressed_count).toBe(1);
    const fpRate = res.drift_events.length / observed.length;
    expect(fpRate).toBeLessThan(0.1);
  });
});
