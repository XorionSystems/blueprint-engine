import { describe, expect, test } from "bun:test";
import { evaluateContractPacks } from "../packages/governance/src/contract-packs.ts";

describe("P5-Live cold-start guards: test-path exclusion & SQL dialect gating", () => {
  test("excludes test/spec/fixture/mock paths by default", () => {
    const testFiles = [
      { path: "tests/billing/stripe-webhook.test.ts", text: 'import Stripe from "stripe"; export function webhook() {}' },
      { path: "src/app/__tests__/client.spec.tsx", text: '"use client";\nimport "server-only";' },
      { path: "pkg/sql/001_test.sql", text: "SET search_path = public;" },
      { path: "queries/0_stateless/02999_test.sql", text: "SET max_threads = 4; SELECT 1;" },
      { path: "tests/test_db.py", text: "import sqlite3\ncur = sqlite3.connect(':memory:')" },
      { path: "internal/db/pool_test.go", text: 'db.Exec("SET search_path TO public")' },
      { path: "fixtures/iam.json", text: '{"Action": "*"}' },
      { path: "src/abi/spsc_test.cpp", text: 'extern "C" std::string f(); // SPSC' },
    ];
    expect(evaluateContractPacks(testFiles)).toEqual([]);
  });

  test("includeTests: true opts back into scanning test files", () => {
    const testFile = [{ path: "tests/webhook.test.ts", text: 'import Stripe from "stripe"; export function webhook() {}' }];
    const hits = evaluateContractPacks(testFile, ["stripe-webhook-idempotency"], { includeTests: true });
    expect(hits.length).toBeGreaterThan(0);
  });

  test("pg-pgbouncer-tx does NOT fire on ClickHouse / MySQL / Snowflake .sql files", () => {
    const nonPg = [
      {
        path: "db/events.sql",
        text: "SET allow_experimental_object_type = 1;\nCREATE TABLE events (id UInt64) ENGINE = MergeTree() ORDER BY id;",
      },
      {
        path: "db/query.sql",
        text: "SET max_threads = 2;\nSELECT id FROM events FORMAT JSONEachRow;",
      },
      {
        path: "db/ch_settings.sql",
        text: "SELECT count() FROM t SETTINGS optimize_on_insert = 1;\nSET mutations_sync = 1;",
      },
      {
        path: "db/mysql_init.sql",
        text: "SET FOREIGN_KEY_CHECKS = 0;\nCREATE TABLE users (id INT AUTO_INCREMENT PRIMARY KEY) ENGINE = InnoDB;",
      },
      {
        path: "db/snowflake.sql",
        text: "USE WAREHOUSE ANALYTICS_WH;\nSET my_var = 42;",
      },
    ];
    expect(evaluateContractPacks(nonPg, ["pg-pgbouncer-tx"])).toEqual([]);
  });

  test("pg-pgbouncer-tx STILL fires on genuine Postgres .sql files", () => {
    const pg = [
      { path: "migrations/001_tenant.sql", text: "SET app.tenant_id = 't1';" },
      { path: "migrations/002_lock.sql", text: "SELECT pg_advisory_lock(42);" },
      { path: "migrations/003_search.sql", text: "set search_path to app;" },
    ];
    expect(evaluateContractPacks(pg, ["pg-pgbouncer-tx"]).length).toBe(3);
  });

  test("repoStacks hint skips pg-pgbouncer-tx when repo does not use Postgres", () => {
    const ambiguous = [{ path: "db/session.sql", text: "SET foo = 'bar';" }];
    expect(evaluateContractPacks(ambiguous, ["pg-pgbouncer-tx"], { repoStacks: ["clickhouse"] })).toEqual([]);
    expect(evaluateContractPacks(ambiguous, ["pg-pgbouncer-tx"], { repoStacks: ["postgres"] }).length).toBe(1);
    expect(evaluateContractPacks(ambiguous, ["pg-pgbouncer-tx"], { repoStacks: ["supabase"] }).length).toBe(1);
  });
});
