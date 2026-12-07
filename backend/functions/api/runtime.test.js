import test from "node:test";
import assert from "node:assert/strict";
import { createPostgresRateLimiter, createRuntime } from "./runtime.js";

const security = { hashOpaque: value => "hash:" + value };
test("PostgreSQL rate limiter uses shared buckets and applies a bounded window", async () => {
  const calls = [];
  const pool = { query: async (sql, params) => { calls.push({sql,params}); return { rowCount: calls.length <= 2 ? 1 : 0 }; } };
  const limiter = createPostgresRateLimiter({ pool, security, clock: () => new Date("2026-12-08T10:01:33.000Z") });
  assert.equal(await limiter.allow("127.0.0.1", "/auth/login"), true);
  assert.equal(await limiter.allow("127.0.0.1", "/auth/login"), true);
  assert.equal(await limiter.allow("127.0.0.1", "/auth/login"), false);
  assert.match(calls[0].sql, /on conflict\(bucket_key,bucket_start\)/i);
  assert.equal(calls[0].params[0], "hash:127.0.0.1|/auth/login");
  assert.equal(calls[0].params[1], "2026-12-08T10:01:00.000Z");
  assert.equal(calls[0].params[2], 10);
  assert.equal(calls[0].sql.includes("127.0.0.1"), false);
});

test("runtime refuses to initialize without a persistent pool", () => {
  assert.throws(() => createRuntime({ pool: null, env: {} }), /POSTGRES_POOL_REQUIRED/);
});

test("runtime wires a persistent repository and reports health only when configured", async () => {
  const pool = { query: async () => ({ rowCount: 0, rows: [] }), connect: async () => ({ query: async () => ({ rows: [] }), release() {} }) };
  const env = {
    PII_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString("base64"),
    PII_LOOKUP_HMAC_KEY: Buffer.alloc(32, 2).toString("base64")
  };
  const handler = createRuntime({ pool, env });
  const result = await handler({ httpMethod: "GET", path: "/health" });
  assert.equal(result.statusCode, 503);
  assert.equal(JSON.parse(result.body).status, "not_ready");
});
