import test from "node:test";
import assert from "node:assert/strict";
import { createPostgresPoolOptions, createPostgresRateLimiter, createRuntime } from "./runtime.js";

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
  const payload = JSON.parse(result.body);
  assert.equal(payload.status, "not_ready");
  assert.deepEqual(payload.capabilities, {
    documentStorage: false,
    malwareScanning: false,
    documentUploads: false,
    documentAutomaticRelease: false
  });
});

test("runtime rejects unknown storage providers instead of falling back to a legacy adapter", () => {
  const pool = { query: async () => ({ rowCount: 0, rows: [] }), connect: async () => ({ query: async () => ({ rows: [] }), release() {} }) };
  const env = {
    PII_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString("base64"),
    PII_LOOKUP_HMAC_KEY: Buffer.alloc(32, 2).toString("base64"),
    DOCUMENT_STORAGE_PROVIDER: "unknown_s3"
  };
  assert.throws(() => createRuntime({ pool, env }), /DOCUMENT_STORAGE_PROVIDER_UNSUPPORTED/);
});

test("runtime selects Selectel explicitly and fails closed when its credentials are incomplete", () => {
  const pool = { query: async () => ({ rowCount: 0, rows: [] }), connect: async () => ({ query: async () => ({ rows: [] }), release() {} }) };
  const env = {
    PII_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString("base64"),
    PII_LOOKUP_HMAC_KEY: Buffer.alloc(32, 2).toString("base64"),
    DOCUMENT_STORAGE_PROVIDER: "selectel_s3"
  };
  assert.throws(() => createRuntime({ pool, env }), /DOCUMENT_STORAGE_CONFIGURATION_INCOMPLETE/);
});

test("runtime refuses to enable ClamAV unless a configured S3 quarantine stream is available", () => {
  const pool = { query: async () => ({ rowCount: 0, rows: [] }), connect: async () => ({ query: async () => ({ rows: [] }), release() {} }) };
  const env = {
    PII_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString("base64"),
    PII_LOOKUP_HMAC_KEY: Buffer.alloc(32, 2).toString("base64"),
    DOCUMENT_SCANNER_PROVIDER: "clamav",
    CLAMAV_HOST: "clamav.internal"
  };
  assert.throws(() => createRuntime({ pool, env }), /DOCUMENT_SCANNER_STORAGE_STREAM_UNAVAILABLE/);
});

test("PostgreSQL rate limiter prunes buckets older than 24 hours on a ten-minute boundary", async () => {
  const calls = [];
  const pool = { query: async (sql, params) => {
    calls.push({sql,params});
    return sql.startsWith("delete from api_rate_limits") ? {rowCount:3,rows:[]} : {rowCount:1,rows:[{hits:1}]};
  }};
  const limiter = createPostgresRateLimiter({pool,security,clock:()=>new Date("2026-12-08T10:20:33.000Z")});
  assert.equal(await limiter.allow("127.0.0.1","/auth/login"),true);
  assert.match(calls[0].sql,/delete from api_rate_limits where bucket_start < \$1::timestamptz - interval '24 hours'/i);
  assert.equal(calls[0].params[0],"2026-12-08T10:20:00.000Z");
  assert.match(calls[1].sql,/insert into api_rate_limits/i);
});

test("PostgreSQL rate limiter skips retention scan between ten-minute boundaries", async () => {
  const calls = [];
  const pool = {query:async(sql,params)=>{calls.push({sql,params});return {rowCount:1,rows:[{hits:1}]};}};
  const limiter=createPostgresRateLimiter({pool,security,clock:()=>new Date("2026-12-08T10:21:33.000Z")});
  assert.equal(await limiter.allow("127.0.0.1","/auth/login"),true);
  assert.equal(calls.length,1);
  assert.match(calls[0].sql,/insert into api_rate_limits/i);
});

test("PostgreSQL rate limiter runs retention cleanup once per boundary and again at the next boundary", async () => {
  const calls = [];
  let now = new Date("2026-12-08T10:20:33.000Z");
  const pool = {
    query: async (sql, params) => {
      calls.push({ sql, params });
      return { rowCount: 1, rows: [{ hits: 1 }] };
    }
  };
  const limiter = createPostgresRateLimiter({ pool, security, clock: () => now });
  await limiter.allow("127.0.0.1", "/auth/login");
  now = new Date("2026-12-08T10:29:59.000Z");
  await limiter.allow("127.0.0.1", "/auth/login");
  now = new Date("2026-12-08T10:30:01.000Z");
  await limiter.allow("127.0.0.1", "/auth/login");
  const cleanup = calls.filter(call => call.sql.startsWith("delete from api_rate_limits"));
  assert.equal(cleanup.length, 2);
  assert.deepEqual(cleanup.map(call => call.params[0]), [
    "2026-12-08T10:20:00.000Z",
    "2026-12-08T10:30:00.000Z"
  ]);
});

test("PostgreSQL rate limiter retries retention cleanup after a failed cleanup query", async () => {
  let cleanupAttempts = 0;
  const pool = {
    query: async sql => {
      if (sql.startsWith("delete from api_rate_limits")) {
        cleanupAttempts += 1;
        if (cleanupAttempts === 1) throw new Error("temporary database failure");
      }
      return { rowCount: 1, rows: [{ hits: 1 }] };
    }
  };
  const limiter = createPostgresRateLimiter({
    pool, security, clock: () => new Date("2026-12-08T10:20:33.000Z")
  });
  await assert.rejects(limiter.allow("127.0.0.1", "/auth/login"), /temporary database failure/);
  assert.equal(await limiter.allow("127.0.0.1", "/auth/login"), true);
  assert.equal(cleanupAttempts, 2);
});

test("PostgreSQL pool preserves EthioDeploy private DATABASE_URL without forcing SSL", () => {
  const options = createPostgresPoolOptions({ DATABASE_URL: "postgres://internal.example/private" });
  assert.equal(options.connectionString, "postgres://internal.example/private");
  assert.equal(Object.hasOwn(options, "ssl"), false);
  assert.equal(options.max, 5);
});

test("PostgreSQL pool verifies the server certificate when a trusted CA is configured", () => {
  const options = createPostgresPoolOptions({
    DATABASE_URL: "postgres://external.example/private?sslmode=require",
    PGSSL_CA: "test trusted CA"
  });
  assert.deepEqual(options.ssl, { ca: "test trusted CA", rejectUnauthorized: true });
});


test("email verification and password recovery routes use the strict authentication rate limit", async () => {
  const calls = [];
  const pool = { query: async (sql, params) => { calls.push({ sql, params }); return { rowCount: 1, rows: [{ hits: 1 }] }; } };
  const limiter = createPostgresRateLimiter({ pool, security, clock: () => new Date("2026-12-11T10:21:00.000Z") });
  for (const path of ["/auth/password/forgot", "/auth/password/reset", "/auth/email/verification/resend", "/auth/email/change"])
    assert.equal(await limiter.allow("127.0.0.1", path), true);
  assert.deepEqual(calls.map(call => call.params[2]), [10, 10, 10, 10]);
});


test("client OTP endpoints receive a stricter shared rate limit", async () => {
  const calls = [];
  const pool = { query: async (sql, params) => { calls.push({ sql, params }); return { rowCount: 1, rows: [{ hits: 1 }] }; } };
  const limiter = createPostgresRateLimiter({ pool, security, clock: () => new Date("2026-12-12T10:21:00.000Z") });
  for (const path of ["/consent/email-otp/request", "/consent/email-otp/verify", "/consent/company-transfer/otp/request"])
    assert.equal(await limiter.allow("127.0.0.1", path), true);
  assert.deepEqual(calls.map(call => call.params[2]), [5, 5, 5]);
});

test("runtime keeps partner and referral personal-data intake disabled unless explicitly enabled",async()=>{
 const pool={query:async()=>({rowCount:1,rows:[{hits:1}]}),connect:async()=>({query:async()=>({rows:[]}),release(){}})};
 const baseEnv={
  PII_ENCRYPTION_KEY:Buffer.alloc(32,1).toString("base64"),
  PII_LOOKUP_HMAC_KEY:Buffer.alloc(32,2).toString("base64")
 };
 const disabled=createRuntime({pool,env:baseEnv});
 const blocked=await disabled({httpMethod:"POST",path:"/partner-applications",headers:{origin:"https://obektika.ru"},body:JSON.stringify({})});
 assert.equal(blocked.statusCode,503);
 assert.equal(JSON.parse(blocked.body).error,"PERSONAL_DATA_INTAKE_DISABLED");
 const enabled=createRuntime({pool,env:{...baseEnv,PERSONAL_DATA_INTAKE_ENABLED:"true"}});
 const validation=await enabled({httpMethod:"POST",path:"/partner-applications",headers:{origin:"https://obektika.ru"},body:JSON.stringify({})});
 assert.equal(validation.statusCode,400);
 assert.equal(JSON.parse(validation.body).error,"VALIDATION_FAILED");
});