import test from "node:test";
import assert from "node:assert/strict";
import { createHttpServer } from "./server.js";

test("HTTP adapter forwards method, path, query, headers and body to API handler", async () => {
  const server = createHttpServer(async (event) => ({
    statusCode: 201,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
    body: JSON.stringify({
      method: event.httpMethod,
      path: event.path,
      query: event.queryStringParameters,
      header: event.headers["x-test-header"],
      sourceIp: event.requestContext.identity.sourceIp,
      body: event.body
    })
  }));

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const address = server.address();
    const response = await fetch(`http://127.0.0.1:${address.port}/api/test?status=approved`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-test-header": "forwarded", "x-forwarded-for": "203.0.113.99" },
      body: JSON.stringify({ sample: true })
    });

    assert.equal(response.status, 201);
    assert.deepEqual(await response.json(), {
      method: "POST",
      path: "/api/test",
      query: { status: "approved" },
      header: "forwarded",
      sourceIp: "127.0.0.1",
      body: JSON.stringify({ sample: true })
    });
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});

test("HTTP adapter returns a safe 500 when the API handler throws", async () => {
  const server = createHttpServer(async () => {
    throw new Error("internal test failure");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const address = server.address();
    const response = await fetch(`http://127.0.0.1:${address.port}/health`);
    assert.equal(response.status, 500);
    assert.deepEqual(await response.json(), { error: "INTERNAL_SERVER_ERROR" });
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});


test("HTTP adapter returns 413 for bodies above the configured limit", async () => {
  const server = createHttpServer(async () => {
    throw new Error("Oversized body must not reach the API handler");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const address = server.address();
    const response = await fetch(`http://127.0.0.1:${address.port}/api/test`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "x".repeat(20_000)
    });
    assert.equal(response.status, 413);
    assert.deepEqual(await response.json(), { error: "BODY_TOO_LARGE" });
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});
