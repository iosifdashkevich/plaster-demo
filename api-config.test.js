import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const source = fs.readFileSync(new URL("./api-config.js", import.meta.url), "utf8");

function configure(value) {
  const configuredSource = source.split("\n").map((line) =>
    line.startsWith("window.PLASTER_API_BASE =")
      ? "window.PLASTER_API_BASE = " + JSON.stringify(value) + ";"
      : line
  ).join("\n");
  const window = {};
  vm.runInNewContext(configuredSource, { window, URL });
  return window;
}

test("empty API endpoint remains disconnected", () => {
  const result = configure("");
  assert.equal(result.PLASTER_API_BASE, "");
  assert.equal(result.PLASTER_API_CONFIG_ERROR, "");
});

test("normalizes a valid HTTPS origin", () => {
  const result = configure("https://api.example.ru/");
  assert.equal(result.PLASTER_API_BASE, "https://api.example.ru");
  assert.equal(result.PLASTER_API_CONFIG_ERROR, "");
});

test("permits HTTP only for loopback development", () => {
  assert.equal(configure("http://localhost:8787").PLASTER_API_BASE, "http://localhost:8787");
  assert.equal(configure("http://127.0.0.1:8080").PLASTER_API_BASE, "http://127.0.0.1:8080");
  assert.equal(configure("http://api.example.ru").PLASTER_API_BASE, "");
});

test("rejects malformed, credentialed, path-based and query-based endpoints", () => {
  for (const value of [
    "not-a-url",
    "https://user:pass@api.example.ru",
    "https://api.example.ru/backend",
    "https://api.example.ru?token=secret",
    "https://api.example.ru#fragment",
    "ftp://api.example.ru"
  ]) {
    const result = configure(value);
    assert.equal(result.PLASTER_API_BASE, "", value);
    assert.ok(result.PLASTER_API_CONFIG_ERROR, value);
  }
});
