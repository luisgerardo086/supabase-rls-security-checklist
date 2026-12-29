import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateHeaders, summarize } from "../bin/audit-headers.js";

const byId = (checks, id) => checks.find((c) => c.id === id);

test("flags missing headers as failures", () => {
  const checks = evaluateHeaders({}, { https: true });
  assert.equal(byId(checks, "hsts").status, "fail");
  assert.equal(byId(checks, "csp").status, "fail");
  assert.equal(byId(checks, "nosniff").status, "fail");
  assert.equal(byId(checks, "permissions").status, "warn");
  assert.ok(summarize(checks).fail >= 3);
});

test("passes a well-configured response", () => {
  const checks = evaluateHeaders({
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
  }, { https: true });
  const s = summarize(checks);
  assert.equal(s.fail, 0);
  assert.equal(s.warn, 0);
});

test("warns about weak CSP and short HSTS", () => {
  const checks = evaluateHeaders({
    "strict-transport-security": "max-age=600",
    "content-security-policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval'",
  }, { https: true });
  assert.equal(byId(checks, "hsts").status, "warn");
  assert.equal(byId(checks, "csp").status, "warn");
  assert.match(byId(checks, "csp").detail, /unsafe-inline/);
});

test("flags wildcard CORS with credentials", () => {
  const checks = evaluateHeaders({
    "access-control-allow-origin": "*",
    "access-control-allow-credentials": "true",
  });
  assert.equal(byId(checks, "cors").status, "fail");
});

test("flags plain HTTP", () => {
  const checks = evaluateHeaders({}, { https: false });
  assert.equal(byId(checks, "https").status, "fail");
});
