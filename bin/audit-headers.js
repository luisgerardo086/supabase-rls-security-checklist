#!/usr/bin/env node
// audit-headers: checks the HTTP security headers of a URL you own or are authorized to test.
// Usage: node bin/audit-headers.js https://example.com [--json]
import { pathToFileURL } from "node:url";

/** @typedef {{ id: string, header: string, severity: "high"|"medium"|"low", status: "pass"|"warn"|"fail", detail: string }} Check */

const PLACEHOLDER_CSP = /unsafe-eval/i;

/**
 * Evaluates security headers. Pure function so it is easy to test.
 * @param {Headers | Record<string, string>} input
 * @param {{ https?: boolean }} [opts]
 * @returns {Check[]}
 */
export function evaluateHeaders(input, opts = {}) {
  const h = input instanceof Headers ? input : new Headers(input);
  const get = (name) => h.get(name);
  const https = opts.https ?? true;
  /** @type {Check[]} */
  const checks = [];
  const add = (id, header, severity, status, detail) => checks.push({ id, header, severity, status, detail });

  // HTTPS
  add("https", "(scheme)", "high", https ? "pass" : "fail", https ? "Served over HTTPS" : "Not served over HTTPS");

  // HSTS
  const hsts = get("strict-transport-security");
  if (!https) {
    add("hsts", "Strict-Transport-Security", "high", "warn", "Only meaningful over HTTPS");
  } else if (!hsts) {
    add("hsts", "Strict-Transport-Security", "high", "fail", "Missing. Add e.g. max-age=31536000; includeSubDomains");
  } else {
    const maxAge = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? "0");
    if (maxAge < 15552000) add("hsts", "Strict-Transport-Security", "high", "warn", `max-age=${maxAge} is shorter than 180 days`);
    else add("hsts", "Strict-Transport-Security", "high", "pass", hsts);
  }

  // CSP
  const csp = get("content-security-policy");
  if (!csp) {
    add("csp", "Content-Security-Policy", "high", "fail", "Missing. Define at least default-src and script-src");
  } else {
    const issues = [];
    if (!/(^|;)\s*(default-src|script-src)\b/i.test(csp)) issues.push("no default-src or script-src");
    if (/script-src[^;]*'unsafe-inline'/i.test(csp) || (!/script-src/i.test(csp) && /default-src[^;]*'unsafe-inline'/i.test(csp)))
      issues.push("script-src allows 'unsafe-inline'");
    if (PLACEHOLDER_CSP.test(csp)) issues.push("allows 'unsafe-eval'");
    if (/script-src[^;]*(\s|:)\*(\s|;|$)/i.test(csp)) issues.push("script-src allows any origin (*)");
    if (!/frame-ancestors/i.test(csp) && !get("x-frame-options")) issues.push("no frame-ancestors (clickjacking protection)");
    add("csp", "Content-Security-Policy", "high", issues.length ? "warn" : "pass", issues.length ? issues.join("; ") : "Present");
  }

  // Clickjacking
  const xfo = get("x-frame-options");
  if (/frame-ancestors/i.test(csp ?? "") || xfo) {
    add("framing", "X-Frame-Options / frame-ancestors", "medium", "pass", xfo ? `X-Frame-Options: ${xfo}` : "CSP frame-ancestors set");
  } else {
    add("framing", "X-Frame-Options / frame-ancestors", "medium", "fail", "Missing clickjacking protection");
  }

  // nosniff
  const nosniff = get("x-content-type-options");
  add("nosniff", "X-Content-Type-Options", "medium", nosniff?.toLowerCase() === "nosniff" ? "pass" : "fail", nosniff ? nosniff : "Missing. Add nosniff");

  // Referrer-Policy
  const rp = get("referrer-policy");
  if (!rp) add("referrer", "Referrer-Policy", "low", "warn", "Missing. Recommended: strict-origin-when-cross-origin");
  else if (/unsafe-url/i.test(rp)) add("referrer", "Referrer-Policy", "low", "warn", "unsafe-url leaks full URLs");
  else add("referrer", "Referrer-Policy", "low", "pass", rp);

  // Permissions-Policy
  const pp = get("permissions-policy");
  add("permissions", "Permissions-Policy", "low", pp ? "pass" : "warn", pp ? pp : "Missing. Restrict camera, microphone, geolocation, etc.");

  // Information leaks
  for (const name of ["x-powered-by", "server"]) {
    const v = get(name);
    if (v && /\d/.test(v)) add(`leak-${name}`, name, "low", "warn", `Reveals software version: ${v}`);
  }

  // CORS
  const acao = get("access-control-allow-origin");
  const acac = get("access-control-allow-credentials");
  if (acao === "*" && acac?.toLowerCase() === "true") {
    add("cors", "Access-Control-Allow-Origin", "high", "fail", "Wildcard origin combined with credentials");
  } else if (acao === "*") {
    add("cors", "Access-Control-Allow-Origin", "medium", "warn", "Allows any origin (*). Fine for public assets, risky for APIs");
  }

  return checks;
}

export function summarize(checks) {
  return {
    pass: checks.filter((c) => c.status === "pass").length,
    warn: checks.filter((c) => c.status === "warn").length,
    fail: checks.filter((c) => c.status === "fail").length,
  };
}

async function main() {
  const args = process.argv.slice(2);
  const json = args.includes("--json");
  const target = args.find((a) => !a.startsWith("--"));
  if (!target) {
    console.error("Usage: audit-headers <url> [--json]");
    process.exit(2);
  }
  let url;
  try {
    url = new URL(target.includes("://") ? target : `https://${target}`);
  } catch {
    console.error(`Invalid URL: ${target}`);
    process.exit(2);
  }

  let res;
  try {
    res = await fetch(url, { redirect: "follow", headers: { "User-Agent": "audit-headers/1.0 (defensive check)" } });
  } catch (err) {
    console.error(`Request failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }

  const finalUrl = new URL(res.url || url.href);
  const checks = evaluateHeaders(res.headers, { https: finalUrl.protocol === "https:" });
  const summary = summarize(checks);

  if (json) {
    console.log(JSON.stringify({ url: finalUrl.href, status: res.status, summary, checks }, null, 2));
  } else {
    const icon = { pass: "PASS", warn: "WARN", fail: "FAIL" };
    console.log(`Security headers for ${finalUrl.href} (HTTP ${res.status})\n`);
    for (const c of checks) console.log(`[${icon[c.status]}] ${c.header.padEnd(38)} ${c.detail}`);
    console.log(`\nSummary: ${summary.pass} pass, ${summary.warn} warn, ${summary.fail} fail`);
  }
  process.exit(summary.fail > 0 ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
