#!/usr/bin/env node
// scan-frontend-bundle: looks through a BUILT frontend (dist/, build/, .output/public ...)
// for leaked secrets, source maps and sourceMappingURL comments.
// Defensive use only: run it on builds of your own projects.
//
// Usage: node scripts/scan-frontend-bundle.mjs <dir> [--json]
// Exit code 1 if any high-severity finding is present.
import { readdir, readFile, stat } from "node:fs/promises";
import { join, relative, extname } from "node:path";
import { pathToFileURL } from "node:url";

const TEXT_EXT = new Set([".js", ".mjs", ".cjs", ".css", ".html", ".htm", ".json", ".txt", ".map", ".svg", ".webmanifest", ".xml"]);
const SKIP_DIRS = new Set(["node_modules", ".git"]);

/** Decode the payload of a JWT without verifying it, to read the "role" claim. */
export function jwtRole(token) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return typeof payload.role === "string" ? payload.role : null;
  } catch {
    return null;
  }
}

function mask(value) {
  if (value.length <= 10) return "***";
  return value.slice(0, 6) + "…" + value.slice(-4);
}

const PATTERNS = [
  { id: "supabase-secret-key", severity: "high", re: /\bsb_secret_[A-Za-z0-9_-]{10,}/g, label: "Supabase secret key (sb_secret_…)" },
  { id: "stripe-secret", severity: "high", re: /\b[sr]k_live_[A-Za-z0-9]{16,}/g, label: "Stripe secret/restricted live key" },
  { id: "stripe-test-secret", severity: "medium", re: /\bsk_test_[A-Za-z0-9]{16,}/g, label: "Stripe secret test key" },
  { id: "openai-style-key", severity: "high", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}/g, label: "Secret API key (sk-…)" },
  { id: "xai-key", severity: "high", re: /\bxai-[A-Za-z0-9]{32,}/g, label: "xAI API key" },
  { id: "aws-access-key", severity: "high", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, label: "AWS access key id" },
  { id: "google-api-key", severity: "low", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, label: "Google API key (check that it is restricted by referrer/API)" },
  { id: "private-key", severity: "high", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, label: "Private key block" },
  { id: "service-role-literal", severity: "medium", re: /(?:SUPABASE_)?SERVICE_ROLE(?:_KEY)?["'`]?\s*[:=]\s*["'`][^"'`]{20,}/g, label: "Variable named SERVICE_ROLE assigned a value" },
  { id: "db-connection-string", severity: "high", re: /\bpostgres(?:ql)?:\/\/[^:\s"'/]+:[^@\s"']+@[^\s"']+/g, label: "Postgres connection string with password" },
];

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const SOURCEMAP_COMMENT_RE = /[#@]\s*sourceMappingURL=([^\s*]+)/g;

/**
 * Scans text content of one file.
 * @returns {Array<{file: string, line: number, id: string, severity: string, label: string, match: string}>}
 */
export function scanContent(file, content) {
  const findings = [];
  const lineOf = (index) => content.slice(0, index).split("\n").length;

  for (const p of PATTERNS) {
    for (const m of content.matchAll(p.re)) {
      findings.push({ file, line: lineOf(m.index), id: p.id, severity: p.severity, label: p.label, match: mask(m[0]) });
    }
  }

  for (const m of content.matchAll(JWT_RE)) {
    const role = jwtRole(m[0]);
    if (role === "service_role") {
      findings.push({ file, line: lineOf(m.index), id: "supabase-service-role-jwt", severity: "high", label: "Supabase service_role JWT (bypasses RLS)", match: mask(m[0]) });
    } else if (role === "anon") {
      findings.push({ file, line: lineOf(m.index), id: "supabase-anon-jwt", severity: "info", label: "Supabase anon key (public by design; make sure RLS protects every table)", match: mask(m[0]) });
    }
  }

  if (!file.endsWith(".map")) {
    for (const m of content.matchAll(SOURCEMAP_COMMENT_RE)) {
      findings.push({ file, line: lineOf(m.index), id: "sourcemap-comment", severity: "medium", label: "sourceMappingURL comment in production build", match: m[1].slice(0, 80) });
    }
  }
  return findings;
}

async function walk(dir, out = []) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) await walk(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

export async function scanDirectory(dir) {
  const files = await walk(dir);
  const findings = [];
  for (const f of files) {
    const rel = relative(dir, f) || f;
    if (f.endsWith(".map")) {
      findings.push({ file: rel, line: 0, id: "sourcemap-file", severity: "medium", label: "Source map file shipped in build output", match: rel });
      continue;
    }
    if (!TEXT_EXT.has(extname(f).toLowerCase())) continue;
    const s = await stat(f);
    if (s.size > 20 * 1024 * 1024) continue;
    const content = await readFile(f, "utf8");
    findings.push(...scanContent(rel, content));
  }
  return { filesScanned: files.length, findings };
}

async function main() {
  const args = process.argv.slice(2);
  const json = args.includes("--json");
  const dir = args.find((a) => !a.startsWith("--"));
  if (!dir) {
    console.error("Usage: scan-frontend-bundle <build-dir> [--json]");
    process.exit(2);
  }
  let result;
  try {
    result = await scanDirectory(dir);
  } catch (err) {
    console.error(`Cannot scan ${dir}: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
  const high = result.findings.filter((f) => f.severity === "high").length;

  if (json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`Scanned ${result.filesScanned} files in ${dir}\n`);
    if (result.findings.length === 0) console.log("No findings.");
    for (const f of result.findings) {
      console.log(`[${f.severity.toUpperCase().padEnd(6)}] ${f.file}:${f.line}  ${f.label}  (${f.match})`);
    }
    const count = (s) => result.findings.filter((f) => f.severity === s).length;
    console.log(`\nSummary: ${count("high")} high, ${count("medium")} medium, ${count("low")} low, ${count("info")} info`);
  }
  process.exit(high > 0 ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
