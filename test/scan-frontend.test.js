import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanContent, scanDirectory, jwtRole } from "../scripts/scan-frontend-bundle.mjs";

// Fake tokens built at runtime so this test file itself contains no realistic secrets.
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const fakeJwt = (role) => `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ iss: "supabase", role })}.c2lnbmF0dXJlMTIz`;

test("reads the role claim of a JWT", () => {
  assert.equal(jwtRole(fakeJwt("service_role")), "service_role");
  assert.equal(jwtRole("not-a-jwt"), null);
});

test("detects a service_role JWT as high severity", () => {
  const f = scanContent("app.js", `const k="${fakeJwt("service_role")}";`);
  assert.equal(f.length, 1);
  assert.equal(f[0].id, "supabase-service-role-jwt");
  assert.equal(f[0].severity, "high");
});

test("reports anon key as info only", () => {
  const f = scanContent("app.js", `const k="${fakeJwt("anon")}";`);
  assert.equal(f[0].severity, "info");
});

test("detects secret keys, db urls and source map comments", () => {
  const secret = "sb_" + "secret_" + "a".repeat(24);
  const db = "postgres" + "://user:" + "p4ss" + "@db.example.com:5432/postgres";
  const content = [
    `const a = "${secret}";`,
    `const b = "${db}";`,
    "//# sourceMappingURL=app.js.map",
  ].join("\n");
  const ids = scanContent("app.js", content).map((f) => f.id).sort();
  assert.deepEqual(ids, ["db-connection-string", "sourcemap-comment", "supabase-secret-key"]);
});

test("masks matched secrets in output", () => {
  const secret = "sb_" + "secret_" + "b".repeat(24);
  const [f] = scanContent("x.js", secret);
  assert.ok(!f.match.includes("b".repeat(24)));
});

test("clean bundle has no findings", () => {
  assert.deepEqual(scanContent("app.js", "console.log('hello world')"), []);
});

test("finds .map files in a directory", async () => {
  const dir = await mkdtemp(join(tmpdir(), "scan-"));
  await mkdir(join(dir, "assets"));
  await writeFile(join(dir, "assets", "index.js"), "console.log(1)");
  await writeFile(join(dir, "assets", "index.js.map"), "{}");
  const { filesScanned, findings } = await scanDirectory(dir);
  assert.equal(filesScanned, 2);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, "sourcemap-file");
});
