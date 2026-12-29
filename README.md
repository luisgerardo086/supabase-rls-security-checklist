# Supabase RLS Security Checklist

A practical, defensive toolkit to review the security of a **Supabase / Postgres application you own or are authorized to test** before it goes to production.

It covers the issues I check on every release:

- Row Level Security enabled on all exposed tables
- Overly permissive policies (`USING (true)`, anonymous writes)
- Views and `SECURITY DEFINER` functions that can bypass RLS
- Public storage buckets
- Service role / secret keys leaked into frontend bundles
- Source maps shipped to production
- Missing HTTP security headers (CSP, HSTS, Permissions-Policy, and more)

> **Scope.** Everything here is meant for defensive testing of your own systems. The SQL scripts are read-only, and the header checker only reads the response headers of a URL.

## How the pieces fit together

```mermaid
flowchart TD
    A[Release candidate] --> B{Database review}
    A --> C{Build review}
    A --> D{Deployment review}

    B --> B1[sql/01_rls_enabled.sql]
    B --> B2[sql/02_permissive_policies.sql]
    B --> B3[sql/03_grants_and_views.sql]
    B --> B4[sql/04_security_definer_functions.sql]
    B --> B5[sql/05_storage_policies.sql]

    C --> C1[scripts/scan-frontend-bundle.mjs<br/>leaked keys, .map files,<br/>sourceMappingURL comments]

    D --> D1[bin/audit-headers.js<br/>HTTPS, HSTS, CSP, framing,<br/>nosniff, Referrer-Policy,<br/>Permissions-Policy, CORS]

    B1 & B2 & B3 & B4 & B5 & C1 & D1 --> E[CHECKLIST.md<br/>sign-off before release]
```

## Contents

| Path | What it does |
| --- | --- |
| [`CHECKLIST.md`](CHECKLIST.md) | The full pre-release checklist |
| [`sql/`](sql) | Read-only audit queries for the Supabase SQL editor or `psql` |
| [`bin/audit-headers.js`](bin/audit-headers.js) | CLI that checks a URL's security headers |
| [`scripts/scan-frontend-bundle.mjs`](scripts/scan-frontend-bundle.mjs) | Scans a built frontend for leaked secrets and source maps |
| [`examples/sample-dist/`](examples/sample-dist) | Fake build output with planted dummy findings to try the scanner |
| [`test/`](test) | Unit tests (`node:test`) |

## Requirements

Node.js 18 or newer. No runtime dependencies.

```bash
git clone https://github.com/luisgerardo086/supabase-rls-security-checklist.git
cd supabase-rls-security-checklist
npm install
npm test
```

## Usage

### 1. Audit the database

Open the Supabase **SQL editor** (or connect with `psql`) and run each file in [`sql/`](sql). Each query returns a `result` column with `OK`, `WARN`, `FAIL` or `REVIEW`. Rows marked `REVIEW` need a human decision: a public `SELECT` policy can be correct for a product catalog and wrong for customer data.

### 2. Scan the frontend build

```bash
npm run build                      # your app's own build
npm run scan:frontend -- dist
# or try it on the included sample:
npm run scan:frontend -- examples/sample-dist
```

The scanner reports:

| Finding | Severity |
| --- | --- |
| Supabase `service_role` JWT (decoded from the token payload) | high |
| Supabase secret key (`sb_secret_...`) | high |
| Stripe live secret keys, `sk-...` API keys, xAI keys, AWS access key ids, private key blocks | high |
| Postgres connection strings containing a password | high |
| `.map` files in the build output, `sourceMappingURL` comments | medium |
| Variables named `SERVICE_ROLE` assigned a value | medium |
| Google API keys (check restrictions) | low |
| Supabase `anon` key (public by design, listed as a reminder to verify RLS) | info |

Matched values are masked in the output so reports can be shared safely. The command exits with code `1` if any high-severity finding exists, so it can run in CI.

### 3. Check security headers

```bash
npm run audit:headers -- https://your-domain.com
node bin/audit-headers.js https://your-domain.com --json
```

Example output:

```
Security headers for https://example.com/ (HTTP 200)

[PASS] (scheme)                               Served over HTTPS
[FAIL] Strict-Transport-Security              Missing. Add e.g. max-age=31536000; includeSubDomains
[FAIL] Content-Security-Policy                Missing. Define at least default-src and script-src
...
```

Exit code `1` means at least one check failed.

## Use in CI

```yaml
- run: npm run build
- run: node scripts/scan-frontend-bundle.mjs dist
- run: node bin/audit-headers.js https://staging.example.com
```

## Limitations

- Pattern matching can produce false positives and false negatives; always review findings manually.
- The header checker evaluates one URL response and does not crawl the site.
- SQL results describe configuration, not exploitability. Confirm with role-based tests (see section 7 of the checklist).

## License

[MIT](LICENSE) © 2026 Luis Gerardo Ramírez Romo
```
