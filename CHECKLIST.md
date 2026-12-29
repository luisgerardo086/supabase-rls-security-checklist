# Supabase / Postgres App Security Checklist

Use this before every production release of an app **you own or are authorized to review**. Tick each item and keep the output of the scripts as evidence.

## 1. Database access (Row Level Security)

- [ ] RLS is **enabled on every table** in schemas exposed through the API (`public` by default). → [`sql/01_rls_enabled.sql`](sql/01_rls_enabled.sql)
- [ ] Tables that must never be reached by clients have RLS enabled **and no policies** (deny by default), and are only used from the server.
- [ ] Consider `FORCE ROW LEVEL SECURITY` on sensitive tables so the table owner is also subject to policies.
- [ ] No policy uses `USING (true)` or `WITH CHECK (true)` for writes by `anon` or `public`. → [`sql/02_permissive_policies.sql`](sql/02_permissive_policies.sql)
- [ ] Per-user tables check ownership, e.g. `(select auth.uid()) = user_id`, for `SELECT`, `UPDATE` and `DELETE`, and `WITH CHECK` for `INSERT`/`UPDATE`.
- [ ] Multi-tenant tables filter by tenant/organization membership, not only by "is logged in".
- [ ] Authorization data is **not** read from user-editable `user_metadata`; use `app_metadata` or a dedicated table.
- [ ] `anon` and `authenticated` only have the table privileges they need. → [`sql/03_grants_and_views.sql`](sql/03_grants_and_views.sql)
- [ ] Views use `security_invoker = true` (Postgres 15+) or are not exposed. → [`sql/03_grants_and_views.sql`](sql/03_grants_and_views.sql)
- [ ] `SECURITY DEFINER` functions pin `search_path`, are intentional, and are not executable by `anon` unless required. → [`sql/04_security_definer_functions.sql`](sql/04_security_definer_functions.sql)

## 2. Storage

- [ ] Buckets with private files are **not public**. → [`sql/05_storage_policies.sql`](sql/05_storage_policies.sql)
- [ ] `storage.objects` policies restrict reads/writes to the owner or tenant (e.g. by folder prefix).
- [ ] Upload size and MIME type limits are set on buckets.

## 3. Secrets and keys

- [ ] The Supabase **service role key** (or new `sb_secret_...` keys) is only used on the server.
- [ ] Only the anon / publishable key is present in frontend code.
- [ ] No API keys for LLMs, Stripe secret keys, SMTP passwords or database URLs in the built frontend. → `npm run scan:frontend -- dist`
- [ ] Secrets live in environment variables / secret managers, never in git. `.env` is in `.gitignore`.
- [ ] Keys that were ever committed or shipped are rotated.

## 4. Production build

- [ ] No `.map` files are deployed (`sourcemap: false` or hidden source maps uploaded only to your error tracker).
- [ ] No `sourceMappingURL` comments in shipped JS/CSS.
- [ ] Source maps are not reachable on the public URL (spot-check `/assets/<file>.js.map` returns 404).

## 5. HTTP security headers

Run `npm run audit:headers -- https://your-domain.com`.

- [ ] Served over HTTPS, HTTP redirects to HTTPS.
- [ ] `Strict-Transport-Security` with `max-age` of at least 180 days (31536000 recommended).
- [ ] `Content-Security-Policy` with explicit `default-src` / `script-src`; avoid `'unsafe-inline'` and `'unsafe-eval'` for scripts where possible.
- [ ] Clickjacking protection: `frame-ancestors` in CSP or `X-Frame-Options`.
- [ ] `X-Content-Type-Options: nosniff`.
- [ ] `Referrer-Policy` (e.g. `strict-origin-when-cross-origin`).
- [ ] `Permissions-Policy` disabling features you do not use (camera, microphone, geolocation…).
- [ ] No version disclosure in `Server` / `X-Powered-By`.
- [ ] CORS does not combine `Access-Control-Allow-Origin: *` with credentials.

## 6. Authentication and API

- [ ] Email confirmation, password rules and rate limits are configured in Supabase Auth.
- [ ] Edge Functions / API routes verify the user's JWT and re-check authorization server-side.
- [ ] Webhooks verify signatures (e.g. Stripe, Meta) before processing.
- [ ] Error messages returned to clients do not leak stack traces or SQL.

## 7. Verification with real roles

- [ ] Test as `anon`: requests to private tables return no rows or an error.
- [ ] Test as user A: cannot read or modify user B's rows.
- [ ] Test as a tenant member: cannot see another tenant's rows.
