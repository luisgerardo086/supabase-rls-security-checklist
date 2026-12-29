-- 02_permissive_policies.sql
-- Finds policies that are effectively open: USING (true) / WITH CHECK (true),
-- policies granted to anon or public, and write policies without an ownership check.
-- Review every row marked REVIEW; not all are bugs (e.g. a public read of a product catalog).
-- Read-only.

select
  schemaname,
  tablename,
  policyname,
  permissive,
  roles,
  cmd,
  qual        as using_expression,
  with_check  as with_check_expression,
  case
    when cmd in ('INSERT', 'UPDATE', 'ALL', 'DELETE')
         and (coalesce(qual, 'true') = 'true' or coalesce(with_check, 'true') = 'true')
         and (roles && array['anon', 'public']::name[] or roles = array['public']::name[])
      then 'REVIEW: anonymous users can write'
    when coalesce(qual, '') = 'true' and cmd in ('SELECT', 'ALL')
      then 'REVIEW: every row is readable by ' || array_to_string(roles, ',')
    when coalesce(qual, '') ilike '%auth.uid()%' or coalesce(with_check, '') ilike '%auth.uid()%'
      then 'OK: checks auth.uid()'
    else 'REVIEW: check the condition manually'
  end as result
from pg_policies
where schemaname = 'public'
order by tablename, cmd, policyname;
