-- 03_grants_and_views.sql
-- (a) Table privileges granted to anon / authenticated.
-- (b) Views: in Postgres, views run with the view owner's rights unless security_invoker = true,
--     so a view can bypass the RLS of its underlying tables.
-- Read-only.

-- (a) Grants
select
  table_schema,
  table_name,
  grantee,
  string_agg(privilege_type, ', ' order by privilege_type) as privileges
from information_schema.role_table_grants
where table_schema = 'public'
  and grantee in ('anon', 'authenticated')
group by table_schema, table_name, grantee
order by table_name, grantee;

-- (b) Views without security_invoker
select
  n.nspname as schema,
  c.relname as view_name,
  coalesce(
    (select option_value
       from pg_options_to_table(c.reloptions)
      where option_name = 'security_invoker'),
    'false') as security_invoker,
  case
    when coalesce(
      (select option_value from pg_options_to_table(c.reloptions) where option_name = 'security_invoker'),
      'false') in ('true', 'on')
    then 'OK'
    else 'REVIEW: view may bypass RLS of underlying tables (Postgres 15+: ALTER VIEW ... SET (security_invoker = true))'
  end as result
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where c.relkind = 'v'
  and n.nspname = 'public'
order by view_name;
