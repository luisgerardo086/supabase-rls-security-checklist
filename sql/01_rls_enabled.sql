-- 01_rls_enabled.sql
-- Lists tables in exposed schemas and whether Row Level Security is enabled/forced.
-- Finding: any table with rls_enabled = false in a schema exposed through the API (public by default).
-- Read-only. Run in the Supabase SQL editor or psql as a privileged role.

select
  n.nspname                                   as schema,
  c.relname                                   as table_name,
  c.relrowsecurity                            as rls_enabled,
  c.relforcerowsecurity                       as rls_forced,
  (select count(*) from pg_policies p
     where p.schemaname = n.nspname and p.tablename = c.relname) as policy_count,
  case
    when not c.relrowsecurity then 'FAIL: RLS disabled'
    when (select count(*) from pg_policies p
            where p.schemaname = n.nspname and p.tablename = c.relname) = 0
      then 'WARN: RLS enabled but no policies (denies all client access; confirm this is intended)'
    else 'OK'
  end                                         as result
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r', 'p')                         -- ordinary and partitioned tables
  and n.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')
  and n.nspname not like 'pg_temp%'
  and n.nspname in ('public')                         -- add other schemas exposed in API settings
order by c.relrowsecurity asc, n.nspname, c.relname;
