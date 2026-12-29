-- 04_security_definer_functions.sql
-- SECURITY DEFINER functions run with the privileges of their owner and bypass RLS.
-- Check that each one is intentional, pins search_path, and is not executable by anon.
-- Read-only.

select
  n.nspname                                   as schema,
  p.proname                                   as function_name,
  pg_get_function_identity_arguments(p.oid)   as arguments,
  r.rolname                                   as owner,
  p.prosecdef                                 as security_definer,
  exists (
    select 1 from unnest(coalesce(p.proconfig, '{}')) cfg where cfg like 'search_path=%'
  )                                           as pins_search_path,
  has_function_privilege('anon', p.oid, 'EXECUTE')          as anon_can_execute,
  has_function_privilege('authenticated', p.oid, 'EXECUTE') as authenticated_can_execute,
  case
    when p.prosecdef and not exists (
      select 1 from unnest(coalesce(p.proconfig, '{}')) cfg where cfg like 'search_path=%')
      then 'REVIEW: SECURITY DEFINER without pinned search_path'
    when p.prosecdef and has_function_privilege('anon', p.oid, 'EXECUTE')
      then 'REVIEW: SECURITY DEFINER executable by anon'
    else 'OK'
  end                                         as result
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
join pg_roles r on r.oid = p.proowner
where n.nspname = 'public'
order by p.prosecdef desc, p.proname;
