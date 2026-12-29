-- 05_storage_policies.sql
-- Supabase Storage: public buckets and policies on storage.objects.
-- Finding: public buckets holding private files, or broad write policies for anon.
-- Read-only.

select id, name, public, file_size_limit, allowed_mime_types,
       case when public then 'REVIEW: bucket is public; anyone with the URL can read files' else 'OK: private bucket' end as result
from storage.buckets
order by name;

select
  policyname,
  roles,
  cmd,
  qual       as using_expression,
  with_check as with_check_expression,
  case
    when roles && array['anon', 'public']::name[] and cmd <> 'SELECT'
      then 'REVIEW: anonymous users can modify storage objects'
    when coalesce(qual, '') = 'true'
      then 'REVIEW: condition is always true'
    else 'OK / review manually'
  end as result
from pg_policies
where schemaname = 'storage' and tablename = 'objects'
order by cmd, policyname;
