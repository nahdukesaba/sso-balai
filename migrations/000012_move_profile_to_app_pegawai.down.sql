DROP TRIGGER IF EXISTS trg_sync_app_users_to_app_pegawai ON public.app_users;
DROP FUNCTION IF EXISTS public.sync_app_users_to_app_pegawai();

DROP TRIGGER IF EXISTS trg_sync_app_pegawai_to_app_users ON public.app_pegawai;
DROP FUNCTION IF EXISTS public.sync_app_pegawai_to_app_users();

DROP INDEX IF EXISTS public.idx_app_pegawai_full_name;

ALTER TABLE public.app_pegawai
    DROP COLUMN IF EXISTS golongan,
    DROP COLUMN IF EXISTS jabatan,
    DROP COLUMN IF EXISTS phone,
    DROP COLUMN IF EXISTS full_name;
