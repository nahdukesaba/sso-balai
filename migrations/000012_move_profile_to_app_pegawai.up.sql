-- 1. Add profile and employment columns to public.app_pegawai
ALTER TABLE public.app_pegawai
    ADD COLUMN IF NOT EXISTS full_name text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS phone text,
    ADD COLUMN IF NOT EXISTS jabatan text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS golongan text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_app_pegawai_full_name
    ON public.app_pegawai (lower(full_name))
    WHERE deleted_at IS NULL;

-- 2. Backfill all existing app_users into public.app_pegawai
-- Uses existing app_pegawai row if present, filling only empty fields from app_users.
INSERT INTO public.app_pegawai (
    app_user_id,
    full_name,
    phone,
    jabatan,
    deleted_at
)
SELECT
    u.id,
    COALESCE(u.full_name, ''),
    NULLIF(BTRIM(COALESCE(u.phone, '')), ''),
    COALESCE(u.jabatan, ''),
    u.deleted_at
FROM public.app_users u
ON CONFLICT (app_user_id) DO UPDATE
SET
    full_name = CASE
        WHEN COALESCE(BTRIM(public.app_pegawai.full_name), '') = ''
        THEN EXCLUDED.full_name
        ELSE public.app_pegawai.full_name
    END,
    phone = COALESCE(
        NULLIF(BTRIM(COALESCE(public.app_pegawai.phone, '')), ''),
        EXCLUDED.phone
    ),
    jabatan = CASE
        WHEN COALESCE(BTRIM(public.app_pegawai.jabatan), '') = ''
        THEN EXCLUDED.jabatan
        ELSE public.app_pegawai.jabatan
    END,
    updated_at = now();

-- 3. Temporary bidirectional sync triggers between app_pegawai and app_users
-- Keeps legacy backends (klinik, arsip, silapet, kompu, realisasi-bsps) working
-- without SQL errors until all backends are migrated to read/write app_pegawai.
CREATE OR REPLACE FUNCTION public.sync_app_pegawai_to_app_users()
RETURNS TRIGGER AS $$
BEGIN
    IF pg_trigger_depth() > 1 THEN
        RETURN NEW;
    END IF;

    UPDATE public.app_users
    SET
        full_name = COALESCE(NEW.full_name, ''),
        phone = NULLIF(BTRIM(COALESCE(NEW.phone, '')), ''),
        jabatan = COALESCE(NEW.jabatan, ''),
        updated_at = now()
    WHERE id = NEW.app_user_id
      AND (
          full_name IS DISTINCT FROM COALESCE(NEW.full_name, '')
          OR phone IS DISTINCT FROM NULLIF(BTRIM(COALESCE(NEW.phone, '')), '')
          OR jabatan IS DISTINCT FROM COALESCE(NEW.jabatan, '')
      );

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_sync_app_pegawai_to_app_users ON public.app_pegawai;
CREATE TRIGGER trg_sync_app_pegawai_to_app_users
    AFTER INSERT OR UPDATE OF full_name, phone, jabatan ON public.app_pegawai
    FOR EACH ROW
    EXECUTE FUNCTION public.sync_app_pegawai_to_app_users();

CREATE OR REPLACE FUNCTION public.sync_app_users_to_app_pegawai()
RETURNS TRIGGER AS $$
BEGIN
    IF pg_trigger_depth() > 1 THEN
        RETURN NEW;
    END IF;

    INSERT INTO public.app_pegawai (
        app_user_id,
        full_name,
        phone,
        jabatan,
        deleted_at
    )
    VALUES (
        NEW.id,
        COALESCE(NEW.full_name, ''),
        NULLIF(BTRIM(COALESCE(NEW.phone, '')), ''),
        COALESCE(NEW.jabatan, ''),
        NEW.deleted_at
    )
    ON CONFLICT (app_user_id) DO UPDATE
    SET
        full_name = EXCLUDED.full_name,
        phone = EXCLUDED.phone,
        jabatan = EXCLUDED.jabatan,
        updated_at = now()
    WHERE public.app_pegawai.full_name IS DISTINCT FROM EXCLUDED.full_name
       OR public.app_pegawai.phone IS DISTINCT FROM EXCLUDED.phone
       OR public.app_pegawai.jabatan IS DISTINCT FROM EXCLUDED.jabatan;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_sync_app_users_to_app_pegawai ON public.app_users;
CREATE TRIGGER trg_sync_app_users_to_app_pegawai
    AFTER INSERT OR UPDATE OF full_name, phone, jabatan ON public.app_users
    FOR EACH ROW
    EXECUTE FUNCTION public.sync_app_users_to_app_pegawai();
