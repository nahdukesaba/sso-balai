package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahdukesaba/sso-balai/internal/models"
)

type PegawaiRepository struct {
	pool *pgxpool.Pool
}

func NewPegawaiRepository(pool *pgxpool.Pool) *PegawaiRepository {
	return &PegawaiRepository{
		pool: pool,
	}
}

const pegawaiSelectColumns = `
	id,
	app_user_id,
	COALESCE(full_name, ''),
	phone,
	COALESCE(jabatan, ''),
	COALESCE(golongan, ''),
	nip,
	nik,
	alamat,
	gelar_depan,
	gelar_belakang,
	created_at,
	updated_at,
	deleted_at
`

func scanPegawai(row pgx.Row) (*models.Pegawai, error) {
	var pegawai models.Pegawai
	err := row.Scan(
		&pegawai.ID,
		&pegawai.AppUserID,
		&pegawai.FullName,
		&pegawai.Phone,
		&pegawai.Jabatan,
		&pegawai.Golongan,
		&pegawai.NIP,
		&pegawai.NIK,
		&pegawai.Alamat,
		&pegawai.GelarDepan,
		&pegawai.GelarBelakang,
		&pegawai.CreatedAt,
		&pegawai.UpdatedAt,
		&pegawai.DeletedAt,
	)
	if err != nil {
		return nil, err
	}
	return &pegawai, nil
}

func (r *PegawaiRepository) GetByAppUserID(
	ctx context.Context,
	appUserID string,
) (*models.Pegawai, error) {
	row := r.pool.QueryRow(
		ctx,
		`
		SELECT `+pegawaiSelectColumns+`
		FROM public.app_pegawai
		WHERE app_user_id = $1
		  AND deleted_at IS NULL
		`,
		appUserID,
	)

	pegawai, err := scanPegawai(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}

		return nil, fmt.Errorf("get pegawai by app user id: %w", err)
	}

	return pegawai, nil
}

type PegawaiUpsertInput struct {
	FullName      string
	Phone         string
	Jabatan       string
	Golongan      string
	NIP           string
	NIK           string
	Alamat        string
	GelarDepan    string
	GelarBelakang string
}

// UpsertByAppUserID inserts or updates a pegawai record for an existing app_user.
func (r *PegawaiRepository) UpsertByAppUserID(
	ctx context.Context,
	appUserID string,
	in PegawaiUpsertInput,
) (*models.Pegawai, error) {
	row := r.pool.QueryRow(
		ctx,
		`
		INSERT INTO public.app_pegawai (
			app_user_id,
			full_name,
			phone,
			jabatan,
			golongan,
			nip,
			nik,
			alamat,
			gelar_depan,
			gelar_belakang
		)
		VALUES (
			$1,
			$2,
			NULLIF($3, ''),
			$4,
			$5,
			NULLIF($6, ''),
			NULLIF($7, ''),
			NULLIF($8, ''),
			NULLIF($9, ''),
			NULLIF($10, '')
		)
		ON CONFLICT (app_user_id) DO UPDATE
		SET
			full_name = CASE WHEN EXCLUDED.full_name <> '' THEN EXCLUDED.full_name ELSE public.app_pegawai.full_name END,
			phone = EXCLUDED.phone,
			jabatan = EXCLUDED.jabatan,
			golongan = EXCLUDED.golongan,
			nip = EXCLUDED.nip,
			nik = EXCLUDED.nik,
			alamat = EXCLUDED.alamat,
			gelar_depan = EXCLUDED.gelar_depan,
			gelar_belakang = EXCLUDED.gelar_belakang,
			deleted_at = NULL,
			updated_at = now()
		RETURNING `+pegawaiSelectColumns,
		strings.TrimSpace(appUserID),
		strings.TrimSpace(in.FullName),
		strings.TrimSpace(in.Phone),
		strings.TrimSpace(in.Jabatan),
		strings.TrimSpace(in.Golongan),
		strings.TrimSpace(in.NIP),
		strings.TrimSpace(in.NIK),
		strings.TrimSpace(in.Alamat),
		strings.TrimSpace(in.GelarDepan),
		strings.TrimSpace(in.GelarBelakang),
	)

	pegawai, err := scanPegawai(row)
	if err != nil {
		return nil, fmt.Errorf("upsert pegawai: %w", err)
	}
	return pegawai, nil
}

func (r *PegawaiRepository) CreateForMigratedUser(
	ctx context.Context,
	appUserID string,
	nip string,
) (*models.Pegawai, error) {
	row := r.pool.QueryRow(
		ctx,
		`
		INSERT INTO public.app_pegawai (
			app_user_id,
			nip
		)
		VALUES ($1, NULLIF($2, ''))
		RETURNING `+pegawaiSelectColumns,
		appUserID,
		nip,
	)

	pegawai, err := scanPegawai(row)
	if err != nil {
		return nil, fmt.Errorf(
			"create migrated employee: %w",
			err,
		)
	}

	return pegawai, nil
}

func (r *PegawaiRepository) DeleteByAppUserIDForMigration(
	ctx context.Context,
	appUserID string,
) error {
	_, err := r.pool.Exec(
		ctx,
		`
		DELETE FROM public.app_pegawai
		WHERE app_user_id = $1
		`,
		appUserID,
	)
	if err != nil {
		return fmt.Errorf(
			"delete migrated employee: %w",
			err,
		)
	}

	return nil
}
