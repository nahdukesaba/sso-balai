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

type UserRepository struct {
	pool *pgxpool.Pool
}

func NewUserRepository(pool *pgxpool.Pool) *UserRepository {
	return &UserRepository{
		pool: pool,
	}
}

const userColumns = `
	id,
	auth_user_id,
	email,
	full_name,
	phone,
	created_at,
	updated_at,
	deleted_at
`

const userJoinedColumns = `
	u.id,
	u.auth_user_id,
	u.email,
	COALESCE(NULLIF(p.full_name, ''), u.full_name),
	COALESCE(NULLIF(p.phone, ''), u.phone),
	u.created_at,
	u.updated_at,
	u.deleted_at
`

const userJoinedFrom = `
	FROM public.app_users u
	LEFT JOIN public.app_pegawai p
	  ON p.app_user_id = u.id
	 AND p.deleted_at IS NULL
`

func scanUser(row pgx.Row) (*models.AppUser, error) {
	var user models.AppUser

	err := row.Scan(
		&user.ID,
		&user.AuthUserID,
		&user.Email,
		&user.FullName,
		&user.Phone,
		&user.CreatedAt,
		&user.UpdatedAt,
		&user.DeletedAt,
	)
	if err != nil {
		return nil, err
	}

	return &user, nil
}

func (r *UserRepository) GetByAuthUserID(
	ctx context.Context,
	authUserID string,
) (*models.AppUser, error) {
	row := r.pool.QueryRow(
		ctx,
		`
		SELECT `+userJoinedColumns+userJoinedFrom+`
		WHERE u.auth_user_id = $1
		  AND u.deleted_at IS NULL
		LIMIT 1
		`,
		authUserID,
	)

	user, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}

		return nil, fmt.Errorf(
			"get app user by auth user id: %w",
			err,
		)
	}

	return user, nil
}

// LinkAuthUserIDIfUnset links a Supabase identity without overwriting a
// mapping that may have been completed by a concurrent login request.
func (r *UserRepository) LinkAuthUserIDIfUnset(
	ctx context.Context,
	appUserID string,
	authUserID string,
) (bool, error) {
	appUserID = strings.TrimSpace(appUserID)
	authUserID = strings.TrimSpace(authUserID)
	if appUserID == "" || authUserID == "" {
		return false, errors.New(
			"app user ID and auth user ID are required",
		)
	}

	result, err := r.pool.Exec(
		ctx,
		`
		UPDATE public.app_users
		SET
			auth_user_id = $2,
			updated_at = NOW()
		WHERE id = $1
		  AND auth_user_id IS NULL
		  AND deleted_at IS NULL
		`,
		appUserID,
		authUserID,
	)
	if err != nil {
		return false, fmt.Errorf(
			"link app user to Supabase auth user: %w",
			err,
		)
	}

	return result.RowsAffected() == 1, nil
}

func (r *UserRepository) GetByID(
	ctx context.Context,
	id string,
) (*models.AppUser, error) {
	row := r.pool.QueryRow(
		ctx,
		`
		SELECT `+userJoinedColumns+userJoinedFrom+`
		WHERE u.id = $1
		  AND u.deleted_at IS NULL
		`,
		id,
	)

	user, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}

		return nil, fmt.Errorf("get app user by id: %w", err)
	}

	return user, nil
}

func (r *UserRepository) GetByEmailIncludingDeleted(
	ctx context.Context,
	email string,
) (*models.AppUser, error) {
	row := r.pool.QueryRow(
		ctx,
		`
		SELECT `+userJoinedColumns+userJoinedFrom+`
		WHERE LOWER(u.email) = LOWER($1)
		LIMIT 1
		`,
		email,
	)

	user, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}

		return nil, fmt.Errorf(
			"get app user by email: %w",
			err,
		)
	}

	return user, nil
}

func (r *UserRepository) GetByIDIncludingDeleted(
	ctx context.Context,
	id string,
) (*models.AppUser, error) {
	row := r.pool.QueryRow(
		ctx,
		`
		SELECT `+userJoinedColumns+userJoinedFrom+`
		WHERE u.id = $1
		LIMIT 1
		`,
		id,
	)

	user, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}

		return nil, fmt.Errorf(
			"get app user by id including deleted: %w",
			err,
		)
	}

	return user, nil
}

func (r *UserRepository) CreateBootstrapUser(
	ctx context.Context,
	id string,
	email string,
	fullName string,
	role string,
) (*models.AppUser, error) {
	row := r.pool.QueryRow(
		ctx,
		`
		INSERT INTO public.app_users (
			id,
			email,
			full_name
		)
		VALUES ($1, $2, $3)
		RETURNING `+userColumns,
		id,
		email,
		fullName,
	)

	user, err := scanUser(row)
	if err != nil {
		return nil, fmt.Errorf(
			"create bootstrap app user: %w",
			err,
		)
	}

	return user, nil
}

func (r *UserRepository) CreateMigratedUser(
	ctx context.Context,
	id string,
	email string,
	fullName string,
) (*models.AppUser, error) {
	row := r.pool.QueryRow(
		ctx,
		`
		INSERT INTO public.app_users (
			id,
			email,
			full_name
		)
		VALUES ($1, $2, $3)
		RETURNING `+userColumns,
		id,
		email,
		fullName,
	)

	user, err := scanUser(row)
	if err != nil {
		return nil, fmt.Errorf(
			"create migrated app user: %w",
			err,
		)
	}

	return user, nil
}

// CreateCentralUser creates the central profile that corresponds to a
// Supabase Auth identity. Application authorization must come from app_memberships.
func (r *UserRepository) CreateCentralUser(
	ctx context.Context,
	id string,
	email string,
	fullName string,
	phone *string,
) (*models.AppUser, error) {
	row := r.pool.QueryRow(
		ctx,
		`
		INSERT INTO public.app_users (
			id,
			email,
			full_name,
			phone
		)
		VALUES ($1, $2, $3, $4)
		RETURNING `+userColumns,
		id,
		email,
		fullName,
		phone,
	)

	user, err := scanUser(row)
	if err != nil {
		return nil, fmt.Errorf(
			"create central app user: %w",
			err,
		)
	}

	return user, nil
}

func (r *UserRepository) DeleteByIDForMigration(
	ctx context.Context,
	id string,
) error {
	_, err := r.pool.Exec(
		ctx,
		`
		DELETE FROM public.app_users
		WHERE id = $1
		`,
		id,
	)
	if err != nil {
		return fmt.Errorf(
			"delete migrated app user: %w",
			err,
		)
	}

	return nil
}
