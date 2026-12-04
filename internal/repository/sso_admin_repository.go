package repository

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type SSOAdminApplication struct {
	ID                     string
	Code                   string
	Name                   string
	IsActive               bool
	ClientID               string
	AccessPolicy           string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	LaunchURL              string
	Description            string
	LogoURL                string
	Port                   *int
	BackendPort            *int
}

type SSOAdminUserMembership struct {
	ApplicationID   string
	ApplicationCode string
	ApplicationName string
	AccessPolicy    string
	Role            string
	Status          string
}

type SSOAdminUser struct {
	ID            string
	PegawaiID     string
	Email         string
	FullName      string
	Jabatan       string
	Golongan      string
	NIP           string
	NIK           string
	Alamat        string
	GelarDepan    string
	GelarBelakang string
	Phone         string
	AuthUserID    string
	IsSSOAdmin    bool
	IsDeleted     bool
	Memberships   []SSOAdminUserMembership
}

type SSOAdminRepository struct {
	pool *pgxpool.Pool
}

func NewSSOAdminRepository(pool *pgxpool.Pool) *SSOAdminRepository {
	return &SSOAdminRepository{pool: pool}
}

func (r *SSOAdminRepository) IsSSOAdmin(ctx context.Context, appUserID string) (bool, error) {
	if r == nil || r.pool == nil || strings.TrimSpace(appUserID) == "" {
		return false, nil
	}
	var isAdmin bool
	err := r.pool.QueryRow(
		ctx,
		`SELECT COALESCE(is_sso_admin, false)
		 FROM public.app_users
		 WHERE id = $1 AND deleted_at IS NULL`,
		strings.TrimSpace(appUserID),
	).Scan(&isAdmin)
	if err != nil {
		return false, nil
	}
	return isAdmin, nil
}

func (r *SSOAdminRepository) ListApprovedUserApplications(ctx context.Context, appUserID string) ([]SSOAdminApplication, error) {
	if r == nil || r.pool == nil || strings.TrimSpace(appUserID) == "" {
		return nil, nil
	}
	rows, err := r.pool.Query(
		ctx,
		`SELECT
			a.id::text,
			a.code,
			a.name,
			a.is_active,
			COALESCE(a.client_id, ''),
			COALESCE(NULLIF(a.access_policy, ''), 'AUTO_USER'),
			COALESCE(a.redirect_uris, '{}'),
			COALESCE(a.post_logout_redirect_uris, '{}'),
			COALESCE(a.launch_url, ''),
			COALESCE(a.description, ''),
			COALESCE(a.logo_url, ''),
			a.port,
			a.backend_port
		 FROM public.applications a
		 JOIN public.app_users u
			ON u.id = $1::uuid
			AND u.deleted_at IS NULL
		 LEFT JOIN public.app_memberships m
			ON m.application_id = a.id
			AND m.app_user_id = u.id
			AND m.deleted_at IS NULL
		 WHERE a.is_active = TRUE
		   AND (COALESCE(u.is_sso_admin, false) = TRUE OR m.status = 'approved')
		 ORDER BY a.created_at ASC, a.name ASC`,
		strings.TrimSpace(appUserID),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var apps []SSOAdminApplication
	for rows.Next() {
		var item SSOAdminApplication
		if err := rows.Scan(
			&item.ID,
			&item.Code,
			&item.Name,
			&item.IsActive,
			&item.ClientID,
			&item.AccessPolicy,
			&item.RedirectURIs,
			&item.PostLogoutRedirectURIs,
			&item.LaunchURL,
			&item.Description,
			&item.LogoURL,
			&item.Port,
			&item.BackendPort,
		); err != nil {
			return nil, err
		}
		apps = append(apps, item)
	}
	return apps, rows.Err()
}

func (r *SSOAdminRepository) ListApplications(ctx context.Context) ([]SSOAdminApplication, error) {
	rows, err := r.pool.Query(
		ctx,
		`SELECT
			id::text,
			code,
			name,
			is_active,
			COALESCE(client_id, ''),
			COALESCE(NULLIF(access_policy, ''), 'AUTO_USER'),
			COALESCE(redirect_uris, '{}'),
			COALESCE(post_logout_redirect_uris, '{}'),
			COALESCE(launch_url, ''),
			COALESCE(description, ''),
			COALESCE(logo_url, ''),
			port,
			backend_port
		 FROM public.applications
		 ORDER BY created_at ASC, name ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var apps []SSOAdminApplication
	for rows.Next() {
		var item SSOAdminApplication
		if err := rows.Scan(
			&item.ID,
			&item.Code,
			&item.Name,
			&item.IsActive,
			&item.ClientID,
			&item.AccessPolicy,
			&item.RedirectURIs,
			&item.PostLogoutRedirectURIs,
			&item.LaunchURL,
			&item.Description,
			&item.LogoURL,
			&item.Port,
			&item.BackendPort,
		); err != nil {
			return nil, err
		}
		apps = append(apps, item)
	}
	return apps, rows.Err()
}

func (r *SSOAdminRepository) UpsertApplication(ctx context.Context, app SSOAdminApplication) error {
	code := strings.ToLower(strings.TrimSpace(app.Code))
	name := strings.TrimSpace(app.Name)
	clientID := strings.TrimSpace(app.ClientID)
	policy := strings.ToUpper(strings.TrimSpace(app.AccessPolicy))
	if policy != "RESTRICTED" {
		policy = "AUTO_USER"
	}

	var prevPolicy string
	_ = r.pool.QueryRow(
		ctx,
		`SELECT UPPER(COALESCE(NULLIF(TRIM(access_policy), ''), 'AUTO_USER'))
		 FROM public.applications
		 WHERE code = $1`,
		code,
	).Scan(&prevPolicy)

	var appID string
	err := r.pool.QueryRow(
		ctx,
		`INSERT INTO public.applications (
			code, name, is_active, client_id, access_policy,
			redirect_uris, post_logout_redirect_uris, launch_url, description, logo_url, port, backend_port
		)
		VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (code) DO UPDATE SET
			name = EXCLUDED.name,
			is_active = EXCLUDED.is_active,
			client_id = EXCLUDED.client_id,
			access_policy = EXCLUDED.access_policy,
			redirect_uris = EXCLUDED.redirect_uris,
			post_logout_redirect_uris = EXCLUDED.post_logout_redirect_uris,
			launch_url = EXCLUDED.launch_url,
			description = EXCLUDED.description,
			logo_url = EXCLUDED.logo_url,
			port = COALESCE(EXCLUDED.port, public.applications.port),
			backend_port = COALESCE(EXCLUDED.backend_port, public.applications.backend_port)
		RETURNING id::text`,
		code,
		name,
		app.IsActive,
		clientID,
		policy,
		app.RedirectURIs,
		app.PostLogoutRedirectURIs,
		strings.TrimSpace(app.LaunchURL),
		strings.TrimSpace(app.Description),
		strings.TrimSpace(app.LogoURL),
		app.Port,
		app.BackendPort,
	).Scan(&appID)
	if err != nil {
		return err
	}

	if policy == "RESTRICTED" {
		// When newly set to Private Mode, revoke existing auto-memberships so all users start uninvited.
		if prevPolicy != "RESTRICTED" {
			if _, err := r.pool.Exec(
				ctx,
				`UPDATE public.app_memberships
				 SET status = 'disabled'
				 WHERE application_id = $1::uuid AND deleted_at IS NULL`,
				appID,
			); err != nil {
				return err
			}
		}
		return nil
	}

	// Ensure all Central SSO Admins automatically get approved admin access to public apps.
	_, err = r.pool.Exec(
		ctx,
		`INSERT INTO public.app_memberships (app_user_id, application_id, role, status)
		 SELECT id, $1::uuid, 'admin', 'approved'
		 FROM public.app_users
		 WHERE is_sso_admin = true AND deleted_at IS NULL
		 ON CONFLICT (app_user_id, application_id)
		 DO UPDATE SET role = 'admin', status = 'approved'`,
		appID,
	)
	return err
}

func (r *SSOAdminRepository) ListUsers(ctx context.Context, search string, filter string) ([]SSOAdminUser, error) {
	q := "%" + strings.ToLower(strings.TrimSpace(search)) + "%"
	whereDeleted := "u.deleted_at IS NULL"
	switch strings.ToLower(strings.TrimSpace(filter)) {
	case "deleted":
		whereDeleted = "u.deleted_at IS NOT NULL"
	case "all":
		whereDeleted = "true"
	}

	rows, err := r.pool.Query(
		ctx,
		`SELECT
			u.id::text,
			COALESCE(p.id::text, ''),
			u.email,
			COALESCE(NULLIF(p.full_name, ''), u.full_name, ''),
			COALESCE(NULLIF(p.jabatan, ''), u.jabatan, ''),
			COALESCE(p.golongan, ''),
			COALESCE(p.nip, ''),
			COALESCE(p.nik, ''),
			COALESCE(p.alamat, ''),
			COALESCE(p.gelar_depan, ''),
			COALESCE(p.gelar_belakang, ''),
			COALESCE(NULLIF(p.phone, ''), u.phone, ''),
			COALESCE(u.auth_user_id::text, ''),
			COALESCE(u.is_sso_admin, false),
			(u.deleted_at IS NOT NULL)
		 FROM public.app_users u
		 LEFT JOIN public.app_pegawai p
			ON p.app_user_id = u.id
		 WHERE `+whereDeleted+`
		   AND (
			$1 = '%%'
			OR lower(u.email) LIKE $1
			OR lower(COALESCE(NULLIF(p.full_name, ''), u.full_name, '')) LIKE $1
			OR lower(COALESCE(NULLIF(p.jabatan, ''), u.jabatan, '')) LIKE $1
			OR lower(COALESCE(p.golongan, '')) LIKE $1
			OR lower(COALESCE(p.nip, '')) LIKE $1
			OR lower(COALESCE(p.nik, '')) LIKE $1
		   )
		 ORDER BY (u.deleted_at IS NOT NULL) ASC, u.is_sso_admin DESC, COALESCE(NULLIF(p.full_name, ''), u.full_name, '') ASC, u.email ASC
		 LIMIT 200`,
		q,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []SSOAdminUser
	userIndex := make(map[string]int)
	for rows.Next() {
		var u SSOAdminUser
		if err := rows.Scan(
			&u.ID,
			&u.PegawaiID,
			&u.Email,
			&u.FullName,
			&u.Jabatan,
			&u.Golongan,
			&u.NIP,
			&u.NIK,
			&u.Alamat,
			&u.GelarDepan,
			&u.GelarBelakang,
			&u.Phone,
			&u.AuthUserID,
			&u.IsSSOAdmin,
			&u.IsDeleted,
		); err != nil {
			return nil, err
		}
		userIndex[u.ID] = len(users)
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return users, nil
	}

	mRows, err := r.pool.Query(
		ctx,
		`SELECT
			u.id::text,
			a.id::text,
			a.code,
			a.name,
			UPPER(COALESCE(NULLIF(TRIM(a.access_policy), ''), 'AUTO_USER')),
			COALESCE(m.role, 'user'),
			COALESCE(
				m.status,
				CASE
					WHEN UPPER(COALESCE(NULLIF(TRIM(a.access_policy), ''), 'AUTO_USER')) = 'AUTO_USER' THEN 'approved'
					ELSE 'disabled'
				END
			)
		 FROM public.app_users u
		 CROSS JOIN public.applications a
		 LEFT JOIN public.app_memberships m
			ON m.app_user_id = u.id
			AND m.application_id = a.id
			AND m.deleted_at IS NULL
		 WHERE a.is_active = TRUE
		 ORDER BY a.name ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer mRows.Close()

	for mRows.Next() {
		var uid string
		var mem SSOAdminUserMembership
		if err := mRows.Scan(
			&uid,
			&mem.ApplicationID,
			&mem.ApplicationCode,
			&mem.ApplicationName,
			&mem.AccessPolicy,
			&mem.Role,
			&mem.Status,
		); err != nil {
			return nil, err
		}
		if idx, ok := userIndex[uid]; ok {
			users[idx].Memberships = append(users[idx].Memberships, mem)
		}
	}
	return users, mRows.Err()
}

func (r *SSOAdminRepository) UpsertMembership(
	ctx context.Context,
	appUserID string,
	applicationID string,
	role string,
	status string,
) error {
	cleanRole := strings.ToLower(strings.TrimSpace(role))
	if cleanRole != "admin" {
		cleanRole = "user"
	}
	cleanStatus := strings.ToLower(strings.TrimSpace(status))
	switch cleanStatus {
	case "approved", "pending", "rejected", "disabled":
	default:
		cleanStatus = "pending"
	}

	_, err := r.pool.Exec(
		ctx,
		`INSERT INTO public.app_memberships (app_user_id, application_id, role, status)
		 VALUES ($1::uuid, $2::uuid, $3, $4)
		 ON CONFLICT (app_user_id, application_id)
		 DO UPDATE SET role = EXCLUDED.role, status = EXCLUDED.status`,
		strings.TrimSpace(appUserID),
		strings.TrimSpace(applicationID),
		cleanRole,
		cleanStatus,
	)
	return err
}

func (r *SSOAdminRepository) SetSSOAdmin(ctx context.Context, appUserID string, isAdmin bool) error {
	_, err := r.pool.Exec(
		ctx,
		`UPDATE public.app_users
		 SET is_sso_admin = $2
		 WHERE id = $1::uuid AND deleted_at IS NULL`,
		strings.TrimSpace(appUserID),
		isAdmin,
	)
	if err != nil {
		return err
	}
	if isAdmin {
		_, err = r.pool.Exec(
			ctx,
			`INSERT INTO public.app_memberships (app_user_id, application_id, role, status)
			 SELECT $1::uuid, id, 'admin', 'approved'
			 FROM public.applications
			 WHERE is_active = true
			 ON CONFLICT (app_user_id, application_id)
			 DO UPDATE SET role = 'admin', status = 'approved'`,
			strings.TrimSpace(appUserID),
		)
	}
	return err
}

func (r *SSOAdminRepository) GetUserByID(ctx context.Context, appUserID string) (*SSOAdminUser, error) {
	var u SSOAdminUser
	err := r.pool.QueryRow(
		ctx,
		`SELECT
			u.id::text,
			COALESCE(p.id::text, ''),
			u.email,
			COALESCE(NULLIF(p.full_name, ''), u.full_name, ''),
			COALESCE(NULLIF(p.jabatan, ''), u.jabatan, ''),
			COALESCE(p.golongan, ''),
			COALESCE(p.nip, ''),
			COALESCE(p.nik, ''),
			COALESCE(p.alamat, ''),
			COALESCE(p.gelar_depan, ''),
			COALESCE(p.gelar_belakang, ''),
			COALESCE(NULLIF(p.phone, ''), u.phone, ''),
			COALESCE(u.auth_user_id::text, ''),
			COALESCE(u.is_sso_admin, false),
			(u.deleted_at IS NOT NULL)
		 FROM public.app_users u
		 LEFT JOIN public.app_pegawai p
			ON p.app_user_id = u.id
		 WHERE u.id = $1::uuid`,
		strings.TrimSpace(appUserID),
	).Scan(
		&u.ID,
		&u.PegawaiID,
		&u.Email,
		&u.FullName,
		&u.Jabatan,
		&u.Golongan,
		&u.NIP,
		&u.NIK,
		&u.Alamat,
		&u.GelarDepan,
		&u.GelarBelakang,
		&u.Phone,
		&u.AuthUserID,
		&u.IsSSOAdmin,
		&u.IsDeleted,
	)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (r *SSOAdminRepository) GetUserByEmail(ctx context.Context, email string) (*SSOAdminUser, error) {
	var u SSOAdminUser
	err := r.pool.QueryRow(
		ctx,
		`SELECT
			u.id::text,
			COALESCE(p.id::text, ''),
			u.email,
			COALESCE(NULLIF(p.full_name, ''), u.full_name, ''),
			COALESCE(NULLIF(p.jabatan, ''), u.jabatan, ''),
			COALESCE(p.golongan, ''),
			COALESCE(p.nip, ''),
			COALESCE(p.nik, ''),
			COALESCE(p.alamat, ''),
			COALESCE(p.gelar_depan, ''),
			COALESCE(p.gelar_belakang, ''),
			COALESCE(NULLIF(p.phone, ''), u.phone, ''),
			COALESCE(u.auth_user_id::text, ''),
			COALESCE(u.is_sso_admin, false),
			(u.deleted_at IS NOT NULL)
		 FROM public.app_users u
		 LEFT JOIN public.app_pegawai p
			ON p.app_user_id = u.id
		 WHERE lower(u.email) = $1
		 LIMIT 1`,
		strings.ToLower(strings.TrimSpace(email)),
	).Scan(
		&u.ID,
		&u.PegawaiID,
		&u.Email,
		&u.FullName,
		&u.Jabatan,
		&u.Golongan,
		&u.NIP,
		&u.NIK,
		&u.Alamat,
		&u.GelarDepan,
		&u.GelarBelakang,
		&u.Phone,
		&u.AuthUserID,
		&u.IsSSOAdmin,
		&u.IsDeleted,
	)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (r *SSOAdminRepository) UpsertUser(
	ctx context.Context,
	email string,
	fullName string,
	jabatan string,
	phone string,
	authUserID string,
	isSSOAdmin bool,
) (string, error) {
	cleanEmail := strings.ToLower(strings.TrimSpace(email))
	cleanName := strings.TrimSpace(fullName)
	cleanJabatan := strings.TrimSpace(jabatan)
	cleanPhone := strings.TrimSpace(phone)
	cleanAuthID := strings.TrimSpace(authUserID)

	var appUserID string
	err := r.pool.QueryRow(
		ctx,
		`INSERT INTO public.app_users (id, email, full_name, jabatan, phone, auth_user_id, is_sso_admin)
		 VALUES (gen_random_uuid(), $1, $2, $3, NULLIF($4, ''), NULLIF($5, '')::uuid, $6)
		 ON CONFLICT (email) DO UPDATE SET
			full_name = CASE WHEN EXCLUDED.full_name <> '' THEN EXCLUDED.full_name ELSE public.app_users.full_name END,
			jabatan = CASE WHEN EXCLUDED.jabatan <> '' THEN EXCLUDED.jabatan ELSE public.app_users.jabatan END,
			phone = COALESCE(EXCLUDED.phone, public.app_users.phone),
			auth_user_id = COALESCE(EXCLUDED.auth_user_id, public.app_users.auth_user_id),
			is_sso_admin = CASE WHEN EXCLUDED.is_sso_admin THEN true ELSE public.app_users.is_sso_admin END,
			deleted_at = NULL
		 RETURNING id::text`,
		cleanEmail,
		cleanName,
		cleanJabatan,
		cleanPhone,
		cleanAuthID,
		isSSOAdmin,
	).Scan(&appUserID)
	if err != nil {
		return "", err
	}
	if isSSOAdmin {
		if err := r.SetSSOAdmin(ctx, appUserID, true); err != nil {
			return appUserID, err
		}
	}
	return appUserID, nil
}

func (r *SSOAdminRepository) UpdateUserProfile(
	ctx context.Context,
	appUserID string,
	fullName string,
	jabatan string,
	phone string,
) error {
	cleanID := strings.TrimSpace(appUserID)
	cleanName := strings.TrimSpace(fullName)
	cleanJabatan := strings.TrimSpace(jabatan)
	cleanPhone := strings.TrimSpace(phone)

	_, err := r.pool.Exec(
		ctx,
		`INSERT INTO public.app_pegawai (app_user_id, full_name, jabatan, phone)
		 VALUES ($1::uuid, $2, $3, NULLIF($4, ''))
		 ON CONFLICT (app_user_id) DO UPDATE
		 SET full_name = EXCLUDED.full_name,
		     jabatan = EXCLUDED.jabatan,
		     phone = EXCLUDED.phone,
		     deleted_at = NULL,
		     updated_at = now()`,
		cleanID,
		cleanName,
		cleanJabatan,
		cleanPhone,
	)
	return err
}

// UpdateBasicProfile updates self-service profile fields (full_name, phone, alamat)
// without modifying employment fields (nip, nik, jabatan, golongan, gelar).
func (r *SSOAdminRepository) UpdateBasicProfile(
	ctx context.Context,
	appUserID string,
	fullName string,
	phone string,
	alamat string,
) error {
	_, err := r.pool.Exec(
		ctx,
		`INSERT INTO public.app_pegawai (app_user_id, full_name, phone, alamat)
		 VALUES ($1::uuid, $2, NULLIF($3, ''), NULLIF($4, ''))
		 ON CONFLICT (app_user_id) DO UPDATE
		 SET full_name = EXCLUDED.full_name,
		     phone = EXCLUDED.phone,
		     alamat = EXCLUDED.alamat,
		     deleted_at = NULL,
		     updated_at = now()`,
		strings.TrimSpace(appUserID),
		strings.TrimSpace(fullName),
		strings.TrimSpace(phone),
		strings.TrimSpace(alamat),
	)
	return err
}
func (r *SSOAdminRepository) UpsertPegawaiDetail(
	ctx context.Context,
	appUserID string,
	fullName string,
	jabatan string,
	golongan string,
	phone string,
	nip string,
	nik string,
	alamat string,
	gelarDepan string,
	gelarBelakang string,
) error {
	_, err := r.pool.Exec(
		ctx,
		`INSERT INTO public.app_pegawai (
			app_user_id, full_name, jabatan, golongan, phone,
			nip, nik, alamat, gelar_depan, gelar_belakang
		)
		VALUES (
			$1::uuid, $2, $3, $4, NULLIF($5, ''),
			NULLIF($6, ''), NULLIF($7, ''), NULLIF($8, ''), NULLIF($9, ''), NULLIF($10, '')
		)
		ON CONFLICT (app_user_id) DO UPDATE
		SET full_name = CASE WHEN EXCLUDED.full_name <> '' THEN EXCLUDED.full_name ELSE public.app_pegawai.full_name END,
		    jabatan = EXCLUDED.jabatan,
		    golongan = EXCLUDED.golongan,
		    phone = EXCLUDED.phone,
		    nip = EXCLUDED.nip,
		    nik = EXCLUDED.nik,
		    alamat = EXCLUDED.alamat,
		    gelar_depan = EXCLUDED.gelar_depan,
		    gelar_belakang = EXCLUDED.gelar_belakang,
		    deleted_at = NULL,
		    updated_at = now()`,
		strings.TrimSpace(appUserID),
		strings.TrimSpace(fullName),
		strings.TrimSpace(jabatan),
		strings.TrimSpace(golongan),
		strings.TrimSpace(phone),
		strings.TrimSpace(nip),
		strings.TrimSpace(nik),
		strings.TrimSpace(alamat),
		strings.TrimSpace(gelarDepan),
		strings.TrimSpace(gelarBelakang),
	)
	return err
}

// BackfillUserMissingFields fills empty full_name, jabatan, or phone on an existing pegawai
// without overwriting fields that are already populated.
func (r *SSOAdminRepository) BackfillUserMissingFields(
	ctx context.Context,
	appUserID string,
	fullName string,
	jabatan string,
	phone string,
) (bool, error) {
	return r.BackfillPegawaiMissingFields(ctx, appUserID, fullName, jabatan, "", phone, "", "", "", "", "")
}

// BackfillPegawaiMissingFields fills empty pegawai fields without overwriting populated values.
func (r *SSOAdminRepository) BackfillPegawaiMissingFields(
	ctx context.Context,
	appUserID string,
	fullName string,
	jabatan string,
	golongan string,
	phone string,
	nip string,
	nik string,
	alamat string,
	gelarDepan string,
	gelarBelakang string,
) (bool, error) {
	cleanName := strings.TrimSpace(fullName)
	cleanJabatan := strings.TrimSpace(jabatan)
	cleanGolongan := strings.TrimSpace(golongan)
	cleanPhone := strings.TrimSpace(phone)
	cleanNIP := strings.TrimSpace(nip)
	cleanNIK := strings.TrimSpace(nik)
	cleanAlamat := strings.TrimSpace(alamat)
	cleanGelarDepan := strings.TrimSpace(gelarDepan)
	cleanGelarBelakang := strings.TrimSpace(gelarBelakang)
	if cleanName == "" && cleanJabatan == "" && cleanGolongan == "" && cleanPhone == "" &&
		cleanNIP == "" && cleanNIK == "" && cleanAlamat == "" && cleanGelarDepan == "" && cleanGelarBelakang == "" {
		return false, nil
	}

	tag, err := r.pool.Exec(
		ctx,
		`INSERT INTO public.app_pegawai (
			app_user_id, full_name, jabatan, golongan, phone,
			nip, nik, alamat, gelar_depan, gelar_belakang
		)
		VALUES (
			$1::uuid, $2, $3, $4, NULLIF($5, ''),
			NULLIF($6, ''), NULLIF($7, ''), NULLIF($8, ''), NULLIF($9, ''), NULLIF($10, '')
		)
		ON CONFLICT (app_user_id) DO UPDATE
		SET full_name = CASE WHEN COALESCE(TRIM(public.app_pegawai.full_name), '') = '' AND EXCLUDED.full_name <> '' THEN EXCLUDED.full_name ELSE public.app_pegawai.full_name END,
		    jabatan = CASE WHEN COALESCE(TRIM(public.app_pegawai.jabatan), '') = '' AND EXCLUDED.jabatan <> '' THEN EXCLUDED.jabatan ELSE public.app_pegawai.jabatan END,
		    golongan = CASE WHEN COALESCE(TRIM(public.app_pegawai.golongan), '') = '' AND EXCLUDED.golongan <> '' THEN EXCLUDED.golongan ELSE public.app_pegawai.golongan END,
		    phone = CASE WHEN COALESCE(TRIM(public.app_pegawai.phone), '') = '' AND COALESCE(EXCLUDED.phone, '') <> '' THEN EXCLUDED.phone ELSE public.app_pegawai.phone END,
		    nip = CASE WHEN COALESCE(TRIM(public.app_pegawai.nip), '') = '' AND COALESCE(EXCLUDED.nip, '') <> '' THEN EXCLUDED.nip ELSE public.app_pegawai.nip END,
		    nik = CASE WHEN COALESCE(TRIM(public.app_pegawai.nik), '') = '' AND COALESCE(EXCLUDED.nik, '') <> '' THEN EXCLUDED.nik ELSE public.app_pegawai.nik END,
		    alamat = CASE WHEN COALESCE(TRIM(public.app_pegawai.alamat), '') = '' AND COALESCE(EXCLUDED.alamat, '') <> '' THEN EXCLUDED.alamat ELSE public.app_pegawai.alamat END,
		    gelar_depan = CASE WHEN COALESCE(TRIM(public.app_pegawai.gelar_depan), '') = '' AND COALESCE(EXCLUDED.gelar_depan, '') <> '' THEN EXCLUDED.gelar_depan ELSE public.app_pegawai.gelar_depan END,
		    gelar_belakang = CASE WHEN COALESCE(TRIM(public.app_pegawai.gelar_belakang), '') = '' AND COALESCE(EXCLUDED.gelar_belakang, '') <> '' THEN EXCLUDED.gelar_belakang ELSE public.app_pegawai.gelar_belakang END,
		    updated_at = now()
		WHERE (COALESCE(TRIM(public.app_pegawai.full_name), '') = '' AND $2 <> '')
		   OR (COALESCE(TRIM(public.app_pegawai.jabatan), '') = '' AND $3 <> '')
		   OR (COALESCE(TRIM(public.app_pegawai.golongan), '') = '' AND $4 <> '')
		   OR (COALESCE(TRIM(public.app_pegawai.phone), '') = '' AND $5 <> '')
		   OR (COALESCE(TRIM(public.app_pegawai.nip), '') = '' AND $6 <> '')
		   OR (COALESCE(TRIM(public.app_pegawai.nik), '') = '' AND $7 <> '')
		   OR (COALESCE(TRIM(public.app_pegawai.alamat), '') = '' AND $8 <> '')
		   OR (COALESCE(TRIM(public.app_pegawai.gelar_depan), '') = '' AND $9 <> '')
		   OR (COALESCE(TRIM(public.app_pegawai.gelar_belakang), '') = '' AND $10 <> '')`,
		strings.TrimSpace(appUserID),
		cleanName,
		cleanJabatan,
		cleanGolongan,
		cleanPhone,
		cleanNIP,
		cleanNIK,
		cleanAlamat,
		cleanGelarDepan,
		cleanGelarBelakang,
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// ListDistinctJabatan returns all distinct non-empty jabatan values stored in app_pegawai.
func (r *SSOAdminRepository) ListDistinctJabatan(ctx context.Context) ([]string, error) {
	if r == nil || r.pool == nil {
		return nil, nil
	}
	rows, err := r.pool.Query(
		ctx,
		`SELECT DISTINCT BTRIM(jabatan)
		 FROM public.app_pegawai
		 WHERE deleted_at IS NULL
		   AND COALESCE(BTRIM(jabatan), '') <> ''
		 ORDER BY BTRIM(jabatan) ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var val string
		if err := rows.Scan(&val); err != nil {
			return nil, err
		}
		if strings.TrimSpace(val) != "" {
			out = append(out, strings.TrimSpace(val))
		}
	}
	return out, rows.Err()
}

func (r *SSOAdminRepository) SoftDeleteUser(ctx context.Context, appUserID string) error {
	uid := strings.TrimSpace(appUserID)
	if _, err := r.pool.Exec(
		ctx,
		`UPDATE public.app_users
		 SET deleted_at = now(), is_sso_admin = false
		 WHERE id = $1::uuid AND deleted_at IS NULL`,
		uid,
	); err != nil {
		return err
	}
	_, err := r.pool.Exec(
		ctx,
		`UPDATE public.sso_browser_sessions
		 SET revoked_at = now()
		 WHERE app_user_id = $1::uuid AND revoked_at IS NULL`,
		uid,
	)
	return err
}

func (r *SSOAdminRepository) RestoreUser(ctx context.Context, appUserID string) error {
	_, err := r.pool.Exec(
		ctx,
		`UPDATE public.app_users
		 SET deleted_at = NULL
		 WHERE id = $1::uuid`,
		strings.TrimSpace(appUserID),
	)
	return err
}

func (r *SSOAdminRepository) BulkUpsertMemberships(
	ctx context.Context,
	appUserIDs []string,
	applicationID string,
	role string,
	status string,
) (int64, error) {
	if len(appUserIDs) == 0 {
		return 0, nil
	}
	cleanRole := strings.ToLower(strings.TrimSpace(role))
	if cleanRole != "admin" {
		cleanRole = "user"
	}
	cleanStatus := strings.ToLower(strings.TrimSpace(status))
	switch cleanStatus {
	case "approved", "pending", "rejected", "disabled":
	default:
		cleanStatus = "approved"
	}
	tag, err := r.pool.Exec(
		ctx,
		`INSERT INTO public.app_memberships (app_user_id, application_id, role, status)
		 SELECT u.id, $2::uuid, $3, $4
		 FROM public.app_users u
		 WHERE u.id = ANY($1::uuid[]) AND u.deleted_at IS NULL
		 ON CONFLICT (app_user_id, application_id)
		 DO UPDATE SET role = EXCLUDED.role, status = EXCLUDED.status`,
		appUserIDs,
		strings.TrimSpace(applicationID),
		cleanRole,
		cleanStatus,
	)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (r *SSOAdminRepository) BulkSoftDeleteUsers(
	ctx context.Context,
	appUserIDs []string,
	excludeUserID string,
) (int64, error) {
	if len(appUserIDs) == 0 {
		return 0, nil
	}
	tag, err := r.pool.Exec(
		ctx,
		`UPDATE public.app_users
		 SET deleted_at = now(), is_sso_admin = false
		 WHERE id = ANY($1::uuid[])
		   AND id::text <> $2
		   AND deleted_at IS NULL`,
		appUserIDs,
		strings.TrimSpace(excludeUserID),
	)
	if err != nil {
		return 0, err
	}
	_, _ = r.pool.Exec(
		ctx,
		`UPDATE public.sso_browser_sessions
		 SET revoked_at = now()
		 WHERE app_user_id = ANY($1::uuid[])
		   AND app_user_id::text <> $2
		   AND revoked_at IS NULL`,
		appUserIDs,
		strings.TrimSpace(excludeUserID),
	)
	return tag.RowsAffected(), nil
}

func (r *SSOAdminRepository) DeleteApplication(ctx context.Context, code string) (string, error) {
	cleanCode := strings.ToLower(strings.TrimSpace(code))
	if cleanCode == "" {
		return "", nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var appID, clientID string
	err = tx.QueryRow(
		ctx,
		`SELECT id::text, COALESCE(client_id, '')
		 FROM public.applications
		 WHERE LOWER(code) = LOWER($1)
		 LIMIT 1`,
		cleanCode,
	).Scan(&appID, &clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}

	if _, err := tx.Exec(ctx, `DELETE FROM public.app_memberships WHERE application_id = $1`, appID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.applications WHERE id = $1`, appID); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return clientID, nil
}

// FindActiveApplication looks up an active application by client_id or code.
func (r *SSOAdminRepository) FindActiveApplication(ctx context.Context, clientIDOrCode string) (*SSOAdminApplication, error) {
	if r == nil || r.pool == nil {
		return nil, nil
	}
	needle := strings.TrimSpace(clientIDOrCode)
	if needle == "" {
		return nil, nil
	}
	var app SSOAdminApplication
	err := r.pool.QueryRow(
		ctx,
		`SELECT
			id::text,
			code,
			name,
			is_active,
			COALESCE(client_id, ''),
			COALESCE(NULLIF(access_policy, ''), 'AUTO_USER'),
			COALESCE(redirect_uris, '{}'),
			COALESCE(post_logout_redirect_uris, '{}'),
			COALESCE(launch_url, ''),
			COALESCE(description, ''),
			COALESCE(logo_url, ''),
			port,
			backend_port
		 FROM public.applications
		 WHERE is_active = TRUE
		   AND (LOWER(COALESCE(client_id, '')) = LOWER($1) OR LOWER(code) = LOWER($1))
		 LIMIT 1`,
		needle,
	).Scan(
		&app.ID,
		&app.Code,
		&app.Name,
		&app.IsActive,
		&app.ClientID,
		&app.AccessPolicy,
		&app.RedirectURIs,
		&app.PostLogoutRedirectURIs,
		&app.LaunchURL,
		&app.Description,
		&app.LogoURL,
		&app.Port,
		&app.BackendPort,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &app, nil
}

// IsApplicationAdmin reports whether appUserID is a Superadmin SSO or an approved admin of applicationID.
func (r *SSOAdminRepository) IsApplicationAdmin(ctx context.Context, appUserID string, applicationID string) (bool, error) {
	if r == nil || r.pool == nil {
		return false, nil
	}
	uid := strings.TrimSpace(appUserID)
	appID := strings.TrimSpace(applicationID)
	if uid == "" || appID == "" {
		return false, nil
	}
	var allowed bool
	err := r.pool.QueryRow(
		ctx,
		`SELECT EXISTS (
			SELECT 1 FROM public.app_users u
			WHERE u.id = $1::uuid
			  AND u.deleted_at IS NULL
			  AND COALESCE(u.is_sso_admin, false) = TRUE
		) OR EXISTS (
			SELECT 1 FROM public.app_memberships m
			JOIN public.app_users u ON u.id = m.app_user_id AND u.deleted_at IS NULL
			WHERE m.app_user_id = $1::uuid
			  AND m.application_id = $2::uuid
			  AND m.deleted_at IS NULL
			  AND m.status = 'approved'
			  AND LOWER(m.role) = 'admin'
		)`,
		uid,
		appID,
	).Scan(&allowed)
	if err != nil {
		return false, err
	}
	return allowed, nil
}
