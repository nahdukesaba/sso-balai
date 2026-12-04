package handlers

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/nahdukesaba/sso-balai/internal/repository"
	"github.com/nahdukesaba/sso-balai/internal/services"
)

const (
	ssoAdminCSRFCookie     = "balai_sso_admin_csrf"
	defaultSSOUserPassword = "balaisumut"
)

func (h *BrowserSSOHandler) SetAdminRepository(repo *repository.SSOAdminRepository) {
	if h != nil {
		h.adminRepo = repo
	}
}

func (h *BrowserSSOHandler) SetAdminAuthService(auth *services.SupabaseAdminService) {
	if h != nil {
		h.adminAuth = auth
	}
}

func (h *BrowserSSOHandler) requireSSOAdmin(c *fiber.Ctx) (string, string, bool) {
	if h == nil || h.service == nil || h.adminRepo == nil {
		_ = browserSSOError(c, fiber.StatusServiceUnavailable, "admin_unavailable", "Admin SSO tidak tersedia.")
		return "", "", false
	}
	token := strings.TrimSpace(c.Cookies(browserSSOSessionCookie))
	if token == "" {
		_ = c.Redirect("/account/login", fiber.StatusSeeOther)
		return "", "", false
	}
	identity, err := h.service.ResolveBrowserIdentity(c.UserContext(), token)
	if err != nil || identity == nil || identity.User == nil {
		_ = c.Redirect("/account/login", fiber.StatusSeeOther)
		return "", "", false
	}
	isAdmin, err := h.adminRepo.IsSSOAdmin(c.UserContext(), identity.User.ID)
	if err != nil || !isAdmin {
		_ = browserSSOError(c, fiber.StatusForbidden, "forbidden", "Akses khusus Admin Pusat SSO.")
		return "", "", false
	}
	return identity.User.ID, identity.User.FullName, true
}

func (h *BrowserSSOHandler) AdminSSOPage(c *fiber.Ctx) error {
	_, adminName, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}

	csrf, err := services.RandomBrowserSSOToken(32)
	if err != nil {
		return browserSSOError(c, fiber.StatusInternalServerError, "admin_unavailable", "Gagal menyiapkan sesi admin.")
	}
	h.setCookie(c, ssoAdminCSRFCookie, csrf, 1800, time.Time{})

	apps, err := h.adminRepo.ListApplications(c.UserContext())
	if err != nil {
		return browserSSOError(c, fiber.StatusInternalServerError, "admin_unavailable", "Gagal memuat daftar aplikasi.")
	}
	search := strings.TrimSpace(c.Query("q"))
	filter := strings.ToLower(strings.TrimSpace(c.Query("filter")))
	if filter != "deleted" && filter != "all" {
		filter = "active"
	}
	users, err := h.adminRepo.ListUsers(c.UserContext(), search, filter)
	if err != nil {
		return browserSSOError(c, fiber.StatusInternalServerError, "admin_unavailable", "Gagal memuat daftar pengguna.")
	}

	type appRow struct {
		repository.SSOAdminApplication
		RedirectURIsCSV           string
		PostLogoutRedirectURIsCSV string
	}
	appRows := make([]appRow, 0, len(apps))
	for _, a := range apps {
		appRows = append(appRows, appRow{
			SSOAdminApplication:       a,
			RedirectURIsCSV:           strings.Join(a.RedirectURIs, ", "),
			PostLogoutRedirectURIsCSV: strings.Join(a.PostLogoutRedirectURIs, ", "),
		})
	}

	nonce, err := services.RandomBrowserSSOToken(16)
	if err != nil {
		nonce = csrf[:16]
	}
	setAccountPortalPageHeaders(c)
	c.Set("Content-Security-Policy", "default-src 'none'; img-src 'self' data: https:; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	pegawaiTotal := len(users)
	pegawaiLengkap := 0
	for _, u := range users {
		if strings.TrimSpace(u.FullName) != "" &&
			strings.TrimSpace(u.Phone) != "" &&
			strings.TrimSpace(u.Golongan) != "" &&
			(strings.TrimSpace(u.NIP) != "" || strings.TrimSpace(u.NIK) != "") {
			pegawaiLengkap++
		}
	}
	pegawaiBelumLengkap := pegawaiTotal - pegawaiLengkap

	appsTotal := len(apps)
	appsActive := 0
	appsPrivate := 0
	for _, a := range apps {
		if a.IsActive {
			appsActive++
		}
		if strings.EqualFold(strings.TrimSpace(a.AccessPolicy), "RESTRICTED") {
			appsPrivate++
		}
	}
	appsInactive := appsTotal - appsActive
	dbJabatan, _ := h.adminRepo.ListDistinctJabatan(c.UserContext())
	jabatanOptions := mergeJabatanOptions(dbJabatan)

	var out strings.Builder
	ssoOrigin := requestOrigin(c)
	err = ssoAdminTemplate.Execute(&out, struct {
		AdminName           string
		CSRF                string
		Nonce               string
		Tab                 string
		Search              string
		Filter              string
		Message             string
		Error               string
		SSOOrigin           string
		DocsTemplate        string
		DocsMarkdown        string
		Apps                []appRow
		Users               []repository.SSOAdminUser
		JabatanOptions      []string
		PegawaiTotal        int
		PegawaiLengkap      int
		PegawaiBelumLengkap int
		AppsTotal           int
		AppsActive          int
		AppsInactive        int
		AppsPrivate         int
	}{
		AdminName:           adminName,
		CSRF:                csrf,
		Nonce:               nonce,
		Tab:                 normalizeAdminTab(c.Query("tab")),
		Search:              search,
		Filter:              filter,
		Message:             strings.TrimSpace(c.Query("msg")),
		Error:               strings.TrimSpace(c.Query("err")),
		SSOOrigin:           ssoOrigin,
		DocsTemplate:        buildSSOIntegrationMarkdownTemplate(ssoOrigin),
		DocsMarkdown:        buildSSOIntegrationMarkdown(ssoOrigin),
		Apps:                appRows,
		Users:               users,
		JabatanOptions:      jabatanOptions,
		PegawaiTotal:        pegawaiTotal,
		PegawaiLengkap:      pegawaiLengkap,
		PegawaiBelumLengkap: pegawaiBelumLengkap,
		AppsTotal:           appsTotal,
		AppsActive:          appsActive,
		AppsInactive:        appsInactive,
		AppsPrivate:         appsPrivate,
	})
	if err != nil {
		return err
	}
	return c.SendString(out.String())
}

func (h *BrowserSSOHandler) AdminSSOSaveApp(c *fiber.Ctx) error {
	_, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=apps&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	code := strings.ToLower(strings.TrimSpace(c.FormValue("code")))
	name := strings.TrimSpace(c.FormValue("name"))
	clientID := strings.TrimSpace(c.FormValue("client_id"))
	policy := strings.ToUpper(strings.TrimSpace(c.FormValue("access_policy")))
	if policy == "" {
		policy = services.ApplicationAccessAutoUser
	}
	launchURL := strings.TrimSpace(c.FormValue("launch_url"))
	description := strings.TrimSpace(c.FormValue("description"))
	isActive := c.FormValue("is_active") == "on" || c.FormValue("is_active") == "true"
	redirectURIs := splitTrimmedCSV(c.FormValue("redirect_uris"))
	postLogoutURIs := splitTrimmedCSV(c.FormValue("post_logout_redirect_uris"))
	if len(postLogoutURIs) == 0 && launchURL != "" {
		postLogoutURIs = []string{launchURL}
	}

	if code == "" || name == "" || clientID == "" || launchURL == "" || len(redirectURIs) == 0 {
		return c.Redirect("/admin/sso?tab=apps&err="+url.QueryEscape("Code, Nama, Client ID, Launch URL, dan Redirect URIs wajib diisi."), fiber.StatusSeeOther)
	}

	var fePort, bePort *int
	if raw := strings.TrimSpace(c.FormValue("port")); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p > 0 {
			fePort = &p
		}
	}
	if raw := strings.TrimSpace(c.FormValue("backend_port")); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p > 0 {
			bePort = &p
		}
	}

	logoURL := strings.TrimSpace(c.FormValue("logo_url"))
	if fh, err := c.FormFile("logo_file"); err == nil && fh != nil && fh.Size > 0 {
		if fh.Size > 256*1024 {
			return c.Redirect("/admin/sso?tab=apps&err="+url.QueryEscape("Ukuran file logo maksimal 256 KB."), fiber.StatusSeeOther)
		}
		if f, err := fh.Open(); err == nil {
			rawBytes, readErr := io.ReadAll(io.LimitReader(f, 256*1024+1))
			_ = f.Close()
			if readErr == nil && len(rawBytes) > 0 && len(rawBytes) <= 256*1024 {
				mimeType := http.DetectContentType(rawBytes)
				lowerName := strings.ToLower(fh.Filename)
				if strings.HasSuffix(lowerName, ".svg") && (strings.Contains(mimeType, "text/plain") || strings.Contains(mimeType, "text/xml")) {
					mimeType = "image/svg+xml"
				}
				if strings.HasPrefix(mimeType, "image/") {
					logoURL = "data:" + mimeType + ";base64," + base64.StdEncoding.EncodeToString(rawBytes)
				}
			}
		}
	}

	app := repository.SSOAdminApplication{
		Code:                   code,
		Name:                   name,
		IsActive:               isActive,
		ClientID:               clientID,
		AccessPolicy:           policy,
		RedirectURIs:           redirectURIs,
		PostLogoutRedirectURIs: postLogoutURIs,
		LaunchURL:              launchURL,
		Description:            description,
		LogoURL:                logoURL,
		Port:                   fePort,
		BackendPort:            bePort,
	}

	if err := h.adminRepo.UpsertApplication(c.UserContext(), app); err != nil {
		return c.Redirect("/admin/sso?tab=apps&err="+url.QueryEscape("Gagal menyimpan aplikasi: "+err.Error()), fiber.StatusSeeOther)
	}

	// Live-sync into BrowserSSOService & AccountPortalService without restart.
	if isActive {
		secretBytes := make([]byte, 24)
		_, _ = rand.Read(secretBytes)
		if err := h.service.UpsertClient(services.BrowserSSOClient{
			ClientID:               clientID,
			ApplicationCode:        code,
			AccessPolicy:           policy,
			IntrospectionSecret:    hex.EncodeToString(secretBytes),
			RedirectURIs:           redirectURIs,
			PostLogoutRedirectURIs: postLogoutURIs,
		}); err != nil {
			return c.Redirect("/admin/sso?tab=apps&err="+url.QueryEscape("Tersimpan di DB, tetapi URL tidak valid: "+err.Error()), fiber.StatusSeeOther)
		}
		if h.portalService != nil {
			_ = h.portalService.RegisterApplication(code, name, description, launchURL)
		}
	} else {
		h.service.RemoveClient(clientID)
		if h.portalService != nil {
			h.portalService.RemoveApplication(code)
		}
	}

	return c.Redirect("/admin/sso?tab=apps&msg="+url.QueryEscape("Aplikasi "+name+" berhasil disimpan dan langsung aktif."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) AdminSSODeleteApp(c *fiber.Ctx) error {
	_, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=apps&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}
	code := strings.ToLower(strings.TrimSpace(c.FormValue("code")))
	if code == "" {
		return c.Redirect("/admin/sso?tab=apps&err="+url.QueryEscape("Kode aplikasi tidak valid."), fiber.StatusSeeOther)
	}
	clientID, err := h.adminRepo.DeleteApplication(c.UserContext(), code)
	if err != nil {
		return c.Redirect("/admin/sso?tab=apps&err="+url.QueryEscape("Gagal menghapus aplikasi: "+err.Error()), fiber.StatusSeeOther)
	}
	if clientID != "" {
		h.service.RemoveClient(clientID)
	}
	if h.portalService != nil {
		h.portalService.RemoveApplication(code)
	}
	return c.Redirect("/admin/sso?tab=apps&msg="+url.QueryEscape("Aplikasi "+code+" berhasil dihapus."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) AdminSSOSaveMembership(c *fiber.Ctx) error {
	_, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	userID := strings.TrimSpace(c.FormValue("app_user_id"))
	appID := strings.TrimSpace(c.FormValue("application_id"))
	role := strings.TrimSpace(c.FormValue("role"))
	status := strings.TrimSpace(c.FormValue("status"))
	search := strings.TrimSpace(c.FormValue("q"))

	if userID == "" || appID == "" {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Pengguna dan aplikasi wajib dipilih."), fiber.StatusSeeOther)
	}
	if err := h.adminRepo.UpsertMembership(c.UserContext(), userID, appID, role, status); err != nil {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&err="+url.QueryEscape("Gagal memperbarui akses pengguna."), fiber.StatusSeeOther)
	}
	return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&msg="+url.QueryEscape("Akses & role pengguna berhasil diperbarui."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) AdminSSOToggleSuperAdmin(c *fiber.Ctx) error {
	currentUserID, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	targetID := strings.TrimSpace(c.FormValue("app_user_id"))
	isAdmin := c.FormValue("is_sso_admin") == "true"
	search := strings.TrimSpace(c.FormValue("q"))
	if targetID == "" {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Pengguna tidak valid."), fiber.StatusSeeOther)
	}
	if targetID == currentUserID && !isAdmin {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&err="+url.QueryEscape("Tidak dapat mencabut hak Admin Pusat dari akun sendiri."), fiber.StatusSeeOther)
	}
	if err := h.adminRepo.SetSSOAdmin(c.UserContext(), targetID, isAdmin); err != nil {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&err="+url.QueryEscape("Gagal mengubah status Admin Pusat."), fiber.StatusSeeOther)
	}
	return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&msg="+url.QueryEscape("Status Admin Pusat SSO berhasil diperbarui."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) provisionAuthAndAppUser(
	c *fiber.Ctx,
	email string,
	fullName string,
	jabatan string,
	phone string,
	password string,
	isSSOAdmin bool,
	updateExistingAuthPassword bool,
) (string, error) {
	cleanEmail := strings.ToLower(strings.TrimSpace(email))
	if cleanEmail == "" || !strings.Contains(cleanEmail, "@") {
		return "", fmt.Errorf("email tidak valid")
	}
	if strings.TrimSpace(fullName) == "" {
		return "", fmt.Errorf("nama lengkap wajib diisi")
	}

	var authUserID string
	if h.adminAuth != nil {
		existing, _ := h.adminAuth.FindUserByEmail(c.UserContext(), cleanEmail)
		if existing != nil && existing.ID != "" {
			authUserID = existing.ID
			if updateExistingAuthPassword && password != "" {
				_ = h.adminAuth.UpdateUser(c.UserContext(), authUserID, fullName, password)
			}
		} else if password != "" {
			created, err := h.adminAuth.CreateUser(c.UserContext(), cleanEmail, password, fullName)
			if err != nil {
				return "", err
			}
			authUserID = created.ID
		} else {
			invited, err := h.adminAuth.InviteUser(c.UserContext(), cleanEmail, fullName)
			if err != nil {
				return "", err
			}
			authUserID = invited.ID
		}
	}

	return h.adminRepo.UpsertUser(c.UserContext(), cleanEmail, fullName, jabatan, phone, authUserID, isSSOAdmin)
}

func (h *BrowserSSOHandler) AdminSSOCreateUser(c *fiber.Ctx) error {
	_, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	email := strings.ToLower(strings.TrimSpace(c.FormValue("email")))
	fullName := strings.TrimSpace(c.FormValue("full_name"))
	jabatan := formatJabatan(c.FormValue("jabatan"))
	phone := strings.TrimSpace(c.FormValue("phone"))
	password := c.FormValue("password")
	if strings.TrimSpace(password) == "" {
		password = defaultSSOUserPassword
	}
	isSSOAdmin := c.FormValue("is_sso_admin") == "on" || c.FormValue("is_sso_admin") == "true"

	if len(password) < 8 {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Password minimal 8 karakter."), fiber.StatusSeeOther)
	}

	appUserID, err := h.provisionAuthAndAppUser(c, email, fullName, jabatan, phone, password, isSSOAdmin, true)
	if err != nil {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Gagal membuat user: "+err.Error()), fiber.StatusSeeOther)
	}

	initialRole := strings.TrimSpace(c.FormValue("initial_role"))
	if form, formErr := c.MultipartForm(); formErr == nil && form != nil {
		for _, appID := range form.Value["app_ids"] {
			_ = h.adminRepo.UpsertMembership(c.UserContext(), appUserID, appID, initialRole, "approved")
		}
	} else if args := c.Context().PostArgs().PeekMulti("app_ids"); len(args) > 0 {
		for _, raw := range args {
			_ = h.adminRepo.UpsertMembership(c.UserContext(), appUserID, string(raw), initialRole, "approved")
		}
	}

	return c.Redirect("/admin/sso?tab=users&msg="+url.QueryEscape("User "+email+" berhasil ditambahkan."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) AdminSSOUpdateUser(c *fiber.Ctx) error {
	_, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	userID := strings.TrimSpace(c.FormValue("app_user_id"))
	fullName := strings.TrimSpace(c.FormValue("full_name"))
	jabatan := formatJabatan(c.FormValue("jabatan"))
	phone := strings.TrimSpace(c.FormValue("phone"))
	newPassword := c.FormValue("new_password")
	search := strings.TrimSpace(c.FormValue("q"))
	filter := strings.TrimSpace(c.FormValue("filter"))

	if userID == "" || fullName == "" {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&err="+url.QueryEscape("Nama lengkap wajib diisi."), fiber.StatusSeeOther)
	}
	if newPassword != "" && len(newPassword) < 8 {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&err="+url.QueryEscape("Password baru minimal 8 karakter."), fiber.StatusSeeOther)
	}

	user, err := h.adminRepo.GetUserByID(c.UserContext(), userID)
	if err != nil {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&err="+url.QueryEscape("User tidak ditemukan."), fiber.StatusSeeOther)
	}
	if err := h.adminRepo.UpdateUserProfile(c.UserContext(), userID, fullName, jabatan, phone); err != nil {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&err="+url.QueryEscape("Gagal memperbarui profil user."), fiber.StatusSeeOther)
	}
	if h.adminAuth != nil && user.AuthUserID != "" {
		if err := h.adminAuth.UpdateUser(c.UserContext(), user.AuthUserID, fullName, newPassword); err != nil {
			return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&err="+url.QueryEscape("Profil tersimpan, tetapi gagal update password/auth: "+err.Error()), fiber.StatusSeeOther)
		}
	}

	return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&msg="+url.QueryEscape("Data user "+user.Email+" berhasil diperbarui."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) AdminSSOSavePegawai(c *fiber.Ctx) error {
	_, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=pegawai&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}
	userID := strings.TrimSpace(c.FormValue("app_user_id"))
	fullName := strings.TrimSpace(c.FormValue("full_name"))
	jabatan := formatJabatan(c.FormValue("jabatan"))
	golongan := normalizeGolongan(c.FormValue("golongan"))
	phone := strings.TrimSpace(c.FormValue("phone"))
	nip := strings.TrimSpace(c.FormValue("nip"))
	nik := strings.TrimSpace(c.FormValue("nik"))
	alamat := strings.TrimSpace(c.FormValue("alamat"))
	gelarDepan := strings.TrimSpace(c.FormValue("gelar_depan"))
	gelarBelakang := strings.TrimSpace(c.FormValue("gelar_belakang"))
	search := strings.TrimSpace(c.FormValue("q"))
	filter := strings.TrimSpace(c.FormValue("filter"))

	if userID == "" || fullName == "" {
		return c.Redirect("/admin/sso?tab=pegawai&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&err="+url.QueryEscape("ID pegawai dan Nama Lengkap wajib diisi."), fiber.StatusSeeOther)
	}
	user, err := h.adminRepo.GetUserByID(c.UserContext(), userID)
	if err != nil || user == nil {
		return c.Redirect("/admin/sso?tab=pegawai&err="+url.QueryEscape("Data pengguna tidak ditemukan."), fiber.StatusSeeOther)
	}
	if err := h.adminRepo.UpsertPegawaiDetail(
		c.UserContext(),
		userID,
		fullName,
		jabatan,
		golongan,
		phone,
		nip,
		nik,
		alamat,
		gelarDepan,
		gelarBelakang,
	); err != nil {
		return c.Redirect("/admin/sso?tab=pegawai&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&err="+url.QueryEscape("Gagal menyimpan data pegawai: "+err.Error()), fiber.StatusSeeOther)
	}
	return c.Redirect("/admin/sso?tab=pegawai&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&msg="+url.QueryEscape("Data pegawai "+fullName+" berhasil diperbarui."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) AdminSSOResetPassword(c *fiber.Ctx) error {
	_, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	targetID := strings.TrimSpace(c.FormValue("app_user_id"))
	search := strings.TrimSpace(c.FormValue("q"))
	filter := strings.TrimSpace(c.FormValue("filter"))
	if targetID == "" {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Pengguna tidak valid."), fiber.StatusSeeOther)
	}

	user, err := h.adminRepo.GetUserByID(c.UserContext(), targetID)
	if err != nil || user == nil {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&err="+url.QueryEscape("Pengguna tidak ditemukan."), fiber.StatusSeeOther)
	}
	if h.adminAuth == nil || strings.TrimSpace(user.AuthUserID) == "" {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&err="+url.QueryEscape("Akun Supabase Auth untuk pengguna ini belum tertaut."), fiber.StatusSeeOther)
	}
	if err := h.adminAuth.UpdateUser(c.UserContext(), user.AuthUserID, user.FullName, defaultSSOUserPassword); err != nil {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&err="+url.QueryEscape("Gagal mereset password: "+err.Error()), fiber.StatusSeeOther)
	}

	return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&msg="+url.QueryEscape("Password "+user.Email+" berhasil direset menjadi: "+defaultSSOUserPassword), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) AdminSSODeleteUser(c *fiber.Ctx) error {
	currentUserID, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	targetID := strings.TrimSpace(c.FormValue("app_user_id"))
	search := strings.TrimSpace(c.FormValue("q"))
	if targetID == "" || targetID == currentUserID {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&err="+url.QueryEscape("Tidak dapat menghapus akun sendiri."), fiber.StatusSeeOther)
	}
	if err := h.adminRepo.SoftDeleteUser(c.UserContext(), targetID); err != nil {
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&err="+url.QueryEscape("Gagal menghapus user."), fiber.StatusSeeOther)
	}
	return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&msg="+url.QueryEscape("User berhasil dinonaktifkan (soft delete)."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) AdminSSORestoreUser(c *fiber.Ctx) error {
	_, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	targetID := strings.TrimSpace(c.FormValue("app_user_id"))
	search := strings.TrimSpace(c.FormValue("q"))
	if targetID == "" {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("User tidak valid."), fiber.StatusSeeOther)
	}
	if err := h.adminRepo.RestoreUser(c.UserContext(), targetID); err != nil {
		return c.Redirect("/admin/sso?tab=users&filter=deleted&q="+url.QueryEscape(search)+"&err="+url.QueryEscape("Gagal memulihkan user."), fiber.StatusSeeOther)
	}
	return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&msg="+url.QueryEscape("User berhasil dipulihkan."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) AdminSSODownloadUserTemplateXLSX(c *fiber.Ctx) error {
	_, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	data, err := buildUserImportTemplateXLSX()
	if err != nil {
		return browserSSOError(c, fiber.StatusInternalServerError, "template_error", "Gagal membuat template Excel.")
	}
	c.Set(fiber.HeaderContentType, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	c.Set(fiber.HeaderContentDisposition, `attachment; filename="template-import-user-sso.xlsx"`)
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Send(data)
}

func (h *BrowserSSOHandler) AdminSSOBulkImportUsers(c *fiber.Ctx) error {
	_, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	var filename string
	var fileBytes []byte
	for _, field := range []string{"excel_file", "csv_file"} {
		fileHeader, err := c.FormFile(field)
		if err == nil && fileHeader != nil && fileHeader.Size > 0 {
			f, openErr := fileHeader.Open()
			if openErr == nil {
				data, readErr := io.ReadAll(io.LimitReader(f, 5<<20))
				_ = f.Close()
				if readErr == nil && len(data) > 0 {
					filename = fileHeader.Filename
					fileBytes = data
					break
				}
			}
		}
	}
	if len(fileBytes) == 0 {
		if rawText := strings.TrimSpace(c.FormValue("csv_text")); rawText != "" {
			filename = "import.csv"
			fileBytes = []byte(rawText)
		}
	}
	if len(fileBytes) == 0 {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Pilih file Excel (.xlsx) terlebih dahulu."), fiber.StatusSeeOther)
	}

	rows, err := parseUserImportSpreadsheet(filename, fileBytes)
	if err != nil {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Gagal membaca file Excel: "+err.Error()), fiber.StatusSeeOther)
	}
	if len(rows) == 0 {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Tidak ada baris data user yang ditemukan di file."), fiber.StatusSeeOther)
	}

	targetAppID := strings.TrimSpace(c.FormValue("application_id"))
	targetRole := strings.TrimSpace(c.FormValue("role"))
	targetStatus := strings.TrimSpace(c.FormValue("status"))

	var createdCount, updatedCount, skippedCount, failCount int
	for _, row := range rows {
		if row.Email == "" || !strings.Contains(row.Email, "@") {
			failCount++
			continue
		}

		existing, findErr := h.adminRepo.GetUserByEmail(c.UserContext(), row.Email)
		if findErr == nil && existing != nil {
			// Existing user: never duplicate or change password; backfill only empty pegawai fields.
			filled, fillErr := h.adminRepo.BackfillPegawaiMissingFields(
				c.UserContext(),
				existing.ID,
				row.FullName,
				row.Jabatan,
				row.Golongan,
				row.Phone,
				row.NIP,
				row.NIK,
				row.Alamat,
				row.GelarDepan,
				row.GelarBelakang,
			)
			if fillErr != nil {
				failCount++
				continue
			}
			if targetAppID != "" {
				_ = h.adminRepo.UpsertMembership(c.UserContext(), existing.ID, targetAppID, targetRole, targetStatus)
			}
			if filled {
				updatedCount++
			} else {
				skippedCount++
			}
			continue
		}

		if row.FullName == "" {
			failCount++
			continue
		}
		uid, err := h.provisionAuthAndAppUser(
			c,
			row.Email,
			row.FullName,
			row.Jabatan,
			row.Phone,
			defaultSSOUserPassword,
			false,
			false,
		)
		if err != nil {
			failCount++
			continue
		}
		_, _ = h.adminRepo.BackfillPegawaiMissingFields(
			c.UserContext(),
			uid,
			row.FullName,
			row.Jabatan,
			row.Golongan,
			row.Phone,
			row.NIP,
			row.NIK,
			row.Alamat,
			row.GelarDepan,
			row.GelarBelakang,
		)
		if targetAppID != "" {
			_ = h.adminRepo.UpsertMembership(c.UserContext(), uid, targetAppID, targetRole, targetStatus)
		}
		createdCount++
	}

	msg := fmt.Sprintf(
		"Import Excel selesai: %d user baru (password default: %s), %d dilengkapi jabatannya/datanya, %d sudah lengkap dilewati, %d gagal.",
		createdCount,
		defaultSSOUserPassword,
		updatedCount,
		skippedCount,
		failCount,
	)
	return c.Redirect("/admin/sso?tab=users&msg="+url.QueryEscape(msg), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) AdminSSOBulkAction(c *fiber.Ctx) error {
	currentUserID, _, ok := h.requireSSOAdmin(c)
	if !ok {
		return nil
	}
	if !verifyAdminCSRF(c) {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	var userIDs []string
	for _, raw := range c.Context().PostArgs().PeekMulti("user_ids") {
		if id := strings.TrimSpace(string(raw)); id != "" {
			userIDs = append(userIDs, id)
		}
	}
	if len(userIDs) == 0 {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Centang minimal 1 pengguna terlebih dahulu."), fiber.StatusSeeOther)
	}

	action := strings.TrimSpace(c.FormValue("bulk_action"))
	search := strings.TrimSpace(c.FormValue("q"))
	filter := strings.TrimSpace(c.FormValue("filter"))

	if action == "delete" {
		affected, err := h.adminRepo.BulkSoftDeleteUsers(c.UserContext(), userIDs, currentUserID)
		if err != nil {
			return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Gagal menghapus massal user."), fiber.StatusSeeOther)
		}
		msg := fmt.Sprintf("%d user berhasil dihapus (soft delete).", affected)
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&msg="+url.QueryEscape(msg), fiber.StatusSeeOther)
	}

	appID := strings.TrimSpace(c.FormValue("application_id"))
	role := strings.TrimSpace(c.FormValue("role"))
	status := strings.TrimSpace(c.FormValue("status"))
	if appID == "" {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Pilih aplikasi tujuan untuk bulk update akses."), fiber.StatusSeeOther)
	}
	affected, err := h.adminRepo.BulkUpsertMemberships(c.UserContext(), userIDs, appID, role, status)
	if err != nil {
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Gagal memperbarui akses massal."), fiber.StatusSeeOther)
	}
	msg := fmt.Sprintf("Akses massal berhasil diperbarui untuk %d user.", affected)
	return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&filter="+url.QueryEscape(filter)+"&msg="+url.QueryEscape(msg), fiber.StatusSeeOther)
}

func verifyAdminCSRF(c *fiber.Ctx) bool {
	csrf := strings.TrimSpace(c.FormValue("csrf"))
	cookieCSRF := strings.TrimSpace(c.Cookies(ssoAdminCSRFCookie))
	return csrf != "" && cookieCSRF != "" && subtle.ConstantTimeCompare([]byte(csrf), []byte(cookieCSRF)) == 1
}

func normalizeAdminTab(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "users":
		return "users"
	case "pegawai":
		return "pegawai"
	case "docs", "documentation":
		return "docs"
	default:
		return "apps"
	}
}

func splitTrimmedCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		for strings.HasPrefix(strings.ToLower(trimmed), "%20") {
			trimmed = strings.TrimSpace(trimmed[3:])
		}
		for strings.HasSuffix(strings.ToLower(trimmed), "%20") {
			trimmed = strings.TrimSpace(trimmed[:len(trimmed)-3])
		}
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

const ssoAdminStyles = accountPortalStyles + `
.tabs-row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem;margin-bottom:1.5rem}
.tabs{display:inline-flex;gap:.35rem;padding:.3rem;border:1px solid var(--line);border-radius:.75rem;background:#fff}
.tab-actions{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}
.tab{padding:.5rem 1rem;border-radius:.55rem;text-decoration:none;font-size:.86rem;font-weight:600;color:var(--muted)}
.tab.active{background:var(--accent);color:#fff}
.alert{padding:.8rem 1rem;border-radius:.75rem;margin-bottom:1.25rem;font-size:.88rem;font-weight:600}
.alert.ok{background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46}
.alert.err{background:#fef2f2;border:1px solid #fecaca;color:#991b1b}
.panel-box{padding:1.5rem;border:1px solid var(--line);border-radius:1rem;background:#fff;box-shadow:var(--shadow);margin-bottom:1.5rem}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:.85rem 1rem}
.form-grid .full{grid-column:1/-1}
.form-grid label{margin-top:0}
select,textarea{width:100%;margin-top:.35rem;padding:.65rem .8rem;border:1px solid #cbd5e1;border-radius:.55rem;font:inherit;font-size:.9rem;background:#fff}
.check-row{display:flex;align-items:center;gap:.5rem;margin-top:.5rem;font-size:.88rem;font-weight:600}
.check-row input{width:auto;margin:0}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:.86rem}
th,td{padding:.75rem .65rem;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{font-size:.74rem;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.pill{display:inline-flex;align-items:center;padding:.18rem .55rem;border-radius:999px;font-size:.72rem;font-weight:700}
.pill.approved{background:#ecfdf5;color:#047857}
.pill.pending{background:#fffbeb;color:#b45309}
.pill.rejected,.pill.disabled{background:#fef2f2;color:#b91c1c}
.pill.admin{background:#e0f2fe;color:#0369a1}
.inline-form{display:flex;flex-wrap:wrap;gap:.45rem;align-items:center}
.inline-form select{width:auto;margin-top:0;padding:.35rem .55rem;font-size:.78rem}
.mem-list{display:flex;flex-direction:column;gap:.45rem}
.mem-row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem;padding:.4rem .6rem;border-radius:.5rem;background:#f8fafc;border:1px solid var(--line)}
.search-bar{display:flex;flex-wrap:wrap;gap:.6rem;margin-bottom:1rem;align-items:center}
.search-bar input{margin-top:0;max-width:20rem}
.search-bar select{width:auto;margin-top:0;padding:.6rem .75rem}
.bulk-bar{display:flex;flex-wrap:wrap;gap:.55rem;align-items:center;padding:.8rem 1rem;margin-bottom:1rem;border:1px solid #bae6fd;border-radius:.75rem;background:#f0f9ff}
.bulk-bar select{width:auto;margin-top:0;padding:.45rem .65rem;font-size:.82rem}
.drawer{border:1px solid var(--line);border-radius:.85rem;background:#fff;margin-bottom:1rem;overflow:hidden}
.drawer summary{padding:.9rem 1.25rem;font-weight:700;font-size:.92rem;cursor:pointer;background:#f8fafc;list-style:none;display:flex;align-items:center;justify-content:space-between}
.drawer summary::-webkit-details-marker{display:none}
.drawer-body{padding:1.25rem;border-top:1px solid var(--line)}
.app-checks{display:flex;flex-wrap:wrap;gap:.6rem 1rem;margin-top:.35rem}
.btn-danger{background:#dc2626;color:#fff}
.btn-danger:hover{background:#b91c1c}
.user-actions{display:flex;flex-wrap:wrap;gap:.4rem;margin-top:.45rem}
.edit-box{margin-top:.55rem;padding:.65rem;border:1px solid var(--line);border-radius:.6rem;background:#f8fafc}
.edit-box input{margin-top:.25rem;padding:.45rem .6rem;font-size:.82rem}
.edit-box label{margin-top:.45rem;font-size:.76rem}
.select-col{display:none;width:2.5rem;text-align:center}
#users-section.select-mode .select-col{display:table-cell}
.bulk-bar[hidden]{display:none}
.bulk-count{display:inline-flex;align-items:center;padding:.2rem .65rem;border-radius:999px;background:var(--accent);color:#fff;font-size:.76rem;font-weight:700}
.bulk-fields{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}
.bulk-fields[hidden]{display:none}
.sso-modal{border:1px solid var(--line);border-radius:1rem;padding:0;width:min(44rem,calc(100% - 2rem));max-height:calc(100vh - 2rem);box-shadow:0 24px 48px rgba(15,23,42,.22);background:#fff;margin:auto}
.sso-modal.sso-modal-lg{width:min(56rem,calc(100% - 2rem))}
.sso-modal::backdrop{background:rgba(15,23,42,.48);backdrop-filter:blur(2px)}
.modal-head{display:flex;align-items:center;justify-content:space-between;gap:.75rem;padding:1rem 1.25rem;border-bottom:1px solid var(--line);background:#f8fafc}
.modal-head h3{margin:0;font-size:1rem;font-weight:700}
.modal-close{border:1px solid var(--line);background:#fff;color:var(--muted);border-radius:.5rem;width:2rem;height:2rem;font-size:1.15rem;line-height:1;cursor:pointer;display:inline-flex;align-items:center;justify-content:center}
.modal-close:hover{background:#f1f5f9;color:#0f172a}
.modal-body{padding:1.25rem;overflow-y:auto;max-height:calc(100vh - 7rem)}
.users-table td{vertical-align:middle}
.row-actions{display:flex;gap:.35rem;justify-content:flex-end;align-items:center;white-space:nowrap}
.topbar-inner{width:100%;max-width:none;padding:0 1.75rem}
main{width:100%;max-width:none;padding:1.5rem 1.75rem 3rem}
.admin-shell{display:grid;grid-template-columns:14.5rem minmax(0,1fr);gap:1.5rem;align-items:start}
.admin-sidebar{position:sticky;top:5rem;min-height:calc(100vh - 6.75rem);display:flex;flex-direction:column;background:#fff;border:1px solid var(--line);border-radius:1rem;padding:1rem;box-shadow:var(--shadow)}
.side-title{font-size:.7rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);padding:.2rem .65rem .65rem}
.side-nav{display:flex;flex-direction:column;gap:.3rem}
.side-link{display:flex;align-items:center;justify-content:space-between;gap:.5rem;padding:.62rem .8rem;border-radius:.65rem;text-decoration:none;font-size:.88rem;font-weight:600;color:var(--muted);transition:background .15s,color .15s}
.side-link:hover{background:#f1f5f9;color:#0f172a}
.side-link.active{background:var(--accent);color:#fff}
.side-badge{font-size:.72rem;font-weight:700;padding:.12rem .48rem;border-radius:999px;background:rgba(15,23,42,.08);color:inherit}
.side-link.active .side-badge{background:rgba(255,255,255,.22);color:#fff}
.side-sep{border-top:1px solid var(--line);margin-top:auto;padding-top:.65rem}
.admin-content{min-width:0}
.page-head{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:1rem;margin-bottom:1.25rem}
.page-head h1{margin:0}
.doc-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(15.5rem,1fr));gap:1rem;margin-bottom:1.25rem}
.doc-step{padding:1.1rem 1.2rem;border:1px solid var(--line);border-radius:.85rem;background:#f8fafc;min-width:0;overflow-wrap:anywhere;word-break:break-word}
.doc-step code{word-break:break-all;font-size:.78rem}
.doc-step-num{display:inline-flex;align-items:center;justify-content:center;width:1.65rem;height:1.65rem;border-radius:999px;background:var(--accent);color:#fff;font-size:.78rem;font-weight:700;margin-bottom:.55rem}
.doc-step h3{margin:0 0 .35rem;font-size:.95rem}
.doc-step p{margin:0;font-size:.83rem;color:var(--muted);line-height:1.45}
.code-pre{margin:0;padding:1.1rem 1.25rem;border-radius:.85rem;background:#0f172a;color:#f8fafc;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:.8rem;line-height:1.55;overflow-x:auto;white-space:pre-wrap;word-break:break-word;max-height:38rem;overflow-y:auto}
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(13rem,1fr));gap:1rem;margin-bottom:1.25rem}
.stat-card{padding:1.1rem 1.25rem;border:1px solid var(--line);border-radius:1rem;background:#fff;box-shadow:var(--shadow)}
.stat-card.ok{border-color:#a7f3d0;background:linear-gradient(135deg,#ecfdf5,#ffffff)}
.stat-card.warn{border-color:#fde68a;background:linear-gradient(135deg,#fffbeb,#ffffff)}
.stat-card.danger{border-color:#fecaca;background:linear-gradient(135deg,#fef2f2,#ffffff)}
.stat-label{font-size:.76rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.stat-value{margin-top:.35rem;font-size:1.85rem;font-weight:800;line-height:1.1;color:var(--ink)}
.stat-card.ok .stat-value{color:#047857}
.stat-card.warn .stat-value{color:#b45309}
.stat-card.danger .stat-value{color:#b91c1c}
.stat-sub{margin-top:.25rem;font-size:.78rem;color:var(--muted)}
.combo{position:relative;margin-top:.35rem}
.combo input{margin-top:0;padding-right:2.2rem}
.combo-arrow{position:absolute;right:.7rem;top:50%;transform:translateY(-50%);pointer-events:none;color:var(--muted);font-size:.75rem}
.combo-list{display:none;position:absolute;left:0;right:0;top:calc(100% + 4px);z-index:40;max-height:13rem;overflow-y:auto;background:#fff;border:1px solid #cbd5e1;border-radius:.6rem;box-shadow:0 12px 24px rgba(15,23,42,.14);padding:.25rem}
.combo-list.open{display:block}
.combo-item{display:block;width:100%;text-align:left;padding:.45rem .65rem;border:0;border-radius:.4rem;background:transparent;font:inherit;font-size:.84rem;color:var(--ink);cursor:pointer}
.combo-item:hover,.combo-item.active{background:var(--accent-soft);color:var(--accent);font-weight:600}
.combo-empty{padding:.55rem .7rem;font-size:.82rem;color:var(--muted)}
input:disabled{background:#f1f5f9;color:#94a3b8;cursor:not-allowed}
@media(max-width:860px){.admin-shell{grid-template-columns:1fr}.admin-sidebar{position:static;min-height:auto}.side-sep{margin:.85rem 0 .65rem;padding-top:0}}
`

var presetJabatanOptions = []string{
	"Kepala Balai",
	"Kepala Subbagian Umum dan Tata Usaha",
	"Kepala Seksi Perencanaan",
	"Kepala Seksi Pelaksanaan",
	"Kepala Satuan Kerja",
	"Pejabat Pembuat Komitmen (PPK)",
	"Pejabat Penandatangan Surat Perintah Membayar (PPSPM)",
	"Bendahara Pengeluaran",
	"Bendahara Penerimaan",
	"Penata Kelola Perumahan Ahli Pertama",
	"Penata Kelola Perumahan Ahli Muda",
	"Penata Kelola Perumahan Ahli Madya",
	"Penata Kelola Bangunan Gedung dan Kawasan Permukiman Ahli Pertama",
	"Penata Kelola Bangunan Gedung dan Kawasan Permukiman Ahli Muda",
	"Penata Kelola Bangunan Gedung dan Kawasan Permukiman Ahli Madya",
	"Teknik Tata Bangunan dan Perumahan Terampil",
	"Teknik Tata Bangunan dan Perumahan Mahir",
	"Teknik Tata Bangunan dan Perumahan Penyelia",
	"Teknik Tata Bangunan dan Perumahan Ahli Pertama",
	"Teknik Tata Bangunan dan Perumahan Ahli Muda",
	"Teknik Tata Bangunan dan Perumahan Ahli Madya",
	"Penata Ruang Ahli Pertama",
	"Penata Ruang Ahli Muda",
	"Penata Ruang Ahli Madya",
	"Pengelola Pengadaan Barang/Jasa Ahli Pertama",
	"Pengelola Pengadaan Barang/Jasa Ahli Muda",
	"Pengelola Pengadaan Barang/Jasa Ahli Madya",
	"Pembina Jasa Konstruksi Ahli Pertama",
	"Pembina Jasa Konstruksi Ahli Muda",
	"Pembina Jasa Konstruksi Ahli Madya",
	"Surveyor Pemetaan Terampil",
	"Surveyor Pemetaan Ahli Pertama",
	"Pranata Komputer Terampil",
	"Pranata Komputer Mahir",
	"Pranata Komputer Penyelia",
	"Pranata Komputer Ahli Pertama",
	"Pranata Komputer Ahli Muda",
	"Pranata Komputer Ahli Madya",
	"Arsiparis Terampil",
	"Arsiparis Mahir",
	"Arsiparis Penyelia",
	"Arsiparis Ahli Pertama",
	"Arsiparis Ahli Muda",
	"Arsiparis Ahli Madya",
	"Analis Kebijakan Ahli Pertama",
	"Analis Kebijakan Ahli Muda",
	"Analis Kebijakan Ahli Madya",
	"Analis Pengelolaan Keuangan APBN Ahli Pertama",
	"Analis Pengelolaan Keuangan APBN Ahli Muda",
	"Analis Pengelolaan Keuangan APBN Ahli Madya",
	"Pranata Keuangan APBN Terampil",
	"Pranata Keuangan APBN Mahir",
	"Pranata Keuangan APBN Penyelia",
	"Analis Sumber Daya Manusia Aparatur Ahli Pertama",
	"Analis Sumber Daya Manusia Aparatur Ahli Muda",
	"Pranata Sumber Daya Manusia Aparatur Terampil",
	"Pranata Sumber Daya Manusia Aparatur Mahir",
	"Perencana Ahli Pertama",
	"Perencana Ahli Muda",
	"Perencana Ahli Madya",
	"Pranata Hubungan Masyarakat Terampil",
	"Pranata Hubungan Masyarakat Ahli Pertama",
	"Auditor Ahli Pertama",
	"Auditor Ahli Muda",
	"Analis Hukum Ahli Pertama",
	"Analis Hukum Ahli Muda",
	"Statistisi Ahli Pertama",
	"Penata Layanan Operasional",
	"Pengelola Layanan Operasional",
	"Operator Layanan Operasional",
	"Penelaah Teknis Kebijakan",
	"Pengadministrasi Perkantoran",
	"Pengolah Data dan Informasi",
	"Tenaga Pendukung Teknis",
	"Tenaga Administrasi",
	"Pramubakti",
	"Satpam",
	"Pengemudi",
}

func mergeJabatanOptions(dbValues []string) []string {
	seen := make(map[string]bool, len(presetJabatanOptions)+len(dbValues))
	merged := make([]string, 0, len(presetJabatanOptions)+len(dbValues))
	for _, opt := range presetJabatanOptions {
		key := strings.ToLower(strings.TrimSpace(opt))
		if key != "" && !seen[key] {
			seen[key] = true
			merged = append(merged, opt)
		}
	}
	for _, raw := range dbValues {
		formatted := formatJabatan(raw)
		key := strings.ToLower(formatted)
		if key != "" && !seen[key] {
			seen[key] = true
			merged = append(merged, formatted)
		}
	}
	return merged
}

func formatJabatan(raw string) string {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return ""
	}
	lowerWords := map[string]bool{
		"dan": true, "atau": true, "di": true, "ke": true,
		"dari": true, "pada": true, "untuk": true, "yang": true,
	}
	upperWords := map[string]bool{
		"apbn": true, "apbd": true, "sdm": true, "ppk": true, "ppspm": true,
		"asn": true, "pns": true, "pppk": true, "pkp": true, "bp3kp": true,
		"pupr": true, "it": true, "tu": true, "bmn": true, "spbe": true,
	}
	for i, w := range fields {
		clean := strings.ToLower(w)
		stripped := strings.Trim(clean, "()")
		if upperWords[stripped] {
			fields[i] = strings.ToUpper(w)
			continue
		}
		if i > 0 && lowerWords[clean] {
			fields[i] = clean
			continue
		}
		if strings.Contains(clean, "/") {
			parts := strings.Split(clean, "/")
			for j, p := range parts {
				if p != "" {
					r := []rune(p)
					r[0] = []rune(strings.ToUpper(string(r[0])))[0]
					parts[j] = string(r)
				}
			}
			fields[i] = strings.Join(parts, "/")
			continue
		}
		r := []rune(clean)
		r[0] = []rune(strings.ToUpper(string(r[0])))[0]
		fields[i] = string(r)
	}
	return strings.Join(fields, " ")
}

var golonganDisplayByCode = map[string]string{
	"I/A":       "Juru Muda - I/a",
	"I/B":       "Juru Muda Tingkat I - I/b",
	"I/C":       "Juru - I/c",
	"I/D":       "Juru Tingkat I - I/d",
	"II/A":      "Pengatur Muda - II/a",
	"II/B":      "Pengatur Muda Tingkat I - II/b",
	"II/C":      "Pengatur - II/c",
	"II/D":      "Pengatur Tingkat I - II/d",
	"III/A":     "Penata Muda - III/a",
	"III/B":     "Penata Muda Tingkat I - III/b",
	"III/C":     "Penata - III/c",
	"III/D":     "Penata Tingkat I - III/d",
	"IV/A":      "Pembina - IV/a",
	"IV/B":      "Pembina Tingkat I - IV/b",
	"IV/C":      "Pembina Utama Muda - IV/c",
	"IV/D":      "Pembina Utama Madya - IV/d",
	"IV/E":      "Pembina Utama - IV/e",
	"NON-ASN":   "Non-ASN / Kontrak",
}

func normalizeGolongan(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	upper := strings.ToUpper(s)
	if mapped, ok := golonganDisplayByCode[upper]; ok {
		return mapped
	}
	// Normalize legacy hyphen format like "III-a" or "iii/A" -> "Penata Muda - III/a".
	if idx := strings.IndexAny(s, "-/"); idx > 0 && idx < len(s)-1 {
		prefix := strings.ToUpper(strings.TrimSpace(s[:idx]))
		suffix := strings.ToUpper(strings.TrimSpace(s[idx+1:]))
		if mapped, ok := golonganDisplayByCode[prefix+"/"+suffix]; ok {
			return mapped
		}
	}
	// Normalize "PPPK I" -> "PPPK Golongan I"
	if strings.HasPrefix(upper, "PPPK ") && !strings.HasPrefix(upper, "PPPK GOLONGAN ") {
		roman := strings.TrimSpace(upper[len("PPPK "):])
		if roman != "" {
			return "PPPK Golongan " + roman
		}
	}
	return s
}

func safeLogoSrc(raw string) template.URL {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/widget/default-logo.png"
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "data:image/png;base64,") ||
		strings.HasPrefix(lower, "data:image/jpeg;base64,") ||
		strings.HasPrefix(lower, "data:image/webp;base64,") ||
		strings.HasPrefix(lower, "data:image/gif;base64,") ||
		strings.HasPrefix(lower, "data:image/svg+xml;base64,") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(trimmed, "/") {
		return template.URL(trimmed)
	}
	return "/widget/default-logo.png"
}

var ssoAdminTemplate = template.Must(template.New("sso-admin").Funcs(template.FuncMap{
	"safeLogoSrc":       safeLogoSrc,
	"normalizeGolongan": normalizeGolongan,
}).Parse(`<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Admin Pusat SSO - BP3KP Sumatera II</title>` + accountPortalFavicon + `<style>` + ssoAdminStyles + `</style></head><body>` + accountPortalBrandHeader + `<div class="user-nav"><a class="button secondary sm" href="/">Portal Aplikasi</a><span class="user-chip"><span class="avatar" aria-hidden="true">A</span>{{.AdminName}}</span><a class="button secondary sm" href="/logout?portal=1&immediate=1">Keluar</a></div></div></header><main>
<div class="admin-shell">
  <aside class="admin-sidebar" aria-label="Menu Admin SSO">
    <div class="side-title">Admin Pusat SSO</div>
    <nav class="side-nav">
      <a class="side-link {{if eq .Tab "apps"}}active{{end}}" href="/admin/sso?tab=apps"><span>Aplikasi &amp; Client SSO</span><span class="side-badge">{{len .Apps}}</span></a>
      <a class="side-link {{if eq .Tab "users"}}active{{end}}" href="/admin/sso?tab=users"><span>Pengguna &amp; Role Admin</span></a>
      <a class="side-link {{if eq .Tab "pegawai"}}active{{end}}" href="/admin/sso?tab=pegawai"><span>Master Data Pegawai</span></a>
      <a class="side-link {{if eq .Tab "docs"}}active{{end}}" href="/admin/sso?tab=docs"><span>Documentation</span></a>
    </nav>
    <div class="side-sep"></div>
    <nav class="side-nav" aria-label="Tautan Cepat">
      <a class="side-link" href="/"><span>&larr; Portal Aplikasi</span></a>
    </nav>
  </aside>
  <div class="admin-content">
    <div class="page-head">
      <div>
        {{if eq .Tab "apps"}}
        <h1>Aplikasi &amp; Client SSO</h1>
        <p class="lead">Kelola daftar website terhubung dan konfigurasi OAuth/SSO tanpa restart server.</p>
        {{else if eq .Tab "pegawai"}}
        <h1>Master Data Pegawai</h1>
        <p class="lead">Kelola biodata kepegawaian terpusat (Nama Lengkap, NIP, NIK, Jabatan, Golongan, No. HP, Gelar, Alamat).</p>
        {{else if eq .Tab "docs"}}
        <h1>Documentation</h1>
        <p class="lead">Panduan lengkap integrasi SSO &amp; Universal App Launcher — siap di-download sebagai <code>.md</code> untuk diberikan ke AI Assistant atau developer.</p>
        {{else}}
        <h1>Pengguna &amp; Role Admin</h1>
        <p class="lead">Semua pengguna otomatis mendapat role User; atur role Admin per aplikasi di sini.</p>
        {{end}}
      </div>
      {{if eq .Tab "apps"}}
      <div class="tab-actions">
        <button type="button" id="open-app-modal-btn" class="button">+ Tambah / Perbarui Aplikasi SSO</button>
      </div>
      {{else if eq .Tab "users"}}
      <div class="tab-actions">
        <a href="/admin/sso/users/template.xlsx" class="button secondary sm">Download Template Excel</a>
        <button type="button" id="open-bulk-import-btn" class="button secondary sm">Import Excel</button>
        <button type="button" id="open-create-user-btn" class="button sm">+ Tambah User</button>
      </div>
      {{end}}
    </div>
    {{if .Message}}<div class="alert ok" role="status">{{.Message}}</div>{{end}}
    {{if .Error}}<div class="alert err" role="alert">{{.Error}}</div>{{end}}

{{if eq .Tab "apps"}}
<dialog id="modal-app-form" class="sso-modal sso-modal-lg" aria-labelledby="modal-app-form-title">
  <div class="modal-head">
    <h3 id="modal-app-form-title">Tambah / Perbarui Aplikasi SSO</h3>
    <button type="button" class="modal-close" data-close-modal="modal-app-form" aria-label="Tutup">&times;</button>
  </div>
  <div class="modal-body">
    <p class="muted" style="margin-bottom:1rem">Isi <strong>Code</strong> yang sama jika ingin memperbarui aplikasi yang sudah ada. Perubahan langsung aktif tanpa restart.</p>
    <form method="post" action="/admin/sso/apps" enctype="multipart/form-data">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <div class="form-grid">
        <div><label for="app-code">Code (unik, huruf kecil)</label><input id="app-code" name="code" placeholder="mis. arsip" required></div>
        <div><label for="app-name">Nama Aplikasi</label><input id="app-name" name="name" placeholder="mis. Arsip Digital" required></div>
        <div><label for="app-client-id">Client ID</label><input id="app-client-id" name="client_id" placeholder="mis. arsip-web" required></div>
        <div><label for="app-port">Port FE (opsional)</label><input id="app-port" name="port" type="number" min="1" max="65535" placeholder="mis. 3004"></div>
        <div><label for="app-backend-port">Port BE (opsional)</label><input id="app-backend-port" name="backend_port" type="number" min="1" max="65535" placeholder="mis. 8084"></div>
        <div class="full"><label for="app-launch">Launch URL (URL utama web)</label><input id="app-launch" name="launch_url" type="url" placeholder="https://arsip.bp3kpsumatera2.com/" required></div>
        <div class="full"><label for="app-redirects">Redirect URIs (pisahkan dengan koma)</label><input id="app-redirects" name="redirect_uris" placeholder="https://arsip.bp3kpsumatera2.com/auth/sso/callback, http://localhost:8080/auth/sso/callback" required></div>
        <div class="full"><label for="app-logout">Post-Logout Redirect URIs (opsional, pisahkan koma)</label><input id="app-logout" name="post_logout_redirect_uris" placeholder="https://arsip.bp3kpsumatera2.com/"></div>
        <div class="full"><label for="app-desc">Deskripsi Singkat</label><input id="app-desc" name="description" placeholder="Portal pengelolaan arsip resmi BP3KP Sumatera II"></div>
        <div><label for="app-logo-url">URL Logo (opsional, kosong = Logo BP3KP)</label><input id="app-logo-url" name="logo_url" placeholder="https://.../logo.png"></div>
        <div><label for="app-logo-file">Atau Upload Logo (maks 256 KB)</label><input id="app-logo-file" name="logo_file" type="file" accept="image/png,image/jpeg,image/webp,image/svg+xml"></div>
        <div class="full">
          <label for="app-access-policy">Mode Akses Aplikasi</label>
          <select id="app-access-policy" name="access_policy">
            <option value="AUTO_USER">Publik — Semua user SSO otomatis punya akses</option>
            <option value="RESTRICTED">Private Mode — Hanya user yang diundang (Invite Only)</option>
          </select>
        </div>
        <div class="full"><label class="check-row"><input id="app-active" type="checkbox" name="is_active" checked> Aplikasi Aktif di SSO</label></div>
      </div>
      <div style="display:flex;gap:.5rem;justify-content:flex-end;margin-top:1.1rem">
        <button type="button" class="button secondary" data-close-modal="modal-app-form">Batal</button>
        <button class="button" type="submit">Simpan &amp; Aktifkan Aplikasi</button>
      </div>
    </form>
  </div>
</dialog>

<div class="stats-grid">
  <div class="stat-card">
    <div class="stat-label">Aplikasi Terdaftar</div>
    <div class="stat-value">{{.AppsTotal}}</div>
    <div class="stat-sub">Total client SSO terdaftar</div>
  </div>
  <div class="stat-card ok">
    <div class="stat-label">Aktif</div>
    <div class="stat-value">{{.AppsActive}}</div>
    <div class="stat-sub">Siap digunakan di portal</div>
  </div>
  <div class="stat-card danger">
    <div class="stat-label">Nonaktif</div>
    <div class="stat-value">{{.AppsInactive}}</div>
    <div class="stat-sub">Akses sedang dimatikan</div>
  </div>
  <div class="stat-card warn">
    <div class="stat-label">Akses Private</div>
    <div class="stat-value">{{.AppsPrivate}}</div>
    <div class="stat-sub">Mode khusus undangan (Restricted)</div>
  </div>
</div>

<section class="panel-box">
  <h2 style="margin-bottom:1rem">Daftar Aplikasi Terdaftar ({{len .Apps}})</h2>
  <div class="table-wrap">
    <table class="users-table">
      <thead><tr><th>Aplikasi</th><th>Port (FE/BE)</th><th>Client ID</th><th>Redirect URIs</th><th>Status</th><th style="text-align:right">Aksi</th></tr></thead>
      <tbody>
        {{range .Apps}}
        <tr>
          <td>
            <div style="display:flex;align-items:center;gap:.65rem">
              <img src="{{safeLogoSrc .LogoURL}}" alt="" style="width:2.1rem;height:2.1rem;border-radius:.5rem;object-fit:contain;background:#f8fafc;border:1px solid var(--line);padding:.2rem;flex-shrink:0">
              <div><strong>{{.Name}}</strong><div class="muted" style="font-size:.78rem">{{.Code}}{{if .LaunchURL}} · {{.LaunchURL}}{{end}}</div></div>
            </div>
          </td>
          <td>
            <div style="display:flex;gap:.3rem;flex-wrap:wrap">
              {{if .Port}}<span class="pill" style="font-size:.72rem">FE: {{.Port}}</span>{{end}}
              {{if .BackendPort}}<span class="pill" style="font-size:.72rem">BE: {{.BackendPort}}</span>{{end}}
              {{if and (not .Port) (not .BackendPort)}}<span class="muted" style="font-size:.75rem">-</span>{{end}}
            </div>
          </td>
          <td><code>{{.ClientID}}</code></td>
          <td style="max-width:22rem;word-break:break-all;font-size:.78rem">{{.RedirectURIsCSV}}</td>
          <td>{{if .IsActive}}<span class="pill approved">Aktif</span>{{else}}<span class="pill disabled">Nonaktif</span>{{end}} {{if eq .AccessPolicy "RESTRICTED"}}<span class="pill admin">Private</span>{{end}}</td>
          <td>
            <div class="row-actions">
              <button type="button" class="button secondary sm edit-app-btn"
                data-code="{{.Code}}"
                data-name="{{.Name}}"
                data-client-id="{{.ClientID}}"
                data-access-policy="{{.AccessPolicy}}"
                data-launch-url="{{.LaunchURL}}"
                data-redirect-uris="{{.RedirectURIsCSV}}"
                data-logout-uris="{{.PostLogoutRedirectURIsCSV}}"
                data-description="{{.Description}}"
                data-logo-url="{{.LogoURL}}"
                data-port="{{if .Port}}{{.Port}}{{end}}"
                data-backend-port="{{if .BackendPort}}{{.BackendPort}}{{end}}"
                data-active="{{.IsActive}}">Edit</button>
              <form method="post" action="/admin/sso/apps/delete" class="inline-form">
                <input type="hidden" name="csrf" value="{{$.CSRF}}">
                <input type="hidden" name="code" value="{{.Code}}">
                <button class="button btn-danger sm" type="submit">Hapus</button>
              </form>
            </div>
          </td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </div>
</section>
{{else if eq .Tab "pegawai"}}
<div class="stats-grid">
  <div class="stat-card">
    <div class="stat-label">Total Pegawai</div>
    <div class="stat-value">{{.PegawaiTotal}}</div>
    <div class="stat-sub">Sesuai filter aktif saat ini</div>
  </div>
  <div class="stat-card ok">
    <div class="stat-label">Data Lengkap</div>
    <div class="stat-value">{{.PegawaiLengkap}}</div>
    <div class="stat-sub">Nama, NIP/NIK, Golongan &amp; HP terisi</div>
  </div>
  <div class="stat-card warn">
    <div class="stat-label">Belum Lengkap</div>
    <div class="stat-value">{{.PegawaiBelumLengkap}}</div>
    <div class="stat-sub">Perlu dilengkapi pegawai / admin</div>
  </div>
</div>
<section class="panel-box">
  <form method="get" action="/admin/sso" class="search-bar" id="pegawai-search-form">
    <input type="hidden" name="tab" value="pegawai">
    <input id="pegawai-live-search" name="q" value="{{.Search}}" placeholder="Cari nama, NIP, NIK, jabatan, golongan..." autocomplete="off">
    <select id="pegawai-status-filter" aria-label="Filter kelengkapan data">
      <option value="all">Semua Status</option>
      <option value="complete">Lengkap</option>
      <option value="incomplete">Belum Lengkap</option>
    </select>
    <button type="button" id="pegawai-reset-btn" class="button secondary sm" hidden>Reset</button>
  </form>
  <div class="table-wrap">
    <table class="users-table">
      <thead>
        <tr>
          <th>Nama Pegawai</th>
          <th>NIP / NIK</th>
          <th>Jabatan &amp; Golongan</th>
          <th>Kontak</th>
          <th>Status Data</th>
          <th style="text-align:right">Aksi</th>
        </tr>
      </thead>
      <tbody>
        {{range .Users}}
        {{$uid := .ID}}
        {{$isComplete := and .FullName .Phone .Golongan (or .NIP .NIK)}}
        <tr data-pegawai-row data-status="{{if $isComplete}}complete{{else}}incomplete{{end}}" data-search-text="{{.GelarDepan}} {{.FullName}} {{.GelarBelakang}} {{.Email}} {{.NIP}} {{.NIK}} {{.Jabatan}} {{normalizeGolongan .Golongan}} {{.Phone}} {{.Alamat}}">
          <td>
            <strong>{{if .GelarDepan}}{{.GelarDepan}} {{end}}{{.FullName}}{{if .GelarBelakang}}, {{.GelarBelakang}}{{end}}</strong>
            <div class="muted" style="font-size:.78rem">{{.Email}}</div>
            {{if .Alamat}}<div class="muted" style="font-size:.75rem">{{.Alamat}}</div>{{end}}
          </td>
          <td>
            <div>NIP: {{if .NIP}}{{.NIP}}{{else}}<span class="muted">-</span>{{end}}</div>
            <div class="muted" style="font-size:.78rem">NIK: {{if .NIK}}{{.NIK}}{{else}}-{{end}}</div>
          </td>
          <td>
            <div>{{if .Jabatan}}{{.Jabatan}}{{else}}<span class="muted">-</span>{{end}}</div>
            <div class="muted" style="font-size:.78rem">Gol: {{if .Golongan}}{{normalizeGolongan .Golongan}}{{else}}-{{end}}</div>
          </td>
          <td>{{if .Phone}}{{.Phone}}{{else}}<span class="muted">-</span>{{end}}</td>
          <td>
            {{if $isComplete}}
              <span class="pill approved">Lengkap</span>
            {{else}}
              <span class="pill pending">Belum Lengkap</span>
            {{end}}
          </td>
          <td>
            <div class="row-actions">
              <button type="button" class="button secondary sm" data-open-modal="modal-pegawai-{{$uid}}">Edit Pegawai</button>
            </div>
          </td>
        </tr>
        {{end}}
        <tr id="pegawai-empty-row" {{if .Users}}hidden{{end}}><td colspan="6" class="muted">Tidak ada data pegawai yang cocok.</td></tr>
      </tbody>
    </table>
  </div>
  {{range .Users}}
  {{$uid := .ID}}
  <dialog id="modal-pegawai-{{$uid}}" class="sso-modal sso-modal-lg" aria-labelledby="modal-pegawai-title-{{$uid}}">
    <div class="modal-head">
      <div>
        <h3 id="modal-pegawai-title-{{$uid}}">Edit Data Pegawai — {{.FullName}}</h3>
        <div class="muted" style="font-size:.78rem">{{.Email}}</div>
      </div>
      <button type="button" class="modal-close" data-close-modal="modal-pegawai-{{$uid}}" aria-label="Tutup">&times;</button>
    </div>
    <div class="modal-body">
      <form method="post" action="/admin/sso/pegawai/save" class="form-grid" data-pegawai-form>
        <input type="hidden" name="csrf" value="{{$.CSRF}}">
        <input type="hidden" name="app_user_id" value="{{$uid}}">
        <input type="hidden" name="q" value="{{$.Search}}">
        <input type="hidden" name="filter" value="{{$.Filter}}">
        <div class="full"><label>Nama Lengkap</label><input name="full_name" value="{{.FullName}}" required></div>
        <div><label>Gelar Depan</label><input name="gelar_depan" value="{{.GelarDepan}}" placeholder="mis. Dr., Ir."></div>
        <div><label>Gelar Belakang</label><input name="gelar_belakang" value="{{.GelarBelakang}}" placeholder="mis. S.T., M.T."></div>
        <div><label>NIP</label><input name="nip" value="{{.NIP}}" placeholder="18 digit NIP" data-nip-input></div>
        <div><label>NIK</label><input name="nik" value="{{.NIK}}" placeholder="16 digit NIK" data-nik-input></div>
        <div><label>Jabatan</label><div class="combo" data-jabatan-combo><input type="hidden" name="jabatan" value="{{.Jabatan}}"><input type="text" class="jabatan-search" value="{{.Jabatan}}" autocomplete="off" placeholder="Cari atau ketik jabatan..."><span class="combo-arrow">&#9662;</span><div class="combo-list" role="listbox"></div></div></div>
        {{$gol := normalizeGolongan .Golongan}}
        <div><label>Golongan</label><select name="golongan">
          <option value="">-- Pilih Golongan --</option>
          <option value="Juru Muda - I/a" {{if eq $gol "Juru Muda - I/a"}}selected{{end}}>Juru Muda - I/a</option>
          <option value="Juru Muda Tingkat I - I/b" {{if eq $gol "Juru Muda Tingkat I - I/b"}}selected{{end}}>Juru Muda Tingkat I - I/b</option>
          <option value="Juru - I/c" {{if eq $gol "Juru - I/c"}}selected{{end}}>Juru - I/c</option>
          <option value="Juru Tingkat I - I/d" {{if eq $gol "Juru Tingkat I - I/d"}}selected{{end}}>Juru Tingkat I - I/d</option>
          <option value="Pengatur Muda - II/a" {{if eq $gol "Pengatur Muda - II/a"}}selected{{end}}>Pengatur Muda - II/a</option>
          <option value="Pengatur Muda Tingkat I - II/b" {{if eq $gol "Pengatur Muda Tingkat I - II/b"}}selected{{end}}>Pengatur Muda Tingkat I - II/b</option>
          <option value="Pengatur - II/c" {{if eq $gol "Pengatur - II/c"}}selected{{end}}>Pengatur - II/c</option>
          <option value="Pengatur Tingkat I - II/d" {{if eq $gol "Pengatur Tingkat I - II/d"}}selected{{end}}>Pengatur Tingkat I - II/d</option>
          <option value="Penata Muda - III/a" {{if eq $gol "Penata Muda - III/a"}}selected{{end}}>Penata Muda - III/a</option>
          <option value="Penata Muda Tingkat I - III/b" {{if eq $gol "Penata Muda Tingkat I - III/b"}}selected{{end}}>Penata Muda Tingkat I - III/b</option>
          <option value="Penata - III/c" {{if eq $gol "Penata - III/c"}}selected{{end}}>Penata - III/c</option>
          <option value="Penata Tingkat I - III/d" {{if eq $gol "Penata Tingkat I - III/d"}}selected{{end}}>Penata Tingkat I - III/d</option>
          <option value="Pembina - IV/a" {{if eq $gol "Pembina - IV/a"}}selected{{end}}>Pembina - IV/a</option>
          <option value="Pembina Tingkat I - IV/b" {{if eq $gol "Pembina Tingkat I - IV/b"}}selected{{end}}>Pembina Tingkat I - IV/b</option>
          <option value="Pembina Utama Muda - IV/c" {{if eq $gol "Pembina Utama Muda - IV/c"}}selected{{end}}>Pembina Utama Muda - IV/c</option>
          <option value="Pembina Utama Madya - IV/d" {{if eq $gol "Pembina Utama Madya - IV/d"}}selected{{end}}>Pembina Utama Madya - IV/d</option>
          <option value="Pembina Utama - IV/e" {{if eq $gol "Pembina Utama - IV/e"}}selected{{end}}>Pembina Utama - IV/e</option>
          <option value="PPPK Golongan I" {{if eq $gol "PPPK Golongan I"}}selected{{end}}>PPPK Golongan I</option>
          <option value="PPPK Golongan II" {{if eq $gol "PPPK Golongan II"}}selected{{end}}>PPPK Golongan II</option>
          <option value="PPPK Golongan III" {{if eq $gol "PPPK Golongan III"}}selected{{end}}>PPPK Golongan III</option>
          <option value="PPPK Golongan IV" {{if eq $gol "PPPK Golongan IV"}}selected{{end}}>PPPK Golongan IV</option>
          <option value="PPPK Golongan V" {{if eq $gol "PPPK Golongan V"}}selected{{end}}>PPPK Golongan V</option>
          <option value="PPPK Golongan VI" {{if eq $gol "PPPK Golongan VI"}}selected{{end}}>PPPK Golongan VI</option>
          <option value="PPPK Golongan VII" {{if eq $gol "PPPK Golongan VII"}}selected{{end}}>PPPK Golongan VII</option>
          <option value="PPPK Golongan VIII" {{if eq $gol "PPPK Golongan VIII"}}selected{{end}}>PPPK Golongan VIII</option>
          <option value="PPPK Golongan IX" {{if eq $gol "PPPK Golongan IX"}}selected{{end}}>PPPK Golongan IX</option>
          <option value="PPPK Golongan X" {{if eq $gol "PPPK Golongan X"}}selected{{end}}>PPPK Golongan X</option>
          <option value="PPPK Golongan XI" {{if eq $gol "PPPK Golongan XI"}}selected{{end}}>PPPK Golongan XI</option>
          <option value="PPPK Golongan XII" {{if eq $gol "PPPK Golongan XII"}}selected{{end}}>PPPK Golongan XII</option>
          <option value="PPPK Golongan XIII" {{if eq $gol "PPPK Golongan XIII"}}selected{{end}}>PPPK Golongan XIII</option>
          <option value="PPPK Golongan XIV" {{if eq $gol "PPPK Golongan XIV"}}selected{{end}}>PPPK Golongan XIV</option>
          <option value="PPPK Golongan XV" {{if eq $gol "PPPK Golongan XV"}}selected{{end}}>PPPK Golongan XV</option>
          <option value="PPPK Golongan XVI" {{if eq $gol "PPPK Golongan XVI"}}selected{{end}}>PPPK Golongan XVI</option>
          <option value="PPPK Golongan XVII" {{if eq $gol "PPPK Golongan XVII"}}selected{{end}}>PPPK Golongan XVII</option>
          <option value="Non-ASN / Kontrak" {{if eq $gol "Non-ASN / Kontrak"}}selected{{end}}>Non-ASN / Kontrak</option>
        </select></div>
        <div><label>No. HP</label><input name="phone" value="{{.Phone}}" placeholder="0812... / 62812..."></div>
        <div class="full"><label>Alamat</label><textarea name="alamat" rows="2" placeholder="Alamat domisili">{{.Alamat}}</textarea></div>
        <div class="full" style="display:flex;gap:.5rem;justify-content:flex-end">
          <button type="button" class="button secondary sm" data-close-modal="modal-pegawai-{{$uid}}">Batal</button>
          <button class="button sm" type="submit">Simpan Data Pegawai</button>
        </div>
      </form>
    </div>
  </dialog>
  {{end}}
</section>
{{else if eq .Tab "docs"}}
<section class="panel-box">
  <h2 style="margin-bottom:.4rem">Alur Cepat Integrasi SSO &amp; App Launcher</h2>
  <p class="muted" style="margin-bottom:1.1rem">Pilih website terdaftar pada bagian <strong>Master Prompt</strong> di bawah agar <code>Client ID</code>, <code>Code</code>, dan <code>Redirect URI</code> langsung terisi otomatis, lalu salin atau download file <code>.md</code>-nya untuk diberikan ke AI Coding Assistant.</p>
  <div class="doc-grid">
    <div class="doc-step">
      <div class="doc-step-num">1</div>
      <h3>Daftarkan Aplikasi di SSO</h3>
      <p>Buka menu <strong>Aplikasi &amp; Client SSO</strong>, isi <code>Code</code>, <code>Client ID</code>, <code>Launch URL</code>, <code>Redirect URIs</code> (URL callback), serta logo aplikasi.</p>
    </div>
    <div class="doc-step">
      <div class="doc-step-num">2</div>
      <h3>Redirect Login (PKCE S256)</h3>
      <p>Buat <code>state</code> &amp; <code>code_verifier</code>, hitung <code>code_challenge</code> (SHA-256 base64url), lalu arahkan user ke <code>/authorize</code> di server SSO.</p>
    </div>
    <div class="doc-step">
      <div class="doc-step-num">3</div>
      <h3>Callback &amp; Token Exchange</h3>
      <p>Terima <code>code</code> di URL callback, kirim <code>POST /api/v1/auth/sso/exchange</code> untuk menerima profil user dan role (<code>user</code> / <code>admin</code>).</p>
    </div>
    <div class="doc-step">
      <div class="doc-step-num">4</div>
      <h3>Pasang Universal App Launcher</h3>
      <p>Tambahkan tag <code>&lt;bp3kp-app-switcher&gt;</code> dan script <code>/widget/app-switcher.js</code> di navbar website target.</p>
    </div>
  </div>
</section>

<section class="panel-box">
  <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem;margin-bottom:.85rem">
    <div>
      <h2 style="margin:0">Master Prompt</h2>
      <p class="muted" style="margin:.2rem 0 0;font-size:.82rem">Pilih website terdaftar agar <code>Client ID</code>, <code>Code</code>, <code>Launch URL</code>, dan <code>Redirect URI</code> otomatis terpasang di Master Prompt.</p>
    </div>
    <div style="display:flex;flex-wrap:wrap;align-items:center;gap:.5rem">
      <select id="docs-app-select" aria-label="Pilih Website Terdaftar" style="width:auto;margin-top:0;padding:.42rem .75rem;font-size:.83rem;font-weight:600">
        {{range .Apps}}
        <option value="{{.Code}}"
          data-code="{{.Code}}"
          data-name="{{.Name}}"
          data-client-id="{{if .ClientID}}{{.ClientID}}{{else}}{{.Code}}-web{{end}}"
          data-launch-url="{{if .LaunchURL}}{{.LaunchURL}}{{else}}https://{{.Code}}.bp3kpsumatera2.com/{{end}}"
          data-redirect-uri="{{if .RedirectURIs}}{{index .RedirectURIs 0}}{{else}}{{if .LaunchURL}}{{.LaunchURL}}{{else}}https://{{.Code}}.bp3kpsumatera2.com/{{end}}auth/sso/callback{{end}}"
          data-logout-uri="{{if .PostLogoutRedirectURIs}}{{index .PostLogoutRedirectURIs 0}}{{else}}{{if .LaunchURL}}{{.LaunchURL}}{{else}}https://{{.Code}}.bp3kpsumatera2.com/{{end}}{{end}}">{{.Name}} ({{if .ClientID}}{{.ClientID}}{{else}}{{.Code}}-web{{end}})</option>
        {{end}}
      </select>
      <button type="button" id="copy-docs-md-btn-2" class="button secondary sm">Salin Master Prompt</button>
      <a id="download-docs-md-link" class="button sm" href="/admin/sso/docs.md">Download .md</a>
    </div>
  </div>
  <pre id="docs-md-source" class="code-pre" data-template="{{.DocsTemplate}}">{{.DocsMarkdown}}</pre>
</section>
{{else}}
<dialog id="modal-create-user" class="sso-modal" aria-labelledby="modal-create-user-title">
  <div class="modal-head">
    <h3 id="modal-create-user-title">+ Tambah User Baru (Create Pegawai)</h3>
    <button type="button" class="modal-close" data-close-modal="modal-create-user" aria-label="Tutup">&times;</button>
  </div>
  <div class="modal-body">
    <p class="muted" style="margin-bottom:.85rem">User baru otomatis bisa login ke semua aplikasi sebagai <strong>user</strong>. Untuk menjadikan user sebagai admin di web tertentu, atur role-nya setelah dibuat.</p>
    <form method="post" action="/admin/sso/users/create" class="form-grid">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <div><label for="cu-email">Email Pegawai</label><input id="cu-email" name="email" type="email" placeholder="nama@bp3kpsumatera2.com" required></div>
      <div><label for="cu-name">Nama Lengkap</label><input id="cu-name" name="full_name" placeholder="Nama lengkap pegawai" required></div>
      <div><label for="cu-jabatan">Jabatan (opsional)</label><input id="cu-jabatan" name="jabatan" placeholder="mis. Kepala Seksi Perencanaan"></div>
      <div><label for="cu-phone">No. HP (opsional)</label><input id="cu-phone" name="phone" placeholder="0812..."></div>
      <div class="full"><label for="cu-pass">Password (min 8 karakter, default: balaisumut)</label><input id="cu-pass" name="password" type="password" minlength="8" value="balaisumut" placeholder="Default: balaisumut"></div>
      <div class="full"><label class="check-row"><input type="checkbox" name="is_sso_admin"> Jadikan Admin Pusat SSO</label></div>
      <div class="full" style="display:flex;gap:.5rem;justify-content:flex-end">
        <button type="button" class="button secondary sm" data-close-modal="modal-create-user">Batal</button>
        <button class="button sm" type="submit">Simpan User Baru</button>
      </div>
    </form>
  </div>
</dialog>

<dialog id="modal-bulk-import" class="sso-modal" aria-labelledby="modal-bulk-import-title">
  <div class="modal-head">
    <h3 id="modal-bulk-import-title">Import User via Excel (.xlsx)</h3>
    <button type="button" class="modal-close" data-close-modal="modal-bulk-import" aria-label="Tutup">&times;</button>
  </div>
  <div class="modal-body">
    <p class="muted" style="margin-bottom:.75rem">Kolom template: <code>email</code>, <code>nama_lengkap</code>, <code>nip</code>, <code>nik</code>, <code>no_hp</code>, <code>gelar_depan</code>, <code>gelar_belakang</code>, <code>alamat</code> (tanpa kolom password — user baru otomatis memakai password default <strong>balaisumut</strong>). Jika email sudah ada di database, user <strong>tidak diduplikat</strong> dan password lama tidak diubah; data pegawai yang masih kosong akan otomatis dilengkapi.</p>
    <div style="margin-bottom:.9rem">
      <a href="/admin/sso/users/template.xlsx" class="button secondary sm">Download Template Excel (.xlsx)</a>
    </div>
    <form method="post" action="/admin/sso/users/bulk-import" enctype="multipart/form-data" class="form-grid">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <input type="hidden" name="status" value="approved">
      <div class="full"><label for="bi-file">Upload File Excel (.xlsx)</label><input id="bi-file" name="excel_file" type="file" accept=".xlsx,.csv,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,text/csv" required></div>
      <div>
        <label for="bi-app">Assign Role Khusus di Aplikasi (opsional)</label>
        <select id="bi-app" name="application_id"><option value="">-- Tidak perlu (semua default user) --</option>{{range .Apps}}<option value="{{.ID}}">{{.Name}} ({{.Code}})</option>{{end}}</select>
      </div>
      <div><label for="bi-role">Role</label><select id="bi-role" name="role"><option value="user">user</option><option value="admin">admin</option></select></div>
      <div class="full" style="display:flex;gap:.5rem;justify-content:flex-end">
        <button type="button" class="button secondary sm" data-close-modal="modal-bulk-import">Batal</button>
        <button class="button sm" type="submit">Upload &amp; Proses Excel</button>
      </div>
    </form>
  </div>
</dialog>

<section id="users-section" class="panel-box">
  <h2 style="margin-bottom:.75rem">Daftar Pengguna (<span id="visible-user-count">{{len .Users}}</span>)</h2>
  <form id="user-filter-form" method="get" action="/admin/sso" class="search-bar">
    <input type="hidden" name="tab" value="users">
    <input id="live-search-input" name="q" value="{{.Search}}" placeholder="Cari nama, email, atau jabatan pegawai..." autocomplete="off">
    <select id="user-filter-select" name="filter" aria-label="Filter Status User">
      <option value="active" {{if eq .Filter "active"}}selected{{end}}>User Aktif</option>
      <option value="deleted" {{if eq .Filter "deleted"}}selected{{end}}>User Terhapus</option>
      <option value="all" {{if eq .Filter "all"}}selected{{end}}>Semua User</option>
    </select>
    <button type="button" id="toggle-select-btn" class="button secondary">Pilih</button>
  </form>

  <form id="bulk-form" method="post" action="/admin/sso/users/bulk-action" class="bulk-bar" hidden>
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <input type="hidden" name="q" value="{{.Search}}">
    <input type="hidden" name="filter" value="{{.Filter}}">
    <span class="bulk-count"><span id="selected-count">0</span>&nbsp;dipilih</span>
    <select id="bulk-action-select" name="bulk_action" aria-label="Jenis Aksi Massal">
      <option value="membership">Atur Role Aplikasi</option>
      <option value="delete">Hapus User Terpilih (Soft Delete)</option>
    </select>
    <span id="bulk-membership-fields" class="bulk-fields">
      <input type="hidden" name="status" value="approved">
      <select name="application_id" aria-label="Aplikasi Target">
        <option value="">-- Pilih Aplikasi --</option>
        {{range .Apps}}<option value="{{.ID}}">{{.Name}}</option>{{end}}
      </select>
      <select name="role" aria-label="Role Target">
        <option value="user">user</option>
        <option value="admin">admin</option>
      </select>
    </span>
    <button class="button sm" type="submit">Terapkan</button>
    <button type="button" id="cancel-select-btn" class="button secondary sm">Batal</button>
  </form>

  <div class="table-wrap">
    <table class="users-table">
      <thead><tr><th class="select-col"><input type="checkbox" id="select-all-cb" title="Pilih Semua" aria-label="Pilih Semua"></th><th>Pengguna</th><th>Jabatan</th><th>Admin Pusat</th><th>Role Aplikasi</th><th style="text-align:right">Aksi</th></tr></thead>
      <tbody id="users-tbody">
        {{range .Users}}
        {{$uid := .ID}}
        <tr class="user-row" data-search="{{.FullName}} {{.Email}} {{.Jabatan}} {{.Phone}}">
          <td class="select-col">
            {{if not .IsDeleted}}
            <input type="checkbox" class="user-cb" form="bulk-form" name="user_ids" value="{{$uid}}" aria-label="Pilih {{.FullName}}">
            {{end}}
          </td>
          <td>
            <strong>{{.FullName}}</strong>
            {{if .IsDeleted}}<span class="pill disabled">Terhapus</span>{{end}}
            <div class="muted" style="font-size:.78rem">{{.Email}}{{if .Phone}} · {{.Phone}}{{end}}</div>
          </td>
          <td>{{if .Jabatan}}<span style="font-size:.84rem">{{.Jabatan}}</span>{{else}}<span class="muted" style="font-size:.8rem">-</span>{{end}}</td>
          <td>
            {{if not .IsDeleted}}
            <form method="post" action="/admin/sso/users/superadmin" class="inline-form">
              <input type="hidden" name="csrf" value="{{$.CSRF}}">
              <input type="hidden" name="app_user_id" value="{{$uid}}">
              <input type="hidden" name="q" value="{{$.Search}}">
              {{if .IsSSOAdmin}}
                <input type="hidden" name="is_sso_admin" value="false">
                <span class="pill admin">Admin Pusat</span>
                <button class="button secondary sm" type="submit">Cabut</button>
              {{else}}
                <input type="hidden" name="is_sso_admin" value="true">
                <button class="button secondary sm" type="submit">Jadikan Admin</button>
              {{end}}
            </form>
            {{end}}
          </td>
          <td>
            {{if not .IsDeleted}}
            <div style="display:flex;flex-wrap:wrap;gap:.3rem;align-items:center">
              {{$hasAdmin := false}}
              {{range .Memberships}}{{if eq .Role "admin"}}{{$hasAdmin = true}}<span class="pill admin">{{.ApplicationName}}</span>{{end}}{{end}}
              {{if not $hasAdmin}}<span class="muted" style="font-size:.8rem">Semua User</span>{{end}}
            </div>
            {{end}}
          </td>
          <td>
            <div class="row-actions">
              {{if .IsDeleted}}
              <form method="post" action="/admin/sso/users/restore" class="inline-form">
                <input type="hidden" name="csrf" value="{{$.CSRF}}">
                <input type="hidden" name="app_user_id" value="{{$uid}}">
                <input type="hidden" name="q" value="{{$.Search}}">
                <button class="button secondary sm" type="submit">Pulihkan</button>
              </form>
              {{else}}
              <button type="button" class="button secondary sm" data-open-modal="modal-role-{{$uid}}">Atur Role</button>
              <button type="button" class="button secondary sm" data-open-modal="modal-edit-{{$uid}}">Edit</button>
              <form method="post" action="/admin/sso/users/reset-password" class="inline-form" data-confirm="Password untuk akun {{.Email}} akan direset menjadi balaisumut. Lanjutkan?" data-confirm-title="Reset Password Pengguna" data-confirm-cta="Ya, Reset Password">
                <input type="hidden" name="csrf" value="{{$.CSRF}}">
                <input type="hidden" name="app_user_id" value="{{$uid}}">
                <input type="hidden" name="q" value="{{$.Search}}">
                <input type="hidden" name="filter" value="{{$.Filter}}">
                <button class="button secondary sm" type="submit" title="Reset password menjadi balaisumut">Reset PW</button>
              </form>
              <form method="post" action="/admin/sso/users/delete" class="inline-form">
                <input type="hidden" name="csrf" value="{{$.CSRF}}">
                <input type="hidden" name="app_user_id" value="{{$uid}}">
                <input type="hidden" name="q" value="{{$.Search}}">
                <button class="button btn-danger sm" type="submit">Hapus</button>
              </form>
              {{end}}
            </div>
          </td>
        </tr>
        {{end}}
        <tr id="no-search-results" hidden><td colspan="6" class="muted" style="text-align:center;padding:1.25rem">Tidak ada pengguna yang cocok.</td></tr>
      </tbody>
    </table>
  </div>
  {{range .Users}}
  {{if not .IsDeleted}}
  {{$uid := .ID}}
  <dialog id="modal-edit-{{$uid}}" class="sso-modal" aria-labelledby="modal-edit-title-{{$uid}}">
    <div class="modal-head">
      <div>
        <h3 id="modal-edit-title-{{$uid}}">Edit Pengguna — {{.FullName}}</h3>
        <div class="muted" style="font-size:.78rem">{{.Email}}</div>
      </div>
      <button type="button" class="modal-close" data-close-modal="modal-edit-{{$uid}}" aria-label="Tutup">&times;</button>
    </div>
    <div class="modal-body">
      <form method="post" action="/admin/sso/users/update" class="form-grid">
        <input type="hidden" name="csrf" value="{{$.CSRF}}">
        <input type="hidden" name="app_user_id" value="{{$uid}}">
        <input type="hidden" name="q" value="{{$.Search}}">
        <input type="hidden" name="filter" value="{{$.Filter}}">
        <div class="full"><label>Nama Lengkap</label><input name="full_name" value="{{.FullName}}" required></div>
        <div class="full"><label>Jabatan</label><input name="jabatan" value="{{.Jabatan}}" placeholder="mis. Kepala Seksi Perencanaan"></div>
        <div><label>No. HP</label><input name="phone" value="{{.Phone}}"></div>
        <div><label>Password Baru (opsional, min 8 char)</label><input name="new_password" type="password" minlength="8" placeholder="Kosongkan jika tidak ganti"></div>
        <div class="full" style="display:flex;gap:.5rem;justify-content:flex-end">
          <button type="button" class="button secondary sm" data-close-modal="modal-edit-{{$uid}}">Batal</button>
          <button class="button sm" type="submit">Simpan Perubahan</button>
        </div>
      </form>
    </div>
  </dialog>
  <dialog id="modal-role-{{$uid}}" class="sso-modal" aria-labelledby="modal-role-title-{{$uid}}">
    <div class="modal-head">
      <div>
        <h3 id="modal-role-title-{{$uid}}">Role Aplikasi — {{.FullName}}</h3>
        <div class="muted" style="font-size:.78rem">{{.Email}}</div>
      </div>
      <button type="button" class="modal-close" data-close-modal="modal-role-{{$uid}}" aria-label="Tutup">&times;</button>
    </div>
    <div class="modal-body">
      <div class="mem-list">
        {{range .Memberships}}
        <form method="post" action="/admin/sso/memberships" class="mem-row">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <input type="hidden" name="app_user_id" value="{{$uid}}">
          <input type="hidden" name="application_id" value="{{.ApplicationID}}">
          {{if ne .AccessPolicy "RESTRICTED"}}<input type="hidden" name="status" value="approved">{{end}}
          <input type="hidden" name="q" value="{{$.Search}}">
          <span>
            <strong>{{.ApplicationName}}</strong>
            {{if eq .AccessPolicy "RESTRICTED"}}<span class="pill">Private</span>{{end}}
            {{if and (eq .AccessPolicy "RESTRICTED") (ne .Status "approved")}}<span class="pill disabled">Belum Diundang</span>{{else if eq .Role "admin"}}<span class="pill admin">admin</span>{{else}}<span class="pill approved">user</span>{{end}}
          </span>
          <span class="inline-form">
            {{if eq .AccessPolicy "RESTRICTED"}}
            <select name="status" aria-label="Status Undangan">
              <option value="disabled" {{if ne .Status "approved"}}selected{{end}}>Tidak Diundang</option>
              <option value="approved" {{if eq .Status "approved"}}selected{{end}}>Diundang</option>
            </select>
            {{end}}
            <select name="role" aria-label="Role">
              <option value="user" {{if eq .Role "user"}}selected{{end}}>user</option>
              <option value="admin" {{if eq .Role "admin"}}selected{{end}}>admin</option>
            </select>
            <button class="button sm" type="submit">Simpan</button>
          </span>
        </form>
        {{end}}
      </div>
    </div>
  </dialog>
  {{end}}
  {{end}}
</section>
<script nonce="{{.Nonce}}">
(function(){
  var sec = document.getElementById('users-section');
  var toggleBtn = document.getElementById('toggle-select-btn');
  var cancelBtn = document.getElementById('cancel-select-btn');
  var bulkForm = document.getElementById('bulk-form');
  var selectAll = document.getElementById('select-all-cb');
  var countEl = document.getElementById('selected-count');
  var actionSel = document.getElementById('bulk-action-select');
  var memFields = document.getElementById('bulk-membership-fields');
  if(!sec || !toggleBtn || !bulkForm) return;

  function cbs(){ return Array.prototype.slice.call(sec.querySelectorAll('.user-cb')); }

  function sync(){
    var list = cbs();
    var checked = list.filter(function(c){ return c.checked; }).length;
    countEl.textContent = String(checked);
    bulkForm.hidden = checked === 0;
    if(selectAll){
      selectAll.checked = list.length > 0 && checked === list.length;
      selectAll.indeterminate = checked > 0 && checked < list.length;
    }
  }

  function setSelectMode(on){
    sec.classList.toggle('select-mode', on);
    toggleBtn.textContent = on ? 'Tutup Pilihan' : 'Pilih';
    if(!on){
      cbs().forEach(function(c){ c.checked = false; });
      sync();
    }
  }

  toggleBtn.addEventListener('click', function(){
    setSelectMode(!sec.classList.contains('select-mode'));
  });
  if(cancelBtn){
    cancelBtn.addEventListener('click', function(){ setSelectMode(false); });
  }
  if(selectAll){
    selectAll.addEventListener('change', function(){
      var v = selectAll.checked;
      cbs().forEach(function(c){ c.checked = v; });
      sync();
    });
  }
  sec.addEventListener('change', function(e){
    if(e.target && e.target.classList.contains('user-cb')) sync();
  });
  if(actionSel && memFields){
    actionSel.addEventListener('change', function(){
      memFields.hidden = actionSel.value === 'delete';
    });
  }

  var searchInput = document.getElementById('live-search-input');
  var filterSelect = document.getElementById('user-filter-select');
  var filterForm = document.getElementById('user-filter-form');
  var visibleCountEl = document.getElementById('visible-user-count');
  var noResultsRow = document.getElementById('no-search-results');
  function applyLiveSearch(){
    if(!searchInput) return;
    var q = searchInput.value.trim().toLowerCase();
    var rows = Array.prototype.slice.call(sec.querySelectorAll('tr.user-row'));
    var shown = 0;
    rows.forEach(function(row){
      var hay = (row.getAttribute('data-search') || '').toLowerCase();
      var match = !q || hay.indexOf(q) !== -1;
      row.hidden = !match;
      if(match) shown++;
    });
    if(visibleCountEl) visibleCountEl.textContent = String(shown);
    if(noResultsRow) noResultsRow.hidden = shown > 0 || rows.length === 0;
  }
  if(searchInput){
    searchInput.addEventListener('input', applyLiveSearch);
    if(searchInput.value.trim()) applyLiveSearch();
  }
  if(filterSelect && filterForm){
    filterSelect.addEventListener('change', function(){ filterForm.submit(); });
  }
})();
</script>
{{end}}
<dialog id="modal-confirm-action" class="sso-modal" style="width:min(28rem,calc(100% - 2rem))" aria-labelledby="confirm-modal-title">
  <div class="modal-head">
    <h3 id="confirm-modal-title">Konfirmasi Aksi</h3>
    <button type="button" class="modal-close" data-close-modal="modal-confirm-action" aria-label="Tutup">&times;</button>
  </div>
  <div class="modal-body">
    <p id="confirm-modal-msg" class="lead" style="margin:0;color:var(--ink)"></p>
    <div style="display:flex;gap:.5rem;justify-content:flex-end;margin-top:1.35rem">
      <button type="button" id="confirm-modal-cancel" class="button secondary sm">Batal</button>
      <button type="button" id="confirm-modal-ok" class="button sm">Ya, Lanjutkan</button>
    </div>
  </div>
</dialog>
<script nonce="{{.Nonce}}">
(function(){
  function bindModal(btnId, modalId){
    var btn = document.getElementById(btnId);
    var dlg = document.getElementById(modalId);
    if(!btn || !dlg || !dlg.showModal) return;
    btn.addEventListener('click', function(){ dlg.showModal(); });
    dlg.addEventListener('click', function(e){
      if(e.target === dlg) dlg.close();
    });
  }
  bindModal('open-app-modal-btn', 'modal-app-form');
  bindModal('open-create-user-btn', 'modal-create-user');
  bindModal('open-bulk-import-btn', 'modal-bulk-import');
  var appModal = document.getElementById('modal-app-form');
  var appTitle = document.getElementById('modal-app-form-title');
  var openAppBtn = document.getElementById('open-app-modal-btn');
  function fillAppModal(vals, title){
    if(!appModal) return;
    if(appTitle) appTitle.textContent = title;
    document.getElementById('app-code').value = vals.code || '';
    document.getElementById('app-name').value = vals.name || '';
    document.getElementById('app-client-id').value = vals.clientId || '';
    document.getElementById('app-port').value = vals.port || '';
    document.getElementById('app-backend-port').value = vals.backendPort || '';
    document.getElementById('app-launch').value = vals.launchUrl || '';
    document.getElementById('app-redirects').value = vals.redirectUris || '';
    document.getElementById('app-logout').value = vals.logoutUris || '';
    document.getElementById('app-desc').value = vals.description || '';
    document.getElementById('app-logo-url').value = vals.logoUrl || '';
    var apSel = document.getElementById('app-access-policy');
    if(apSel) apSel.value = vals.accessPolicy || 'AUTO_USER';
    var lf = document.getElementById('app-logo-file');
    if(lf) lf.value = '';
    document.getElementById('app-active').checked = vals.active !== false;
  }
  if(openAppBtn){
    openAppBtn.addEventListener('click', function(){
      fillAppModal({active:true}, 'Tambah / Perbarui Aplikasi SSO');
    });
  }
  Array.prototype.slice.call(document.querySelectorAll('.edit-app-btn')).forEach(function(btn){
    btn.addEventListener('click', function(){
      if(!appModal || !appModal.showModal) return;
      fillAppModal({
        code: btn.getAttribute('data-code'),
        name: btn.getAttribute('data-name'),
        clientId: btn.getAttribute('data-client-id'),
        accessPolicy: btn.getAttribute('data-access-policy'),
        port: btn.getAttribute('data-port'),
        backendPort: btn.getAttribute('data-backend-port'),
        launchUrl: btn.getAttribute('data-launch-url'),
        redirectUris: btn.getAttribute('data-redirect-uris'),
        logoutUris: btn.getAttribute('data-logout-uris'),
        description: btn.getAttribute('data-description'),
        logoUrl: btn.getAttribute('data-logo-url'),
        active: btn.getAttribute('data-active') === 'true'
      }, 'Edit Aplikasi SSO — ' + (btn.getAttribute('data-name') || ''));
      appModal.showModal();
    });
  });
  Array.prototype.slice.call(document.querySelectorAll('[data-open-modal]')).forEach(function(btn){
    btn.addEventListener('click', function(){
      var dlg = document.getElementById(btn.getAttribute('data-open-modal'));
      if(dlg && dlg.showModal) dlg.showModal();
    });
  });
  Array.prototype.slice.call(document.querySelectorAll('dialog.sso-modal')).forEach(function(dlg){
    dlg.addEventListener('click', function(e){
      if(e.target === dlg) dlg.close();
    });
  });
  Array.prototype.slice.call(document.querySelectorAll('[data-close-modal]')).forEach(function(btn){
    btn.addEventListener('click', function(){
      var dlg = document.getElementById(btn.getAttribute('data-close-modal'));
      if(dlg && dlg.close) dlg.close();
    });
  });
  var mdPre = document.getElementById('docs-md-source');
  var appSelect = document.getElementById('docs-app-select');
  var dlLink = document.getElementById('download-docs-md-link');
  function syncMasterPrompt(){
    if(!mdPre || !appSelect || appSelect.selectedIndex < 0) return;
    var opt = appSelect.options[appSelect.selectedIndex];
    var tpl = mdPre.getAttribute('data-template') || '';
    if(!opt || !tpl) return;
    var code = opt.getAttribute('data-code') || 'arsiparis';
    var name = opt.getAttribute('data-name') || code;
    var clientId = opt.getAttribute('data-client-id') || (code + '-web');
    var launchUrl = opt.getAttribute('data-launch-url') || '';
    var redirectUri = opt.getAttribute('data-redirect-uri') || '';
    var logoutUri = opt.getAttribute('data-logout-uri') || launchUrl;
    var filled = tpl
      .split('__APP_CODE__').join(code)
      .split('__APP_NAME__').join(name)
      .split('__CLIENT_ID__').join(clientId)
      .split('__LAUNCH_URL__').join(launchUrl)
      .split('__REDIRECT_URI__').join(redirectUri)
      .split('__LOGOUT_URI__').join(logoutUri);
    mdPre.textContent = filled;
    if(dlLink){
      dlLink.href = '/admin/sso/docs.md?app=' + encodeURIComponent(code);
    }
  }
  if(appSelect){
    appSelect.addEventListener('change', syncMasterPrompt);
    syncMasterPrompt();
  }
  ['copy-docs-md-btn-2'].forEach(function(id){
    var b = document.getElementById(id);
    if(!b || !mdPre) return;
    b.addEventListener('click', function(){
      var orig = b.textContent;
      if(navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(mdPre.textContent || '').then(function(){
          b.textContent = 'Tersalin!';
          setTimeout(function(){ b.textContent = orig; }, 1800);
        });
      }
    });
  });
  var jabatanOptions = {{.JabatanOptions}};
  var lowerWords = {dan:1, atau:1, di:1, ke:1, dari:1, pada:1, untuk:1, yang:1};
  var upperWords = {apbn:1, apbd:1, sdm:1, ppk:1, ppspm:1, asn:1, pns:1, pppk:1, pkp:1, bp3kp:1, pupr:1, it:1, tu:1, bmn:1, spbe:1};
  function formatTitle(raw) {
    var words = (raw || '').trim().replace(/\s+/g, ' ').split(' ');
    if (words.length === 1 && words[0] === '') return '';
    return words.map(function(w, idx){
      var clean = w.toLowerCase();
      var stripped = clean.replace(/[()]/g, '');
      if (upperWords[stripped]) return w.toUpperCase();
      if (idx > 0 && lowerWords[clean]) return clean;
      if (clean.indexOf('/') !== -1) {
        return clean.split('/').map(function(part){
          return part ? part.charAt(0).toUpperCase() + part.slice(1) : '';
        }).join('/');
      }
      return clean.charAt(0).toUpperCase() + clean.slice(1);
    }).join(' ');
  }
  function escHtml(s) {
    return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }
  Array.prototype.slice.call(document.querySelectorAll('[data-jabatan-combo]')).forEach(function(combo){
    var hidden = combo.querySelector('input[type="hidden"]');
    var search = combo.querySelector('.jabatan-search');
    var list = combo.querySelector('.combo-list');
    if(!hidden || !search || !list) return;
    function render(q){
      var raw = (q || '').trim();
      var term = raw.toLowerCase();
      var html = '';
      var exact = false;
      for(var i = 0; i < jabatanOptions.length; i++){
        var opt = jabatanOptions[i];
        if(opt.toLowerCase() === term) exact = true;
        if(term === '' || opt.toLowerCase().indexOf(term) !== -1){
          var cls = opt === hidden.value ? 'combo-item active' : 'combo-item';
          html += '<button type="button" class="' + cls + '" data-val="' + escHtml(opt) + '">' + escHtml(opt) + '</button>';
        }
      }
      if(raw !== '' && !exact){
        var formatted = formatTitle(raw);
        html += '<button type="button" class="combo-item" data-val="' + escHtml(formatted) + '">+ Tambahkan &ldquo;' + escHtml(formatted) + '&rdquo;</button>';
      }
      list.innerHTML = html || '<div class="combo-empty">Ketik nama jabatan untuk menambahkan</div>';
    }
    search.addEventListener('focus', function(){ render(''); list.classList.add('open'); });
    search.addEventListener('input', function(){
      if(search.value.trim() === '' || hidden.value !== search.value.trim()){
        hidden.value = '';
      }
      search.setCustomValidity('');
      render(search.value);
      list.classList.add('open');
    });
    list.addEventListener('mousedown', function(e){
      var btn = e.target.closest('.combo-item');
      if(!btn) return;
      e.preventDefault();
      var val = btn.getAttribute('data-val') || '';
      hidden.value = val;
      search.value = val;
      search.setCustomValidity('');
      list.classList.remove('open');
    });
    document.addEventListener('click', function(e){
      if(!combo.contains(e.target)){
        list.classList.remove('open');
        search.value = hidden.value || '';
      }
    });
    var form = combo.closest('form');
    if(form){
      form.addEventListener('submit', function(e){
        if(search.value.trim() !== '' && hidden.value.trim() === ''){
          e.preventDefault();
          search.setCustomValidity('Klik salah satu jabatan atau klik "+ Tambahkan" di daftar.');
          search.reportValidity();
          list.classList.add('open');
        } else {
          search.setCustomValidity('');
        }
      });
    }
  });
  Array.prototype.slice.call(document.querySelectorAll('[data-pegawai-form]')).forEach(function(form){
    var nip = form.querySelector('[data-nip-input]');
    var nik = form.querySelector('[data-nik-input]');
    if(!nip || !nik) return;
    function sync(source){
      var hasNip = nip.value.trim() !== '';
      var hasNik = nik.value.trim() !== '';
      if(source === 'nip' && hasNip){
        nik.value = '';
        nik.disabled = true;
        nip.disabled = false;
        return;
      }
      if(source === 'nik' && hasNik){
        nip.value = '';
        nip.disabled = true;
        nik.disabled = false;
        return;
      }
      if(hasNip && !hasNik){
        nik.disabled = true;
        nip.disabled = false;
      } else if(hasNik && !hasNip){
        nip.disabled = true;
        nik.disabled = false;
      } else {
        nip.disabled = false;
        nik.disabled = false;
      }
    }
    nip.addEventListener('input', function(){ sync('nip'); });
    nik.addEventListener('input', function(){ sync('nik'); });
    sync('');
  });
  (function(){
    var pForm = document.getElementById('pegawai-search-form');
    var pSearch = document.getElementById('pegawai-live-search');
    var pStatus = document.getElementById('pegawai-status-filter');
    var pReset = document.getElementById('pegawai-reset-btn');
    var pEmpty = document.getElementById('pegawai-empty-row');
    if(!pForm || !pSearch || !pStatus) return;
    var pRows = Array.prototype.slice.call(document.querySelectorAll('[data-pegawai-row]'));
    function applyPegawaiFilter(){
      var term = (pSearch.value || '').trim().toLowerCase();
      var status = pStatus.value || 'all';
      var visible = 0;
      pRows.forEach(function(row){
        var rowStatus = row.getAttribute('data-status') || '';
        var text = (row.getAttribute('data-search-text') || '').toLowerCase();
        var matchTerm = term === '' || text.indexOf(term) !== -1;
        var matchStatus = status === 'all' || rowStatus === status;
        var show = matchTerm && matchStatus;
        row.hidden = !show;
        if(show) visible++;
      });
      if(pEmpty) pEmpty.hidden = visible > 0;
      if(pReset) pReset.hidden = (term === '' && status === 'all');
    }
    pForm.addEventListener('submit', function(e){ e.preventDefault(); applyPegawaiFilter(); });
    pSearch.addEventListener('input', applyPegawaiFilter);
    pStatus.addEventListener('change', applyPegawaiFilter);
    if(pReset){
      pReset.addEventListener('click', function(){
        pSearch.value = '';
        pStatus.value = 'all';
        applyPegawaiFilter();
        pSearch.focus();
      });
    }
    applyPegawaiFilter();
  })();
  (function(){
    var confirmDlg = document.getElementById('modal-confirm-action');
    var confirmTitle = document.getElementById('confirm-modal-title');
    var confirmMsg = document.getElementById('confirm-modal-msg');
    var confirmOk = document.getElementById('confirm-modal-ok');
    var confirmCancel = document.getElementById('confirm-modal-cancel');
    var pendingForm = null;
    if(!confirmDlg || !confirmOk) return;
    Array.prototype.slice.call(document.querySelectorAll('form[data-confirm]')).forEach(function(form){
      form.addEventListener('submit', function(e){
        if(form.getAttribute('data-confirmed') === '1'){
          form.removeAttribute('data-confirmed');
          return;
        }
        e.preventDefault();
        pendingForm = form;
        if(confirmTitle) confirmTitle.textContent = form.getAttribute('data-confirm-title') || 'Konfirmasi Aksi';
        if(confirmMsg) confirmMsg.textContent = form.getAttribute('data-confirm') || 'Lanjutkan aksi ini?';
        confirmOk.textContent = form.getAttribute('data-confirm-cta') || 'Ya, Lanjutkan';
        if(confirmDlg.showModal){
          confirmDlg.showModal();
        } else if(window.confirm(form.getAttribute('data-confirm') || 'Lanjutkan aksi ini?')){
          form.setAttribute('data-confirmed', '1');
          form.submit();
        }
      });
    });
    confirmOk.addEventListener('click', function(){
      var f = pendingForm;
      pendingForm = null;
      if(confirmDlg.close) confirmDlg.close();
      if(f){
        f.setAttribute('data-confirmed', '1');
        f.submit();
      }
    });
    if(confirmCancel){
      confirmCancel.addEventListener('click', function(){
        pendingForm = null;
        if(confirmDlg.close) confirmDlg.close();
      });
    }
  })();
})();
</script>
  </div>
</div>
</main></body></html>`))
