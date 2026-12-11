package handlers

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	c.Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; img-src 'self' data: https:; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	pegawaiTotal := len(users)
	pegawaiLengkap := 0
	var incompletePreview []repository.SSOAdminUser
	for _, u := range users {
		if strings.TrimSpace(u.FullName) != "" &&
			strings.TrimSpace(u.Golongan) != "" &&
			(strings.TrimSpace(u.NIP) != "" || strings.TrimSpace(u.NIK) != "") {
			pegawaiLengkap++
		} else if !u.IsDeleted && len(incompletePreview) < 5 {
			incompletePreview = append(incompletePreview, u)
		}
	}
	pegawaiBelumLengkap := pegawaiTotal - pegawaiLengkap
	pegawaiPercent := 0
	if pegawaiTotal > 0 {
		pegawaiPercent = (pegawaiLengkap * 100) / pegawaiTotal
	}
	ssoAdminCount := 0
	for _, u := range users {
		if u.IsSSOAdmin && !u.IsDeleted {
			ssoAdminCount++
		}
	}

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
		IncompletePreview   []repository.SSOAdminUser
		JabatanOptions      []string
		PegawaiTotal        int
		PegawaiLengkap      int
		PegawaiBelumLengkap int
		PegawaiPercent      int
		SSOAdminCount       int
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
		IncompletePreview:   incompletePreview,
		JabatanOptions:      jabatanOptions,
		PegawaiTotal:        pegawaiTotal,
		PegawaiLengkap:      pegawaiLengkap,
		PegawaiBelumLengkap: pegawaiBelumLengkap,
		PegawaiPercent:      pegawaiPercent,
		SSOAdminCount:       ssoAdminCount,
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

	message := "Aplikasi " + name + " berhasil disimpan dan langsung aktif."
	if services.ManagedApplication(code) && isActive {
		message = "Metadata aplikasi " + name + " tersimpan. URL SSO aplikasi bawaan mengikuti environment Central; perubahan environment memerlukan restart."
	}
	return c.Redirect("/admin/sso?tab=apps&msg="+url.QueryEscape(message), fiber.StatusSeeOther)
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
	isFetch := c.Get("X-Requested-With") == "fetch" || strings.Contains(c.Get("Accept"), "application/json")
	if !verifyAdminCSRF(c) {
		if isFetch {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"ok": false, "error": "Sesi form kedaluwarsa, muat ulang halaman."})
		}
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Sesi form kedaluwarsa, silakan coba lagi."), fiber.StatusSeeOther)
	}

	userID := strings.TrimSpace(c.FormValue("app_user_id"))
	appID := strings.TrimSpace(c.FormValue("application_id"))
	role := strings.TrimSpace(c.FormValue("role"))
	status := strings.TrimSpace(c.FormValue("status"))
	search := strings.TrimSpace(c.FormValue("q"))

	if userID == "" || appID == "" {
		if isFetch {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"ok": false, "error": "Pengguna dan aplikasi wajib dipilih."})
		}
		return c.Redirect("/admin/sso?tab=users&err="+url.QueryEscape("Pengguna dan aplikasi wajib dipilih."), fiber.StatusSeeOther)
	}
	if err := h.adminRepo.UpsertMembership(c.UserContext(), userID, appID, role, status); err != nil {
		if isFetch {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"ok": false, "error": "Gagal memperbarui akses pengguna."})
		}
		return c.Redirect("/admin/sso?tab=users&q="+url.QueryEscape(search)+"&err="+url.QueryEscape("Gagal memperbarui akses pengguna."), fiber.StatusSeeOther)
	}
	if isFetch {
		return c.JSON(fiber.Map{"ok": true, "role": role, "status": status})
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
	case "apps":
		return "apps"
	case "users":
		return "users"
	case "pegawai":
		return "pegawai"
	case "docs", "documentation":
		return "docs"
	default:
		return "dashboard"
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

var ssoAdminStyles = accountPortalStyles + `
:root{--v2-bg:#f8fafc;--v2-surface:#ffffff;--v2-ink:#0f172a;--v2-muted:#64748b;--v2-line:#e2e8f0;--v2-teal:#0b5d78;--v2-teal-soft:#e0f2fe;--v2-ok:#059669;--v2-ok-bg:#ecfdf5;--v2-warn:#d97706;--v2-warn-bg:#fffbeb;--v2-danger:#dc2626;--v2-danger-bg:#fef2f2}
body{margin:0;background:var(--v2-bg);color:var(--v2-ink);min-height:100vh}
.v2-layout{display:grid;grid-template-columns:252px minmax(0,1fr);min-height:100vh}
.v2-sidebar{background:#fff;color:#475569;border-right:1px solid var(--v2-line);padding:18px 14px;display:flex;flex-direction:column;gap:20px;position:sticky;top:0;height:100vh;overflow-y:auto}
.v2-brand{display:flex;align-items:center;gap:11px;padding:4px 8px 14px;border-bottom:1px solid #f1f5f9;text-decoration:none}
.v2-brand-mark{width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,var(--v2-teal),#08475c);color:#fff;font-weight:800;font-size:11.5px;display:grid;place-items:center;letter-spacing:.04em;flex-shrink:0;box-shadow:0 1px 2px rgba(11,93,120,.22)}
.v2-brand-name{color:var(--v2-ink);font-weight:700;font-size:14px;line-height:1.2;letter-spacing:-.01em}
.v2-brand-sub{color:var(--v2-muted);font-size:11px;margin-top:1px}
.v2-nav-group{display:flex;flex-direction:column;gap:16px}
.v2-nav-label{font-size:10.5px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:#94a3b8;padding:0 10px 6px}
.v2-nav{display:flex;flex-direction:column;gap:3px}
.v2-nav-item{display:flex;align-items:center;justify-content:space-between;gap:10px;width:100%;border:1px solid transparent;background:transparent;color:#475569;font:inherit;font-size:13px;font-weight:500;padding:8px 10px;border-radius:8px;cursor:pointer;text-decoration:none;transition:background .14s,color .14s,border-color .14s}
.v2-nav-item-left{display:flex;align-items:center;gap:10px;min-width:0}
.v2-nav-icon{width:16px;height:16px;flex-shrink:0;color:#94a3b8;transition:color .14s}
.v2-nav-item:hover{background:#f1f5f9;color:var(--v2-ink)}
.v2-nav-item:hover .v2-nav-icon{color:#475569}
.v2-nav-item.active{background:#f0f9ff;border-color:#bae6fd;color:var(--v2-teal);font-weight:600}
.v2-nav-item.active .v2-nav-icon{color:var(--v2-teal)}
.v2-nav-badge{font-size:11px;font-weight:600;padding:1px 7px;border-radius:999px;background:#f1f5f9;color:#475569;flex-shrink:0}
.v2-nav-item.active .v2-nav-badge{background:#e0f2fe;color:var(--v2-teal)}
.v2-sidebar-footer{margin-top:auto;border-top:1px solid #f1f5f9;padding-top:14px;display:flex;flex-direction:column;gap:8px}
.v2-admin-box{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:10px;background:#f8fafc;border:1px solid var(--v2-line)}
.v2-admin-avatar{width:30px;height:30px;border-radius:999px;background:#e0f2fe;color:var(--v2-teal);border:1px solid #bae6fd;display:grid;place-items:center;font-weight:700;font-size:12px;flex-shrink:0}
.v2-footer-actions{display:grid;grid-template-columns:1fr auto;gap:6px}
.v2-back-btn{border:1px solid var(--v2-line);background:#fff;color:#334155;border-radius:8px;padding:7px 10px;font:inherit;font-size:12px;font-weight:600;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;transition:background .14s,border-color .14s}
.v2-back-btn:hover{background:#f8fafc;border-color:#cbd5e1;color:var(--v2-ink)}
.v2-content-wrap{display:flex;flex-direction:column;min-width:0}
.v2-topbar{height:56px;background:var(--v2-surface);border-bottom:1px solid var(--v2-line);padding:0 28px;display:flex;align-items:center;justify-content:space-between;gap:12px;position:sticky;top:0;z-index:20}
.v2-crumb{font-size:13px;color:var(--v2-muted);display:flex;align-items:center;gap:8px}
.v2-crumb strong{color:var(--v2-ink);font-weight:600}
.v2-env-pill{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;font-weight:600;color:var(--v2-ok);background:var(--v2-ok-bg);border:1px solid #a7f3d0;padding:3px 10px;border-radius:999px}
.v2-dot{width:6px;height:6px;border-radius:50%;background:currentColor}
.v2-main{padding:24px 28px 48px;max-width:1320px;width:100%}
.page-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px;margin-bottom:20px}
.page-head h1{margin:0;font-size:22px;font-weight:750;letter-spacing:-.02em}
.page-head .lead{margin:3px 0 0;font-size:13px;color:var(--v2-muted)}
.tab-actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.button{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid transparent;border-radius:8px;padding:8px 14px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;background:var(--v2-teal);color:#fff;text-decoration:none;transition:.15s}
.button:hover{background:#08475c}
.button.secondary{background:#fff;color:var(--v2-ink);border-color:#cbd5e1}
.button.secondary:hover{background:#f8fafc}
.button.sm{padding:6px 11px;font-size:12px;border-radius:7px}
.button.btn-danger{background:#fff;color:var(--v2-danger);border-color:#fecaca}
.button.btn-danger:hover{background:var(--v2-danger-bg)}
.alert{padding:11px 14px;border-radius:10px;margin-bottom:16px;font-size:13px;font-weight:600}
.alert.ok{background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46}
.alert.err{background:#fef2f2;border:1px solid #fecaca;color:#991b1b}
.kpi-strip{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));background:var(--v2-surface);border:1px solid var(--v2-line);border-radius:12px;overflow:hidden;margin-bottom:20px}
.kpi{padding:16px 20px;border-right:1px solid var(--v2-line)}
.kpi:last-child{border-right:0}
.kpi-label{font-size:11.5px;font-weight:600;color:var(--v2-muted)}
.kpi-val{font-size:24px;font-weight:800;margin-top:4px;letter-spacing:-.02em;color:var(--v2-ink)}
.kpi-val.ok{color:var(--v2-ok)}
.kpi-val.warn{color:var(--v2-warn)}
.kpi-val.danger{color:var(--v2-danger)}
.kpi-sub{font-size:12px;color:var(--v2-muted);margin-top:2px}
.apps-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:14px}
.app-card{background:var(--v2-surface);border:1px solid var(--v2-line);border-radius:12px;padding:16px;display:flex;flex-direction:column;gap:12px;transition:border-color .15s,transform .15s}
.app-card:hover{border-color:#94a3b8;transform:translateY(-1px)}
.app-top{display:flex;align-items:flex-start;justify-content:space-between;gap:10px}
.app-id{display:flex;align-items:center;gap:11px;min-width:0}
.app-logo{width:40px;height:40px;border-radius:10px;object-fit:contain;background:#f8fafc;border:1px solid var(--v2-line);padding:4px;flex-shrink:0}
.app-meta{display:flex;flex-wrap:wrap;gap:6px;font-size:11.5px}
.tag{display:inline-flex;align-items:center;padding:2px 8px;border-radius:6px;font-weight:600;font-size:11px;background:#f1f5f9;color:#334155;border:1px solid var(--v2-line)}
.tag.ok{background:var(--v2-ok-bg);color:var(--v2-ok);border-color:#a7f3d0}
.tag.warn{background:var(--v2-warn-bg);color:var(--v2-warn);border-color:#fde68a}
.tag.danger{background:var(--v2-danger-bg);color:var(--v2-danger);border-color:#fecaca}
.tag.info{background:#f0f9ff;color:var(--v2-teal);border-color:#bae6fd}
.app-foot{border-top:1px solid var(--v2-line);padding-top:10px;display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:auto}
.code-chip{font-family:ui-monospace,monospace;font-size:11.5px;color:var(--v2-muted);background:#f8fafc;padding:2px 7px;border-radius:5px;border:1px solid var(--v2-line)}
.panel-box{background:var(--v2-surface);border:1px solid var(--v2-line);border-radius:12px;overflow:hidden;margin-bottom:18px}
.panel-pad{padding:20px}
.toolbar{padding:12px 16px;border-bottom:1px solid var(--v2-line);display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;background:#fff}
.search-bar{display:flex;flex-wrap:nowrap;gap:8px;align-items:center;margin:0;max-width:100%}
.search-bar input{margin:0;width:260px;min-width:180px;flex:1 1 220px;border:1px solid #cbd5e1;border-radius:8px;padding:7px 11px;font:inherit;font-size:13px}
.search-bar select{width:auto;margin:0;flex-shrink:0;border:1px solid #cbd5e1;border-radius:8px;padding:7px 11px;font:inherit;font-size:13px;background:#fff}
.search-bar button{flex-shrink:0}
@media(max-width:640px){.search-bar{flex-wrap:wrap}.search-bar input{width:100%;flex:1 1 100%}}
.bulk-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 16px;border-bottom:1px solid #bae6fd;background:#f0f9ff}
.bulk-bar select{width:auto;margin:0;padding:5px 8px;font-size:12.5px;border:1px solid #cbd5e1;border-radius:6px;background:#fff}
.bulk-bar[hidden]{display:none}
.bulk-count{display:inline-flex;align-items:center;padding:2px 9px;border-radius:999px;background:var(--v2-teal);color:#fff;font-size:11.5px;font-weight:700}
.bulk-fields{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.bulk-fields[hidden]{display:none}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th{padding:10px 16px;text-align:left;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--v2-muted);background:#f8fafc;border-bottom:1px solid var(--v2-line)}
td{padding:12px 16px;border-bottom:1px solid #f1f5f9;vertical-align:middle}
tr:last-child td{border-bottom:0}
tr:hover td{background:#f8fafc}
.users-table td{vertical-align:middle}
.row-actions{display:flex;gap:6px;justify-content:flex-end;align-items:center;white-space:nowrap}
.select-col{display:none;width:2.5rem;text-align:center}
#users-section.select-mode .select-col{display:flex;align-items:center}
.dir-list{display:flex;flex-direction:column}
.dir-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 18px;background:#f8fafc;border-bottom:1px solid var(--v2-line);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--v2-muted)}
.dir-row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:13px 18px;border-bottom:1px solid #f1f5f9;transition:background .12s}
.dir-row:last-child{border-bottom:0}
.dir-row:hover{background:#f8fafc}
.dir-row[hidden]{display:none}
.pegawai-grid{display:grid;grid-template-columns:minmax(220px,1.15fr) minmax(240px,1.4fr) 125px 165px;align-items:center;gap:12px}
.pegawai-grid .dir-status{display:flex;justify-content:flex-start}
.pegawai-grid .dir-right{justify-content:flex-end}
@media(max-width:960px){.dir-head.pegawai-grid{display:none}.pegawai-grid{display:flex;flex-wrap:wrap;justify-content:space-between}}
.dir-left{display:flex;align-items:center;gap:12px;min-width:0;flex:1 1 280px}
.dir-avatar{width:36px;height:36px;border-radius:999px;background:#e0f2fe;color:var(--v2-teal);border:1px solid #bae6fd;display:grid;place-items:center;font-weight:700;font-size:12.5px;flex-shrink:0}
.dir-avatar.ok{background:#ecfdf5;color:var(--v2-ok);border-color:#a7f3d0}
.dir-avatar.warn{background:#fffbeb;color:var(--v2-warn);border-color:#fde68a}
.dir-info{min-width:0}
.dir-title{display:flex;flex-wrap:wrap;align-items:center;gap:6px;font-size:13.5px;font-weight:700;color:var(--v2-ink)}
.dir-sub{font-size:12px;color:var(--v2-muted);margin-top:2px;overflow-wrap:anywhere}
.dir-mid{display:flex;flex-wrap:wrap;gap:6px;align-items:center;flex:1 1 240px}
.dir-right{display:flex;flex-wrap:wrap;align-items:center;gap:6px;justify-content:flex-end}
.seg{display:inline-flex;padding:3px;background:#f1f5f9;border-radius:8px;border:1px solid var(--v2-line);gap:2px;flex-wrap:wrap}
.seg button{border:0;background:transparent;padding:5px 11px;border-radius:6px;font:inherit;font-size:12px;font-weight:600;color:var(--v2-muted);cursor:pointer;white-space:nowrap}
.seg button.active{background:#fff;color:var(--v2-ink);box-shadow:0 1px 2px rgba(15,23,42,.08)}
.dir-empty{padding:24px 18px;text-align:center;color:var(--v2-muted);font-size:13px}
.dir-empty[hidden]{display:none}
.pill{display:inline-flex;align-items:center;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
.pill.approved{background:#ecfdf5;color:#047857}
.pill.pending{background:#fffbeb;color:#b45309}
.pill.rejected,.pill.disabled{background:#fef2f2;color:#b91c1c}
.pill.admin{background:#e0f2fe;color:#0369a1}
.inline-form{display:inline-flex;flex-wrap:wrap;gap:6px;align-items:center}
.inline-form select{width:auto;margin:0;padding:4px 8px;font-size:12px;border:1px solid #cbd5e1;border-radius:6px;background:#fff}
.mem-list{display:flex;flex-direction:column;gap:8px}
.mem-row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:10px 12px;border-radius:8px;background:#f8fafc;border:1px solid var(--v2-line)}
.role-tap-section{margin-top:18px;padding-top:16px;border-top:1px solid var(--v2-line)}
.role-tap-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px}
.role-tap-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:10px}
.role-tap-card{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 12px;border:1px solid var(--v2-line);border-radius:10px;background:#f8fafc;transition:border-color .15s,background .15s}
.role-tap-card.is-saving{opacity:.65;pointer-events:none}
.role-tap-seg{display:inline-flex;padding:2px;background:#e2e8f0;border-radius:7px;gap:2px;flex-shrink:0}
.role-tap-seg button{border:0;background:transparent;padding:4px 9px;border-radius:5px;font:inherit;font-size:11.5px;font-weight:600;color:#475569;cursor:pointer;transition:background .12s,color .12s}
.role-tap-seg button:hover{color:var(--v2-ink)}
.role-tap-seg button.active-off{background:#fff;color:var(--v2-danger);box-shadow:0 1px 2px rgba(15,23,42,.1)}
.role-tap-seg button.active-user{background:#fff;color:var(--v2-ok);box-shadow:0 1px 2px rgba(15,23,42,.1)}
.role-tap-seg button.active-admin{background:var(--v2-teal);color:#fff;box-shadow:0 1px 2px rgba(11,93,120,.2)}
.role-toast{font-size:11.5px;font-weight:600;color:var(--v2-ok);opacity:0;transition:opacity .18s}
.role-toast.show{opacity:1}
.role-toast.err{color:var(--v2-danger)}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:12px 16px}
.form-grid .full{grid-column:1/-1}
.form-grid label{display:block;font-size:12.5px;font-weight:600;color:#334155;margin:0 0 5px}
.form-grid input,.form-grid select,.form-grid textarea{width:100%;margin:0;padding:8px 11px;border:1px solid #cbd5e1;border-radius:8px;font:inherit;font-size:13px;background:#fff;color:var(--v2-ink)}
.form-grid input:focus,.form-grid select:focus,.form-grid textarea:focus{outline:none;border-color:var(--v2-teal);box-shadow:0 0 0 3px rgba(11,93,120,.12)}
.check-row{display:flex;align-items:center;gap:8px;margin-top:4px;font-size:13px;font-weight:600}
.check-row input{width:auto;margin:0;accent-color:var(--v2-teal)}
.sso-modal{border:1px solid var(--v2-line);border-radius:14px;padding:0;width:min(44rem,calc(100% - 2rem));max-height:calc(100vh - 2rem);box-shadow:0 24px 48px rgba(15,23,42,.22);background:#fff;margin:auto}
.sso-modal.sso-modal-lg{width:min(54rem,calc(100% - 2rem))}
.sso-modal::backdrop{background:rgba(15,23,42,.48);backdrop-filter:blur(2px)}
.modal-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:16px 20px;border-bottom:1px solid var(--v2-line);background:#f8fafc}
.modal-head h3{margin:0;font-size:15.5px;font-weight:700}
.modal-close{border:1px solid var(--v2-line);background:#fff;color:var(--v2-muted);border-radius:8px;width:30px;height:30px;font-size:18px;line-height:1;cursor:pointer;display:inline-flex;align-items:center;justify-content:center}
.modal-close:hover{background:#f1f5f9;color:var(--v2-ink)}
.modal-body{padding:18px 20px;overflow-y:auto;max-height:calc(100vh - 7rem)}
.dash-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px;margin-bottom:16px}
.dash-card{background:var(--v2-surface);border:1px solid var(--v2-line);border-radius:12px;padding:18px;display:flex;flex-direction:column;gap:14px}
.bar-track{width:100%;height:8px;background:#e2e8f0;border-radius:999px;overflow:hidden}
.bar-fill{height:100%;background:linear-gradient(90deg,var(--v2-teal),#10b981);border-radius:999px}
.dash-list{display:flex;flex-direction:column;gap:8px}
.dash-row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:8px 10px;border-radius:8px;background:#f8fafc;border:1px solid #f1f5f9;font-size:13px}
.detail-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;font-size:13px}
.detail-lbl{color:var(--v2-muted);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.detail-val{font-weight:600;margin-top:2px;color:var(--v2-ink);overflow-wrap:anywhere}
.doc-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.doc-step{padding:16px;border:1px solid var(--v2-line);border-radius:10px;background:#f8fafc;min-width:0}
.doc-step code{overflow-wrap:anywhere;font-size:12px;background:#e2e8f0;padding:1px 5px;border-radius:4px;color:var(--v2-ink)}
.doc-step-num{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;border-radius:999px;background:var(--v2-teal);color:#fff;font-size:12px;font-weight:700;margin-bottom:8px}
.doc-step h3{margin:0 0 4px;font-size:14px}
.doc-step p{margin:0;font-size:12.5px;color:var(--v2-muted);line-height:1.45}
.code-pre{margin:0;padding:16px 18px;border-radius:10px;background:#0f172a;color:#f8fafc;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12.5px;line-height:1.55;overflow-x:auto;white-space:pre-wrap;word-break:break-word;max-height:38rem;overflow-y:auto}
.combo{position:relative}
.combo input{padding-right:2.2rem}
.combo-arrow{position:absolute;right:.7rem;top:50%;transform:translateY(-50%);pointer-events:none;color:var(--v2-muted);font-size:.75rem}
.combo-list{display:none;position:absolute;left:0;right:0;top:calc(100% + 4px);z-index:40;max-height:13rem;overflow-y:auto;background:#fff;border:1px solid #cbd5e1;border-radius:8px;box-shadow:0 12px 24px rgba(15,23,42,.14);padding:4px}
.combo-list.open{display:block}
.combo-item{display:block;width:100%;text-align:left;padding:7px 10px;border:0;border-radius:6px;background:transparent;font:inherit;font-size:13px;color:var(--v2-ink);cursor:pointer}
.combo-item:hover,.combo-item.active{background:var(--v2-teal-soft);color:var(--v2-teal);font-weight:600}
.combo-empty{padding:8px 10px;font-size:12px;color:var(--v2-muted)}
input:disabled{background:#f1f5f9;color:#94a3b8;cursor:not-allowed}
@media(max-width:860px){.v2-layout{grid-template-columns:1fr}.v2-sidebar{position:static;height:auto}.kpi{border-right:0;border-bottom:1px solid var(--v2-line)}.detail-grid{grid-template-columns:1fr}}
` + ssoAdminDarkCSS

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
	"I/A":     "Juru Muda - I/a",
	"I/B":     "Juru Muda Tingkat I - I/b",
	"I/C":     "Juru - I/c",
	"I/D":     "Juru Tingkat I - I/d",
	"II/A":    "Pengatur Muda - II/a",
	"II/B":    "Pengatur Muda Tingkat I - II/b",
	"II/C":    "Pengatur - II/c",
	"II/D":    "Pengatur Tingkat I - II/d",
	"III/A":   "Penata Muda - III/a",
	"III/B":   "Penata Muda Tingkat I - III/b",
	"III/C":   "Penata - III/c",
	"III/D":   "Penata Tingkat I - III/d",
	"IV/A":    "Pembina - IV/a",
	"IV/B":    "Pembina Tingkat I - IV/b",
	"IV/C":    "Pembina Utama Muda - IV/c",
	"IV/D":    "Pembina Utama Madya - IV/d",
	"IV/E":    "Pembina Utama - IV/e",
	"NON-ASN": "Non-ASN / Kontrak",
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
	"initials": func(name string) string {
		parts := strings.Fields(strings.TrimSpace(name))
		if len(parts) == 0 {
			return "U"
		}
		if len(parts) == 1 {
			r := []rune(parts[0])
			if len(r) >= 2 {
				return strings.ToUpper(string(r[:2]))
			}
			return strings.ToUpper(string(r))
		}
		r1 := []rune(parts[0])
		r2 := []rune(parts[1])
		return strings.ToUpper(string(r1[:1]) + string(r2[:1]))
	},
	"membershipsJSON": func(mems []repository.SSOAdminUserMembership) string {
		type item struct {
			Name         string `json:"n"`
			Role         string `json:"r"`
			AccessPolicy string `json:"p"`
			Status       string `json:"s"`
		}
		out := make([]item, 0, len(mems))
		for _, m := range mems {
			out = append(out, item{
				Name:         m.ApplicationName,
				Role:         m.Role,
				AccessPolicy: m.AccessPolicy,
				Status:       m.Status,
			})
		}
		b, err := json.Marshal(out)
		if err != nil {
			return "[]"
		}
		return string(b)
	},
}).Parse(`<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Admin Pusat SSO - BP3KP Sumatera II</title>` + accountPortalFavicon + `<style>` + ssoAdminStyles + `</style><script nonce="{{.Nonce}}">` + themeInitJS + `</script></head><body>
<div class="v2-layout">
  <aside class="v2-sidebar" aria-label="Menu Admin SSO">
    <a class="v2-brand" href="/admin/sso?tab=dashboard">
      <img src="` + accountPortalLogoDataURI + `" alt="BP3KP Sumatera II" style="width:36px;height:36px;border-radius:9px;object-fit:contain;background:var(--v2-bg);border:1px solid var(--v2-line);padding:3px;flex-shrink:0">
      <div>
        <div class="v2-brand-name">SSO Balai</div>
        <div class="v2-brand-sub">BP3KP Sumatera II</div>
      </div>
    </a>

    <div class="v2-nav-group">
      <div>
        <div class="v2-nav-label">Console</div>
        <nav class="v2-nav">
          <a class="v2-nav-item {{if eq .Tab "dashboard"}}active{{end}}" href="/admin/sso?tab=dashboard">
            <span class="v2-nav-item-left">
              <svg class="v2-nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>
              <span>Dashboard</span>
            </span>
          </a>
          <a class="v2-nav-item {{if eq .Tab "apps"}}active{{end}}" href="/admin/sso?tab=apps">
            <span class="v2-nav-item-left">
              <svg class="v2-nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
              <span>Aplikasi &amp; Client</span>
            </span>
            <span class="v2-nav-badge">{{len .Apps}}</span>
          </a>
          <a class="v2-nav-item {{if eq .Tab "users"}}active{{end}}" href="/admin/sso?tab=users">
            <span class="v2-nav-item-left">
              <svg class="v2-nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
              <span>Pengguna &amp; Role</span>
            </span>
            <span class="v2-nav-badge">{{.PegawaiTotal}}</span>
          </a>
          <a class="v2-nav-item {{if eq .Tab "pegawai"}}active{{end}}" href="/admin/sso?tab=pegawai">
            <span class="v2-nav-item-left">
              <svg class="v2-nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="M15 8h2"/><path d="M15 12h2"/><path d="M7 16h10"/></svg>
              <span>Master Pegawai</span>
            </span>
            <span class="v2-nav-badge">{{.PegawaiLengkap}}/{{.PegawaiTotal}}</span>
          </a>
        </nav>
      </div>

      <div>
        <div class="v2-nav-label">Referensi</div>
        <nav class="v2-nav">
          <a class="v2-nav-item {{if eq .Tab "docs"}}active{{end}}" href="/admin/sso?tab=docs">
            <span class="v2-nav-item-left">
              <svg class="v2-nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/></svg>
              <span>Documentation</span>
            </span>
          </a>
        </nav>
      </div>
    </div>

    <div class="v2-sidebar-footer">
      <div class="v2-admin-box">
        <div class="v2-admin-avatar" aria-hidden="true">A</div>
        <div style="min-width:0">
          <div style="color:var(--v2-ink);font-size:12.5px;font-weight:600;line-height:1.2;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">{{.AdminName}}</div>
          <div style="color:var(--v2-muted);font-size:11px">Superadmin SSO</div>
        </div>
      </div>
      <div class="v2-footer-actions">
        <a class="v2-back-btn" href="/">&larr; Portal</a>
        <a class="v2-back-btn" href="/logout?portal=1&immediate=1" style="color:var(--v2-danger)">Keluar</a>
      </div>
    </div>
  </aside>

  <div class="v2-content-wrap">
    <header class="v2-topbar">
      <div class="v2-crumb">Admin Pusat SSO / <strong>{{if eq .Tab "dashboard"}}Dashboard{{else if eq .Tab "apps"}}Aplikasi &amp; Client SSO{{else if eq .Tab "pegawai"}}Master Data Pegawai{{else if eq .Tab "docs"}}Documentation{{else}}Pengguna &amp; Role Admin{{end}}</strong></div>
      <div style="display:flex;align-items:center;gap:8px"><span class="v2-env-pill"><span class="v2-dot"></span>BP3KP Sumatera II</span>` + themeToggleButton + `</div>
    </header>

    <main class="v2-main">
      <div class="page-head">
        <div>
          {{if eq .Tab "dashboard"}}
          <h1>Dashboard Ringkasan SSO</h1>
          <p class="lead">Pantauan cepat ekosistem aplikasi, akun pengguna, dan kelengkapan data pegawai BP3KP Sumatera II.</p>
          {{else if eq .Tab "apps"}}
          <h1>Aplikasi &amp; Client SSO</h1>
          <p class="lead">Kelola daftar website terhubung dan konfigurasi OAuth/SSO tanpa restart server.</p>
          {{else if eq .Tab "pegawai"}}
          <h1>Master Data Pegawai</h1>
          <p class="lead">Kelola biodata kepegawaian terpusat (Nama Lengkap, NIP, NIK, Jabatan, Golongan, No. HP, Gelar, Alamat).</p>
          {{else if eq .Tab "docs"}}
          <h1>Documentation</h1>
          <p class="lead">Panduan lengkap integrasi SSO &amp; Universal App Launcher — siap di-download sebagai <code>.md</code> untuk AI Assistant atau developer.</p>
          {{else}}
          <h1>Pengguna &amp; Role Admin</h1>
          <p class="lead">Semua pengguna otomatis mendapat role User; atur role Admin per aplikasi di sini.</p>
          {{end}}
        </div>
        {{if eq .Tab "dashboard"}}
        <div class="tab-actions">
          <a href="/admin/sso?tab=pegawai" class="button secondary">Lihat Pegawai</a>
          <a href="/admin/sso?tab=apps" class="button">+ Kelola Aplikasi</a>
        </div>
        {{else if eq .Tab "apps"}}
        <div class="tab-actions">
          <button type="button" id="open-app-modal-btn" class="button">+ Tambah Aplikasi</button>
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

{{if eq .Tab "dashboard"}}
<div class="kpi-strip">
  <div class="kpi"><div class="kpi-label">Aplikasi Terhubung</div><div class="kpi-val">{{.AppsTotal}}</div><div class="kpi-sub">{{.AppsActive}} Aktif · {{.AppsPrivate}} Private</div></div>
  <div class="kpi"><div class="kpi-label">Pengguna Aktif</div><div class="kpi-val">{{.PegawaiTotal}}</div><div class="kpi-sub">{{.SSOAdminCount}} Superadmin SSO</div></div>
  <div class="kpi"><div class="kpi-label">Pegawai Lengkap</div><div class="kpi-val ok">{{.PegawaiLengkap}}</div><div class="kpi-sub">{{.PegawaiPercent}}% dari {{.PegawaiTotal}} pegawai</div></div>
  <div class="kpi"><div class="kpi-label">Perlu Dilengkapi</div><div class="kpi-val warn">{{.PegawaiBelumLengkap}}</div><div class="kpi-sub">NIP/NIK atau Golongan kosong</div></div>
</div>

<div class="dash-grid">
  <div class="dash-card">
    <div style="display:flex;justify-content:space-between;align-items:center">
      <strong style="font-size:14px">Progres Kelengkapan Data Pegawai</strong>
      <span class="tag ok">{{.PegawaiPercent}}% Lengkap</span>
    </div>
    <div class="bar-track"><div class="bar-fill" style="width:{{.PegawaiPercent}}%"></div></div>
    <div class="dash-list">
      <div class="dash-row"><span>Data Sudah Lengkap</span><strong>{{.PegawaiLengkap}} pegawai</strong></div>
      <div class="dash-row"><span>Perlu Dilengkapi (NIP/NIK / Golongan)</span><strong style="color:var(--v2-warn)">{{.PegawaiBelumLengkap}} pegawai</strong></div>
      <div class="dash-row"><span>Total Pegawai Terdaftar</span><strong>{{.PegawaiTotal}} pegawai</strong></div>
    </div>
  </div>

  <div class="dash-card">
    <div style="display:flex;justify-content:space-between;align-items:center">
      <strong style="font-size:14px">Status Aplikasi Terhubung</strong>
      <a href="/admin/sso?tab=apps" class="button secondary sm">Lihat Semua &rarr;</a>
    </div>
    <div class="dash-list">
      {{range $idx, $app := .Apps}}{{if lt $idx 5}}
      <div class="dash-row">
        <div><strong>{{$app.Name}}</strong> <span class="muted" style="font-size:12px">· {{if $app.Port}}FE :{{$app.Port}}{{else}}{{$app.Code}}{{end}}</span></div>
        <div style="display:flex;gap:5px">
          {{if eq $app.AccessPolicy "RESTRICTED"}}<span class="tag warn">Private</span>{{else}}<span class="tag ok">Publik</span>{{end}}
          {{if $app.IsActive}}<span class="tag ok">Aktif</span>{{else}}<span class="tag danger">Nonaktif</span>{{end}}
        </div>
      </div>
      {{end}}{{end}}
      {{if not .Apps}}<div class="muted" style="font-size:12.5px">Belum ada aplikasi terdaftar.</div>{{end}}
    </div>
  </div>
</div>

<section class="panel-box">
  <div class="toolbar">
    <strong style="font-size:14px">Ringkasan Data Pegawai Belum Lengkap</strong>
    <a href="/admin/sso?tab=pegawai" class="button secondary sm">Lihat Selengkapnya &rarr;</a>
  </div>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Pegawai</th><th>NIP / NIK</th><th>Golongan</th><th>Status</th><th style="text-align:right">Aksi</th></tr></thead>
      <tbody>
        {{range .IncompletePreview}}
        <tr>
          <td><strong>{{.FullName}}</strong><div class="muted" style="font-size:12px">{{.Email}}</div></td>
          <td>{{if .NIP}}{{.NIP}}{{else if .NIK}}{{.NIK}}{{else}}<span class="muted">Kosong</span>{{end}}</td>
          <td>{{if .Golongan}}{{normalizeGolongan .Golongan}}{{else}}<span class="muted">Kosong</span>{{end}}</td>
          <td><span class="tag warn">Belum Lengkap</span></td>
          <td style="text-align:right"><a href="/admin/sso?tab=pegawai" class="button secondary sm">Lengkapi</a></td>
        </tr>
        {{end}}
        {{if eq (len .IncompletePreview) 0}}
        <tr><td colspan="5" class="muted" style="text-align:center;padding:18px">Semua data pegawai sudah lengkap.</td></tr>
        {{end}}
      </tbody>
    </table>
  </div>
</section>
{{else if eq .Tab "apps"}}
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

<div class="kpi-strip">
  <div class="kpi"><div class="kpi-label">Terdaftar</div><div class="kpi-val">{{.AppsTotal}}</div><div class="kpi-sub">Total client SSO</div></div>
  <div class="kpi"><div class="kpi-label">Aktif</div><div class="kpi-val ok">{{.AppsActive}}</div><div class="kpi-sub">Siap di portal</div></div>
  <div class="kpi"><div class="kpi-label">Nonaktif</div><div class="kpi-val danger">{{.AppsInactive}}</div><div class="kpi-sub">Sedang dimatikan</div></div>
  <div class="kpi"><div class="kpi-label">Private Mode</div><div class="kpi-val warn">{{.AppsPrivate}}</div><div class="kpi-sub">Invite only</div></div>
</div>

<div class="apps-grid">
  {{range .Apps}}
  <div class="app-card">
    <div class="app-top">
      <div class="app-id">
        <img class="app-logo" src="{{safeLogoSrc .LogoURL}}" alt="">
        <div style="min-width:0">
          <strong style="font-size:14.5px;display:block">{{.Name}}</strong>
          <div class="muted" style="font-size:12px;word-break:break-all">{{if .LaunchURL}}{{.LaunchURL}}{{else}}{{.Code}}{{end}}</div>
        </div>
      </div>
      {{if .IsActive}}<span class="tag ok">Aktif</span>{{else}}<span class="tag danger">Nonaktif</span>{{end}}
    </div>
    <div class="app-meta">
      {{if .Port}}<span class="tag">FE: {{.Port}}</span>{{end}}
      {{if .BackendPort}}<span class="tag">BE: {{.BackendPort}}</span>{{end}}
      {{if eq .AccessPolicy "RESTRICTED"}}<span class="tag warn">Private</span>{{else}}<span class="tag ok">Publik</span>{{end}}
    </div>
    <div class="app-foot">
      <span class="code-chip">{{.ClientID}}</span>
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
        <form method="post" action="/admin/sso/apps/delete" class="inline-form" data-confirm="Aplikasi {{.Name}} ({{.Code}}) akan dihapus dari daftar SSO. Lanjutkan?" data-confirm-title="Hapus Aplikasi SSO" data-confirm-cta="Ya, Hapus">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <input type="hidden" name="code" value="{{.Code}}">
          <button class="button btn-danger sm" type="submit">Hapus</button>
        </form>
      </div>
    </div>
  </div>
  {{end}}
</div>
{{else if eq .Tab "pegawai"}}
<div class="kpi-strip">
  <div class="kpi"><div class="kpi-label">Total Pegawai</div><div class="kpi-val">{{.PegawaiTotal}}</div><div class="kpi-sub">Sesuai filter aktif</div></div>
  <div class="kpi"><div class="kpi-label">Data Lengkap</div><div class="kpi-val ok">{{.PegawaiLengkap}}</div><div class="kpi-sub">Nama, NIP/NIK &amp; Golongan terisi</div></div>
  <div class="kpi"><div class="kpi-label">Belum Lengkap</div><div class="kpi-val warn">{{.PegawaiBelumLengkap}}</div><div class="kpi-sub">Perlu dilengkapi pegawai / admin</div></div>
</div>
<section class="panel-box">
  <div class="toolbar">
    <form method="get" action="/admin/sso" class="search-bar" id="pegawai-search-form">
      <input type="hidden" name="tab" value="pegawai">
      <input type="hidden" id="pegawai-status-filter" value="all">
      <input id="pegawai-live-search" name="q" value="{{.Search}}" placeholder="Cari realtime: nama, NIP, NIK, jabatan, golongan..." autocomplete="off">
      <button type="button" id="pegawai-reset-btn" class="button secondary sm" hidden>Reset</button>
    </form>
    <div class="seg" id="pegawai-seg">
      <button type="button" class="active" data-pfilter="all">Semua ({{.PegawaiTotal}})</button>
      <button type="button" data-pfilter="complete">Lengkap ({{.PegawaiLengkap}})</button>
      <button type="button" data-pfilter="incomplete">Belum Lengkap ({{.PegawaiBelumLengkap}})</button>
    </div>
  </div>
  <div class="dir-list" id="pegawai-list">
    <div class="dir-head pegawai-grid">
      <div>Pegawai</div>
      <div>Identitas &amp; Jabatan</div>
      <div>Status</div>
      <div style="text-align:right">Aksi</div>
    </div>
    {{range .Users}}
    {{$uid := .ID}}
    {{$isComplete := and .FullName .Golongan (or .NIP .NIK)}}
    <div class="dir-row pegawai-grid" data-pegawai-row data-status="{{if $isComplete}}complete{{else}}incomplete{{end}}" data-search-text="{{.GelarDepan}} {{.FullName}} {{.GelarBelakang}} {{.Email}} {{.NIP}} {{.NIK}} {{.Jabatan}} {{normalizeGolongan .Golongan}} {{.Phone}} {{.Alamat}}">
      <div class="dir-left">
        <div class="dir-avatar {{if $isComplete}}ok{{else}}warn{{end}}">{{initials .FullName}}</div>
        <div class="dir-info">
          <div class="dir-title">
            <span>{{if .GelarDepan}}{{.GelarDepan}} {{end}}{{.FullName}}{{if .GelarBelakang}}, {{.GelarBelakang}}{{end}}</span>
          </div>
          <div class="dir-sub">{{.Email}}</div>
        </div>
      </div>
      <div class="dir-mid">
        {{if .NIP}}<span class="tag">NIP: {{.NIP}}</span>{{else if .NIK}}<span class="tag">NIK: {{.NIK}}</span>{{else}}<span class="tag warn">NIP / NIK Kosong</span>{{end}}
        {{if .Jabatan}}<span class="tag">{{.Jabatan}}</span>{{end}}
        {{if .Golongan}}<span class="tag">{{normalizeGolongan .Golongan}}</span>{{else}}<span class="tag warn">Golongan Kosong</span>{{end}}
      </div>
      <div class="dir-status">
        {{if $isComplete}}<span class="tag ok">Lengkap</span>{{else}}<span class="tag warn">Belum Lengkap</span>{{end}}
      </div>
      <div class="dir-right">
        <button type="button" class="button secondary sm pegawai-detail-btn"
          data-uid="{{$uid}}"
          data-edit-modal="modal-pegawai-{{$uid}}"
          data-nama="{{if .GelarDepan}}{{.GelarDepan}} {{end}}{{.FullName}}{{if .GelarBelakang}}, {{.GelarBelakang}}{{end}}"
          data-email="{{.Email}}"
          data-nip="{{.NIP}}"
          data-nik="{{.NIK}}"
          data-jabatan="{{.Jabatan}}"
          data-golongan="{{normalizeGolongan .Golongan}}"
          data-phone="{{.Phone}}"
          data-alamat="{{.Alamat}}"
          data-status="{{if $isComplete}}Lengkap{{else}}Belum Lengkap{{end}}">Detail</button>
        <button type="button" class="button secondary sm" data-open-modal="modal-pegawai-{{$uid}}">Edit Pegawai</button>
      </div>
    </div>
    {{end}}
    <div id="pegawai-empty-row" class="dir-empty" {{if .Users}}hidden{{end}}>Tidak ada data pegawai yang cocok.</div>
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
<section class="panel-box panel-pad">
  <h2 style="margin:0 0 6px;font-size:16px">Alur Cepat Integrasi SSO &amp; App Launcher</h2>
  <p class="muted" style="margin:0 0 16px;font-size:13px">Pilih website terdaftar pada bagian <strong>Master Prompt</strong> di bawah agar <code>Client ID</code>, <code>Code</code>, dan <code>Redirect URI</code> langsung terisi otomatis, lalu salin atau download file <code>.md</code>-nya untuk AI Coding Assistant.</p>
  <div class="doc-grid">
    <div class="doc-step">
      <div class="doc-step-num">1</div>
      <h3>Daftarkan Aplikasi di SSO</h3>
      <p>Buka menu <strong>Aplikasi &amp; Client</strong>, isi <code>Code</code>, <code>Client ID</code>, <code>Launch URL</code>, <code>Redirect URIs</code>, serta logo aplikasi.</p>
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
  <div class="toolbar">
    <div>
      <strong style="font-size:15px;display:block">Master Prompt</strong>
      <span class="muted" style="font-size:12.5px">Pilih website terdaftar agar <code>Client ID</code>, <code>Code</code>, <code>Launch URL</code>, dan <code>Redirect URI</code> otomatis terpasang.</span>
    </div>
    <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px">
      <select id="docs-app-select" aria-label="Pilih Website Terdaftar" style="width:auto;margin:0;padding:6px 10px;border:1px solid var(--v2-line);border-radius:8px;font:inherit;font-size:12.5px;font-weight:600;background:var(--v2-surface);color:var(--v2-ink)">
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
  <div style="padding:16px">
    <pre id="docs-md-source" class="code-pre" data-template="{{.DocsTemplate}}">{{.DocsMarkdown}}</pre>
  </div>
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
  <div class="toolbar">
    <strong style="font-size:14px">Daftar Pengguna (<span id="visible-user-count">{{len .Users}}</span>)</strong>
    <form id="user-filter-form" method="get" action="/admin/sso" class="search-bar">
    <input type="hidden" name="tab" value="users">
    <input id="live-search-input" name="q" value="{{.Search}}" placeholder="Cari nama, email, atau jabatan pegawai..." autocomplete="off">
    <select id="user-filter-select" name="filter" aria-label="Filter Status User">
      <option value="active" {{if eq .Filter "active"}}selected{{end}}>User Aktif</option>
      <option value="deleted" {{if eq .Filter "deleted"}}selected{{end}}>User Terhapus</option>
      <option value="all" {{if eq .Filter "all"}}selected{{end}}>Semua User</option>
    </select>
    <button type="button" id="toggle-select-btn" class="button secondary sm">Pilih</button>
    </form>
  </div>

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

  <div class="dir-list" id="users-tbody">
    <div class="dir-head">
      <div style="display:flex;align-items:center;gap:12px">
        <span class="select-col" style="width:auto"><input type="checkbox" id="select-all-cb" title="Pilih Semua" aria-label="Pilih Semua"></span>
        <span>Pengguna</span>
      </div>
      <span>Aksi</span>
    </div>
    {{range .Users}}
    {{$uid := .ID}}
    <div class="dir-row user-row" data-search="{{.FullName}} {{.Email}} {{.Jabatan}} {{.Phone}}">
      <div class="dir-left">
        <span class="select-col" style="width:auto">
          {{if not .IsDeleted}}
          <input type="checkbox" class="user-cb" form="bulk-form" name="user_ids" value="{{$uid}}" aria-label="Pilih {{.FullName}}">
          {{end}}
        </span>
        <div class="dir-avatar">{{initials .FullName}}</div>
        <div class="dir-info">
          <div class="dir-title">
            <span>{{.FullName}}</span>
            {{if .IsSSOAdmin}}<span class="tag ok">SSO Admin</span>{{end}}
            {{if .IsDeleted}}<span class="tag danger">Terhapus</span>{{end}}
          </div>
          <div class="dir-sub">{{.Email}}{{if .Jabatan}} · {{.Jabatan}}{{end}}{{if .Phone}} · {{.Phone}}{{end}}</div>
        </div>
      </div>
      <div class="dir-right">
        {{if .IsDeleted}}
        <form method="post" action="/admin/sso/users/restore" class="inline-form">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <input type="hidden" name="app_user_id" value="{{$uid}}">
          <input type="hidden" name="q" value="{{$.Search}}">
          <button class="button secondary sm" type="submit">Pulihkan</button>
        </form>
        {{else}}
        <form method="post" action="/admin/sso/users/superadmin" class="inline-form">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <input type="hidden" name="app_user_id" value="{{$uid}}">
          <input type="hidden" name="q" value="{{$.Search}}">
          {{if .IsSSOAdmin}}
            <input type="hidden" name="is_sso_admin" value="false">
            <button class="button secondary sm" type="submit">Cabut Admin</button>
          {{else}}
            <input type="hidden" name="is_sso_admin" value="true">
            <button class="button secondary sm" type="submit">Jadikan Admin</button>
          {{end}}
        </form>
        {{$isComplete := and .FullName .Golongan (or .NIP .NIK)}}
        <button type="button" class="button secondary sm pegawai-detail-btn"
          data-uid="{{$uid}}"
          data-edit-modal="modal-edit-{{$uid}}"
          data-sso-admin="{{.IsSSOAdmin}}"
          data-roles="{{membershipsJSON .Memberships}}"
          data-nama="{{if .GelarDepan}}{{.GelarDepan}} {{end}}{{.FullName}}{{if .GelarBelakang}}, {{.GelarBelakang}}{{end}}"
          data-email="{{.Email}}"
          data-nip="{{.NIP}}"
          data-nik="{{.NIK}}"
          data-jabatan="{{.Jabatan}}"
          data-golongan="{{normalizeGolongan .Golongan}}"
          data-phone="{{.Phone}}"
          data-alamat="{{.Alamat}}"
          data-status="{{if $isComplete}}Lengkap{{else}}Belum Lengkap{{end}}">Detail</button>
        <button type="button" class="button secondary sm" data-open-modal="modal-edit-{{$uid}}">Edit</button>
        <form method="post" action="/admin/sso/users/delete" class="inline-form" data-confirm="Pengguna {{.FullName}} ({{.Email}}) akan dihapus. Lanjutkan?" data-confirm-title="Hapus Pengguna" data-confirm-cta="Ya, Hapus">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <input type="hidden" name="app_user_id" value="{{$uid}}">
          <input type="hidden" name="q" value="{{$.Search}}">
          <button class="button btn-danger sm" type="submit">Hapus</button>
        </form>
        {{end}}
      </div>
    </div>
    {{end}}
    <div id="no-search-results" class="dir-empty" hidden>Tidak ada pengguna yang cocok.</div>
  </div>
  {{range .Users}}
  {{if not .IsDeleted}}
  {{$uid := .ID}}
  <dialog id="modal-edit-{{$uid}}" class="sso-modal sso-modal-lg" aria-labelledby="modal-edit-title-{{$uid}}">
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
          <button class="button sm" type="submit">Simpan Profil</button>
        </div>
      </form>

      <div class="role-tap-section">
        <div class="role-tap-head">
          <div>
            <strong style="font-size:13.5px;display:block">Atur Role &amp; Akses Aplikasi</strong>
            <span class="muted" style="font-size:12px">Tap langsung untuk mengundang, join, atau ubah role — tersimpan otomatis.</span>
          </div>
          <span class="role-toast" data-role-toast="{{$uid}}">Tersimpan</span>
        </div>
        <div class="role-tap-grid" data-csrf="{{$.CSRF}}" data-uid="{{$uid}}">
          {{range .Memberships}}
          {{$isPrivate := eq .AccessPolicy "RESTRICTED"}}
          {{$notInvited := and $isPrivate (ne .Status "approved")}}
          <div class="role-tap-card" data-app-id="{{.ApplicationID}}" data-app-name="{{.ApplicationName}}" data-policy="{{.AccessPolicy}}">
            <div style="min-width:0">
              <div style="font-size:13px;font-weight:600;color:var(--v2-ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">{{.ApplicationName}}</div>
              <div style="font-size:11px;color:var(--v2-muted)">{{if $isPrivate}}Private · Invite Only{{else}}Publik{{end}}</div>
            </div>
            <div class="role-tap-seg" role="group" aria-label="Role {{.ApplicationName}}">
              {{if $isPrivate}}
              <button type="button" class="role-tap-btn {{if $notInvited}}active-off{{end}}" data-role="user" data-status="disabled">Off</button>
              <button type="button" class="role-tap-btn {{if and (not $notInvited) (ne .Role "admin")}}active-user{{end}}" data-role="user" data-status="approved">Join</button>
              <button type="button" class="role-tap-btn {{if and (not $notInvited) (eq .Role "admin")}}active-admin{{end}}" data-role="admin" data-status="approved">Admin</button>
              {{else}}
              <button type="button" class="role-tap-btn {{if ne .Role "admin"}}active-user{{end}}" data-role="user" data-status="approved">User</button>
              <button type="button" class="role-tap-btn {{if eq .Role "admin"}}active-admin{{end}}" data-role="admin" data-status="approved">Admin</button>
              {{end}}
            </div>
          </div>
          {{end}}
        </div>
      </div>

      <div style="margin-top:16px;padding:12px 14px;border:1px dashed var(--v2-danger);border-radius:10px;background:var(--v2-danger-bg);display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px">
        <span style="font-size:12.5px;color:var(--v2-danger)">Reset password pengguna ke default <code>balaisumut</code>.</span>
        <form method="post" action="/admin/sso/users/reset-password" class="inline-form" data-confirm="Password untuk akun {{.Email}} akan direset menjadi balaisumut. Lanjutkan?" data-confirm-title="Reset Password Pengguna" data-confirm-cta="Ya, Reset Password">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <input type="hidden" name="app_user_id" value="{{$uid}}">
          <input type="hidden" name="q" value="{{$.Search}}">
          <input type="hidden" name="filter" value="{{$.Filter}}">
          <button class="button btn-danger sm" type="submit">Reset PW</button>
        </form>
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
    var rows = Array.prototype.slice.call(sec.querySelectorAll('.user-row'));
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
<dialog id="modal-detail-pegawai" class="sso-modal" aria-labelledby="dt-nama">
  <div class="modal-head">
    <div>
      <h3 id="dt-nama">Detail Pegawai</h3>
      <div id="dt-email" class="muted" style="font-size:12px"></div>
    </div>
    <div style="display:flex;align-items:center;gap:8px">
      <span id="dt-status" class="tag ok">Lengkap</span>
      <button type="button" class="modal-close" data-close-modal="modal-detail-pegawai" aria-label="Tutup">&times;</button>
    </div>
  </div>
  <div class="modal-body">
    <div class="detail-grid">
      <div><div class="detail-lbl">NIP</div><div id="dt-nip" class="detail-val">-</div></div>
      <div><div class="detail-lbl">NIK</div><div id="dt-nik" class="detail-val">-</div></div>
      <div><div class="detail-lbl">Jabatan</div><div id="dt-jabatan" class="detail-val">-</div></div>
      <div><div class="detail-lbl">Golongan</div><div id="dt-golongan" class="detail-val">-</div></div>
      <div><div class="detail-lbl">No. HP</div><div id="dt-hp" class="detail-val">-</div></div>
      <div><div class="detail-lbl">Alamat</div><div id="dt-alamat" class="detail-val">-</div></div>
    </div>
    <div id="dt-roles-wrap" style="margin-top:16px;padding-top:14px;border-top:1px solid var(--v2-line);display:none">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px">
        <div class="detail-lbl">Role &amp; Akses Aplikasi</div>
        <span id="dt-sso-role" class="tag">User</span>
      </div>
      <div id="dt-roles-list" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(175px,1fr));gap:8px"></div>
    </div>
    <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:18px;padding-top:14px;border-top:1px solid var(--v2-line)">
      <button type="button" class="button secondary sm" data-close-modal="modal-detail-pegawai">Tutup</button>
      <button type="button" id="dt-edit-btn" class="button sm">Edit Pegawai</button>
    </div>
  </div>
</dialog>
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
    var pSeg = document.getElementById('pegawai-seg');
    if(pSeg){
      Array.prototype.slice.call(pSeg.querySelectorAll('button[data-pfilter]')).forEach(function(b){
        b.addEventListener('click', function(){
          Array.prototype.slice.call(pSeg.querySelectorAll('button[data-pfilter]')).forEach(function(x){ x.classList.remove('active'); });
          b.classList.add('active');
          pStatus.value = b.getAttribute('data-pfilter') || 'all';
          applyPegawaiFilter();
        });
      });
    }
    if(pReset){
      pReset.addEventListener('click', function(){
        pSearch.value = '';
        pStatus.value = 'all';
        if(pSeg){
          Array.prototype.slice.call(pSeg.querySelectorAll('button[data-pfilter]')).forEach(function(x){
            x.classList.toggle('active', x.getAttribute('data-pfilter') === 'all');
          });
        }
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
  (function(){
    var dlg = document.getElementById('modal-detail-pegawai');
    if(!dlg) return;
    var activeEditModal = '';
    Array.prototype.slice.call(document.querySelectorAll('.pegawai-detail-btn')).forEach(function(btn){
      btn.addEventListener('click', function(){
        activeEditModal = btn.getAttribute('data-edit-modal') || ('modal-pegawai-' + (btn.getAttribute('data-uid') || ''));
        document.getElementById('dt-nama').textContent = btn.getAttribute('data-nama') || '-';
        document.getElementById('dt-email').textContent = btn.getAttribute('data-email') || '-';
        document.getElementById('dt-nip').textContent = btn.getAttribute('data-nip') || '-';
        document.getElementById('dt-nik').textContent = btn.getAttribute('data-nik') || '-';
        document.getElementById('dt-jabatan').textContent = btn.getAttribute('data-jabatan') || '-';
        document.getElementById('dt-golongan').textContent = btn.getAttribute('data-golongan') || '-';
        document.getElementById('dt-hp').textContent = btn.getAttribute('data-phone') || '-';
        document.getElementById('dt-alamat').textContent = btn.getAttribute('data-alamat') || '-';
        var st = document.getElementById('dt-status');
        var statusTxt = btn.getAttribute('data-status') || '-';
        st.textContent = statusTxt;
        st.className = 'tag ' + (statusTxt === 'Lengkap' ? 'ok' : 'warn');
        var rolesWrap = document.getElementById('dt-roles-wrap');
        var rolesList = document.getElementById('dt-roles-list');
        var ssoRole = document.getElementById('dt-sso-role');
        var rawRoles = btn.getAttribute('data-roles');
        if(rolesWrap && rolesList){
          if(rawRoles){
            var items = [];
            try { items = JSON.parse(rawRoles); } catch(err) { items = []; }
            if(ssoRole){
              var isSsoAdmin = btn.getAttribute('data-sso-admin') === 'true';
              ssoRole.textContent = isSsoAdmin ? 'Superadmin SSO' : 'User SSO';
              ssoRole.className = 'tag ' + (isSsoAdmin ? 'ok' : '');
            }
            var html = '';
            for(var i = 0; i < items.length; i++){
              var it = items[i];
              var isRestricted = it.p === 'RESTRICTED';
              var notInvited = isRestricted && it.s !== 'approved';
              var badgeCls = notInvited ? 'tag danger' : (it.r === 'admin' ? 'tag info' : 'tag');
              var badgeTxt = notInvited ? 'Belum Diundang' : (it.r === 'admin' ? 'Admin' : 'User');
              html += '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;border:1px solid var(--v2-line);border-radius:8px;background:var(--v2-bg)">'
                + '<div style="min-width:0"><div style="font-size:12.5px;font-weight:600;color:var(--v2-ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">' + escHtml(it.n || '-') + '</div>'
                + (isRestricted ? '<div style="font-size:10.5px;color:var(--v2-muted)">Private</div>' : '')
                + '</div><span class="' + badgeCls + '">' + badgeTxt + '</span></div>';
            }
            rolesList.innerHTML = html || '<div class="muted" style="font-size:12px">Belum ada aplikasi terdaftar.</div>';
            rolesWrap.style.display = 'block';
          } else {
            rolesWrap.style.display = 'none';
            rolesList.innerHTML = '';
          }
        }
        if(dlg.showModal) dlg.showModal();
      });
    });
    var editBtn = document.getElementById('dt-edit-btn');
    if(editBtn){
      editBtn.addEventListener('click', function(){
        if(dlg.close) dlg.close();
        if(activeEditModal){
          var target = document.getElementById(activeEditModal);
          if(target && target.showModal) target.showModal();
        }
      });
    }
  })();
  (function(){
    var toastTimer = {};
    function showToast(uid, msg, isErr){
      var el = document.querySelector('[data-role-toast="' + uid + '"]');
      if(!el) return;
      el.textContent = msg;
      el.className = 'role-toast show' + (isErr ? ' err' : '');
      clearTimeout(toastTimer[uid]);
      toastTimer[uid] = setTimeout(function(){ el.classList.remove('show'); }, 2200);
    }
    Array.prototype.slice.call(document.querySelectorAll('.role-tap-btn')).forEach(function(btn){
      btn.addEventListener('click', function(){
        var card = btn.closest('.role-tap-card');
        var grid = btn.closest('.role-tap-grid');
        if(!card || !grid) return;
        var uid = grid.getAttribute('data-uid') || '';
        var csrf = grid.getAttribute('data-csrf') || '';
        var appId = card.getAttribute('data-app-id') || '';
        var appName = card.getAttribute('data-app-name') || '';
        var role = btn.getAttribute('data-role') || 'user';
        var status = btn.getAttribute('data-status') || 'approved';
        card.classList.add('is-saving');
        var body = new URLSearchParams();
        body.set('csrf', csrf);
        body.set('app_user_id', uid);
        body.set('application_id', appId);
        body.set('role', role);
        body.set('status', status);
        fetch('/admin/sso/memberships', {
          method: 'POST',
          headers: { 'X-Requested-With': 'fetch', 'Accept': 'application/json', 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
          body: body.toString(),
          credentials: 'same-origin'
        }).then(function(res){
          return res.json().catch(function(){ return { ok: res.ok }; }).then(function(data){
            card.classList.remove('is-saving');
            if(!res.ok || !data.ok){
              showToast(uid, (data && data.error) || 'Gagal menyimpan', true);
              return;
            }
            Array.prototype.slice.call(card.querySelectorAll('.role-tap-btn')).forEach(function(b){
              b.classList.remove('active-off', 'active-user', 'active-admin');
            });
            if(status !== 'approved'){
              btn.classList.add('active-off');
            } else if(role === 'admin'){
              btn.classList.add('active-admin');
            } else {
              btn.classList.add('active-user');
            }
            var detailBtn = document.querySelector('.pegawai-detail-btn[data-uid="' + uid + '"][data-roles]');
            if(detailBtn){
              try {
                var arr = JSON.parse(detailBtn.getAttribute('data-roles') || '[]');
                for(var i = 0; i < arr.length; i++){
                  if(arr[i].n === appName){
                    arr[i].r = role;
                    arr[i].s = status;
                  }
                }
                detailBtn.setAttribute('data-roles', JSON.stringify(arr));
              } catch(e){}
            }
            showToast(uid, 'Tersimpan · ' + appName, false);
          });
        }).catch(function(){
          card.classList.remove('is-saving');
          showToast(uid, 'Koneksi gagal', true);
        });
      });
    });
  })();
})();
</script>
    </main>
  </div>
</div>
</body></html>`))
