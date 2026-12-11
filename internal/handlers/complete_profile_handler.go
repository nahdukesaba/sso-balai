package handlers

import (
	"crypto/subtle"
	"html/template"
	"net/url"
	"strings"

	"github.com/gofiber/fiber/v2"

	"github.com/nahdukesaba/sso-balai/internal/models"
	"github.com/nahdukesaba/sso-balai/internal/services"
)

const (
	completeProfileCSRFCookie = "balai_profile_csrf"
	editProfileCSRFCookie     = "balai_edit_profile_csrf"
)

func (h *BrowserSSOHandler) resolveSafeReturnTo(c *fiber.Ctx, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || h == nil || h.adminRepo == nil {
		return ""
	}
	parsed, err := url.ParseRequestURI(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	targetOrigin := strings.ToLower(parsed.Scheme + "://" + parsed.Host)

	apps, err := h.adminRepo.ListApplications(c.UserContext())
	if err != nil {
		return ""
	}
	for _, app := range apps {
		if !app.IsActive {
			continue
		}
		if matchesOrigin(app.LaunchURL, targetOrigin) {
			return parsed.String()
		}
		for _, u := range app.RedirectURIs {
			if matchesOrigin(u, targetOrigin) {
				return parsed.String()
			}
		}
		for _, u := range app.PostLogoutRedirectURIs {
			if matchesOrigin(u, targetOrigin) {
				return parsed.String()
			}
		}
	}
	return ""
}

func matchesOrigin(candidate string, targetOrigin string) bool {
	p, err := url.ParseRequestURI(strings.TrimSpace(candidate))
	if err != nil || p.Host == "" {
		return false
	}
	return strings.ToLower(p.Scheme+"://"+p.Host) == targetOrigin
}

func (h *BrowserSSOHandler) CompleteProfilePage(c *fiber.Ctx) error {
	if h == nil || h.service == nil || h.adminRepo == nil {
		return browserSSOError(c, fiber.StatusServiceUnavailable, "profile_unavailable", "Layanan kelengkapan data tidak tersedia.")
	}
	token := strings.TrimSpace(c.Cookies(browserSSOSessionCookie))
	if token == "" {
		return c.Redirect("/account/login", fiber.StatusSeeOther)
	}
	identity, err := h.service.ResolveBrowserIdentity(c.UserContext(), token)
	if err != nil || identity == nil || identity.User == nil {
		return c.Redirect("/account/login", fiber.StatusSeeOther)
	}

	csrf, err := services.RandomBrowserSSOToken(32)
	if err != nil {
		return browserSSOError(c, fiber.StatusInternalServerError, "profile_unavailable", "Gagal menyiapkan formulir.")
	}
	h.setCookie(c, completeProfileCSRFCookie, csrf, 1800, c.Context().Time())

	returnTo := h.resolveSafeReturnTo(c, c.Query("return_to"))
	return h.renderCompleteProfile(c, identity, csrf, returnTo, "", strings.TrimSpace(c.Query("msg")))
}

func (h *BrowserSSOHandler) CompleteProfileSubmit(c *fiber.Ctx) error {
	if h == nil || h.service == nil || h.adminRepo == nil {
		return browserSSOError(c, fiber.StatusServiceUnavailable, "profile_unavailable", "Layanan kelengkapan data tidak tersedia.")
	}
	token := strings.TrimSpace(c.Cookies(browserSSOSessionCookie))
	if token == "" {
		return c.Redirect("/account/login", fiber.StatusSeeOther)
	}
	identity, err := h.service.ResolveBrowserIdentity(c.UserContext(), token)
	if err != nil || identity == nil || identity.User == nil {
		return c.Redirect("/account/login", fiber.StatusSeeOther)
	}

	csrf := strings.TrimSpace(c.FormValue("csrf"))
	cookieCSRF := strings.TrimSpace(c.Cookies(completeProfileCSRFCookie))
	returnTo := h.resolveSafeReturnTo(c, c.FormValue("return_to"))

	if csrf == "" || cookieCSRF == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(cookieCSRF)) != 1 {
		newCSRF, _ := services.RandomBrowserSSOToken(32)
		if newCSRF != "" {
			h.setCookie(c, completeProfileCSRFCookie, newCSRF, 1800, c.Context().Time())
		}
		return h.renderCompleteProfile(c, identity, newCSRF, returnTo, "Sesi form kedaluwarsa, silakan coba lagi.", "")
	}

	fullName := strings.TrimSpace(c.FormValue("full_name"))
	phone := strings.TrimSpace(c.FormValue("phone"))
	jabatan := formatJabatan(c.FormValue("jabatan"))
	golongan := normalizeGolongan(c.FormValue("golongan"))
	nip := strings.TrimSpace(c.FormValue("nip"))
	nik := strings.TrimSpace(c.FormValue("nik"))
	alamat := strings.TrimSpace(c.FormValue("alamat"))
	gelarDepan := strings.TrimSpace(c.FormValue("gelar_depan"))
	gelarBelakang := strings.TrimSpace(c.FormValue("gelar_belakang"))

	if fullName == "" || golongan == "" || (nip == "" && nik == "") {
		return h.renderCompleteProfile(
			c,
			identity,
			csrf,
			returnTo,
			"Nama Lengkap, Golongan, serta minimal salah satu dari NIP atau NIK wajib diisi.",
			"",
		)
	}

	// Strictly bind update to authenticated identity.User.ID (no IDOR).
	if err := h.adminRepo.UpsertPegawaiDetail(
		c.UserContext(),
		identity.User.ID,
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
		return h.renderCompleteProfile(c, identity, csrf, returnTo, "Gagal menyimpan data pegawai: "+err.Error(), "")
	}

	if returnTo != "" {
		return c.Redirect(returnTo, fiber.StatusSeeOther)
	}
	return c.Redirect("/lengkapi-data?msg="+url.QueryEscape("Data pegawai berhasil dilengkapi dan tersimpan di SSO."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) renderCompleteProfile(
	c *fiber.Ctx,
	identity *models.Identity,
	csrf string,
	returnTo string,
	errMsg string,
	okMsg string,
) error {
	setAccountPortalPageHeaders(c)
	nonce, err := services.RandomBrowserSSOToken(16)
	if err != nil {
		nonce = csrf
		if len(nonce) > 16 {
			nonce = nonce[:16]
		}
	}
	c.Set("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	p := identity.Pegawai
	if p == nil {
		p = &models.Pegawai{
			FullName: identity.User.FullName,
			Phone:    identity.User.Phone,
		}
	}
	phoneVal := ""
	if p.Phone != nil {
		phoneVal = *p.Phone
	} else if identity.User.Phone != nil {
		phoneVal = *identity.User.Phone
	}
	fullNameVal := p.FullName
	if fullNameVal == "" {
		fullNameVal = identity.User.FullName
	}

	dbJabatan, _ := h.adminRepo.ListDistinctJabatan(c.UserContext())
	jabatanOptions := mergeJabatanOptions(dbJabatan)

	data := struct {
		Email          string
		FullName       string
		Phone          string
		Jabatan        string
		Golongan       string
		NIP            string
		NIK            string
		Alamat         string
		GelarDepan     string
		GelarBelakang  string
		JabatanOptions []string
		CSRF           string
		Nonce          string
		ReturnTo       string
		Error          string
		Message        string
		IsComplete     bool
	}{
		Email:          identity.User.Email,
		FullName:       fullNameVal,
		Phone:          phoneVal,
		Jabatan:        p.Jabatan,
		Golongan:       normalizeGolongan(p.Golongan),
		NIP:            derefStr(p.NIP),
		NIK:            derefStr(p.NIK),
		Alamat:         derefStr(p.Alamat),
		GelarDepan:     derefStr(p.GelarDepan),
		GelarBelakang:  derefStr(p.GelarBelakang),
		JabatanOptions: jabatanOptions,
		CSRF:           csrf,
		Nonce:          nonce,
		ReturnTo:       returnTo,
		Error:          errMsg,
		Message:        okMsg,
		IsComplete:     p.IsProfileComplete(),
	}

	var out strings.Builder
	if err := completeProfileTemplate.Execute(&out, data); err != nil {
		return err
	}
	return c.SendString(out.String())
}

func derefStr(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func (h *BrowserSSOHandler) EditProfilePage(c *fiber.Ctx) error {
	if h == nil || h.service == nil || h.adminRepo == nil {
		return browserSSOError(c, fiber.StatusServiceUnavailable, "profile_unavailable", "Layanan profil tidak tersedia.")
	}
	token := strings.TrimSpace(c.Cookies(browserSSOSessionCookie))
	if token == "" {
		return c.Redirect("/account/login", fiber.StatusSeeOther)
	}
	identity, err := h.service.ResolveBrowserIdentity(c.UserContext(), token)
	if err != nil || identity == nil || identity.User == nil {
		return c.Redirect("/account/login", fiber.StatusSeeOther)
	}

	csrf, err := services.RandomBrowserSSOToken(32)
	if err != nil {
		return browserSSOError(c, fiber.StatusInternalServerError, "profile_unavailable", "Gagal menyiapkan formulir.")
	}
	h.setCookie(c, editProfileCSRFCookie, csrf, 1800, c.Context().Time())

	returnTo := h.resolveSafeReturnTo(c, c.Query("return_to"))
	return h.renderEditProfile(c, identity, csrf, returnTo, "", strings.TrimSpace(c.Query("msg")))
}

func (h *BrowserSSOHandler) EditProfileSubmit(c *fiber.Ctx) error {
	if h == nil || h.service == nil || h.adminRepo == nil {
		return browserSSOError(c, fiber.StatusServiceUnavailable, "profile_unavailable", "Layanan profil tidak tersedia.")
	}
	token := strings.TrimSpace(c.Cookies(browserSSOSessionCookie))
	if token == "" {
		return c.Redirect("/account/login", fiber.StatusSeeOther)
	}
	identity, err := h.service.ResolveBrowserIdentity(c.UserContext(), token)
	if err != nil || identity == nil || identity.User == nil {
		return c.Redirect("/account/login", fiber.StatusSeeOther)
	}

	csrf := strings.TrimSpace(c.FormValue("csrf"))
	cookieCSRF := strings.TrimSpace(c.Cookies(editProfileCSRFCookie))
	returnTo := h.resolveSafeReturnTo(c, c.FormValue("return_to"))

	if csrf == "" || cookieCSRF == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(cookieCSRF)) != 1 {
		newCSRF, _ := services.RandomBrowserSSOToken(32)
		if newCSRF != "" {
			h.setCookie(c, editProfileCSRFCookie, newCSRF, 1800, c.Context().Time())
		}
		return h.renderEditProfile(c, identity, newCSRF, returnTo, "Sesi form kedaluwarsa, silakan coba lagi.", "")
	}

	newPassword := c.FormValue("new_password")
	confirmPassword := c.FormValue("confirm_password")

	if len(newPassword) < 8 {
		return h.renderEditProfile(c, identity, csrf, returnTo, "Password baru minimal 8 karakter.", "")
	}
	if newPassword != confirmPassword {
		return h.renderEditProfile(c, identity, csrf, returnTo, "Konfirmasi password baru tidak cocok.", "")
	}
	if h.adminAuth == nil || identity.User.AuthUserID == nil || strings.TrimSpace(*identity.User.AuthUserID) == "" {
		return h.renderEditProfile(c, identity, csrf, returnTo, "Layanan perubahan password tidak tersedia untuk akun ini.", "")
	}
	// Strictly bind update to authenticated identity.User.AuthUserID (no IDOR).
	if err := h.adminAuth.UpdateUser(c.UserContext(), strings.TrimSpace(*identity.User.AuthUserID), "", newPassword); err != nil {
		return h.renderEditProfile(c, identity, csrf, returnTo, "Gagal memperbarui password: "+err.Error(), "")
	}

	if returnTo != "" {
		return c.Redirect(returnTo, fiber.StatusSeeOther)
	}
	return c.Redirect("/profile?msg="+url.QueryEscape("Password akun Anda berhasil diperbarui."), fiber.StatusSeeOther)
}

func (h *BrowserSSOHandler) renderEditProfile(
	c *fiber.Ctx,
	identity *models.Identity,
	csrf string,
	returnTo string,
	errMsg string,
	okMsg string,
) error {
	setAccountPortalPageHeaders(c)
	nonce, err := services.RandomBrowserSSOToken(16)
	if err != nil {
		nonce = csrf
		if len(nonce) > 16 {
			nonce = nonce[:16]
		}
	}
	c.Set("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	p := identity.Pegawai
	if p == nil {
		p = &models.Pegawai{
			FullName: identity.User.FullName,
			Phone:    identity.User.Phone,
		}
	}
	phoneVal := ""
	if p.Phone != nil {
		phoneVal = *p.Phone
	} else if identity.User.Phone != nil {
		phoneVal = *identity.User.Phone
	}
	fullNameVal := p.FullName
	if fullNameVal == "" {
		fullNameVal = identity.User.FullName
	}

	data := struct {
		Email      string
		FullName   string
		Phone      string
		Alamat     string
		NIP        string
		NIK        string
		Jabatan    string
		Golongan   string
		IsComplete bool
		CSRF       string
		Nonce      string
		ReturnTo   string
		Error      string
		Message    string
	}{
		Email:      identity.User.Email,
		FullName:   fullNameVal,
		Phone:      phoneVal,
		Alamat:     derefStr(p.Alamat),
		NIP:        derefStr(p.NIP),
		NIK:        derefStr(p.NIK),
		Jabatan:    p.Jabatan,
		Golongan:   p.Golongan,
		IsComplete: p.IsProfileComplete(),
		CSRF:       csrf,
		Nonce:      nonce,
		ReturnTo:   returnTo,
		Error:      errMsg,
		Message:    okMsg,
	}

	var out strings.Builder
	if err := editProfileTemplate.Execute(&out, data); err != nil {
		return err
	}
	return c.SendString(out.String())
}

var editProfileTemplate = template.Must(template.New("edit-profile").Parse(`<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Ubah Password - Akun Balai</title>` + accountPortalFavicon + `<style>` + accountPortalStyles + `
.v2-card{width:min(48rem,100%);margin:0 auto;border:1px solid var(--line);border-radius:14px;background:#fff;overflow:hidden;box-shadow:0 4px 20px rgba(15,23,42,.05)}
.v2-card-head{padding:18px 22px;border-bottom:1px solid var(--line);background:#f8fafc;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px}
.v2-card-body{padding:22px;display:flex;flex-direction:column;gap:18px}
.v2-card-foot{padding:14px 22px;border-top:1px solid var(--line);background:#f8fafc;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px}
.v2-sec-title{font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);padding-bottom:8px;border-bottom:1px solid #f1f5f9}
.v2-tag{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;font-size:11.5px;font-weight:600}
.v2-tag.ok{background:#ecfdf5;color:#059669;border:1px solid #a7f3d0}
.v2-tag.warn{background:#fffbeb;color:#d97706;border:1px solid #fde68a}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:14px 16px}
.form-grid .full{grid-column:1/-1}
.form-grid label{display:block;font-size:12.5px;font-weight:600;color:#334155;margin:0 0 6px}
.form-grid input{width:100%;margin:0;padding:8.5px 12px;border:1px solid #cbd5e1;border-radius:8px;font:inherit;font-size:13px;background:#fff}
.form-grid input:focus{outline:none;border-color:#0b5d78;box-shadow:0 0 0 3px rgba(11,93,120,.12)}
.ok{padding:11px 14px;border-radius:10px;background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;font-size:13px;font-weight:600;margin:0}
.ro-box{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px 14px;padding:14px 16px;border-radius:10px;background:#f8fafc;border:1px solid var(--line);font-size:13px}
.ro-label{color:var(--muted);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.ro-val{font-weight:600;color:var(--ink);margin-top:3px;overflow-wrap:anywhere}
@media(max-width:640px){.ro-box{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style><script nonce="{{.Nonce}}">` + themeInitJS + `</script></head><body>` + accountPortalBrandHeader + `<div class="user-nav"><a class="button secondary sm" href="/">Portal Aplikasi</a>` + themeToggleButton + `<a class="button secondary sm" href="/logout?portal=1">Keluar</a></div></div></header><main><section class="v2-card"><div class="v2-card-head"><div><strong style="font-size:16px;display:block">Ubah Password Akun SSO</strong><span class="muted" style="font-size:12.5px">{{.Email}} · Single Sign-On BP3KP Sumatera II</span></div>{{if .IsComplete}}<span class="v2-tag ok">Data Lengkap</span>{{else}}<span class="v2-tag warn">Data Belum Lengkap</span>{{end}}</div><div class="v2-card-body">{{if not .IsComplete}}<div class="notice-box" style="margin:0"><strong>Data Kepegawaian Belum Lengkap</strong>NIP/NIK atau Golongan Anda belum lengkap. <a class="footer-link" href="/lengkapi-data{{if .ReturnTo}}?return_to={{.ReturnTo}}{{end}}">Lengkapi Data Pegawai &rarr;</a></div>{{end}}{{if .Message}}<p class="ok" role="status">{{.Message}}</p>{{end}}{{if .Error}}<p class="error" role="alert" style="margin:0">{{.Error}}</p>{{end}}<div class="v2-sec-title">Ringkasan Data Kepegawaian</div><div class="ro-box"><div><div class="ro-label">Email</div><div class="ro-val">{{.Email}}</div></div><div><div class="ro-label">NIP / NIK</div><div class="ro-val">{{if .NIP}}{{.NIP}}{{else if .NIK}}{{.NIK}}{{else}}-{{end}}</div></div><div><div class="ro-label">Jabatan</div><div class="ro-val">{{if .Jabatan}}{{.Jabatan}}{{else}}-{{end}}</div></div><div><div class="ro-label">Golongan</div><div class="ro-val">{{if .Golongan}}{{.Golongan}}{{else}}-{{end}}</div></div></div><div class="v2-sec-title">Keamanan Akun · Password Baru</div><form method="post" action="/profile" id="edit-profile-form" class="form-grid"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="return_to" value="{{.ReturnTo}}"><div><label for="new_password">Password Baru *</label><input id="new_password" name="new_password" type="password" minlength="8" autocomplete="new-password" placeholder="Min. 8 karakter" required></div><div><label for="confirm_password">Konfirmasi Password Baru *</label><input id="confirm_password" name="confirm_password" type="password" minlength="8" autocomplete="new-password" placeholder="Ulangi password baru" required></div></form></div><div class="v2-card-foot">{{if .ReturnTo}}<a class="button secondary" href="{{.ReturnTo}}">&larr; Kembali ke Aplikasi</a>{{else}}<a class="button secondary" href="/">&larr; Kembali ke Portal</a>{{end}}<button class="button" type="submit" form="edit-profile-form">Simpan Password</button></div></section></main></body></html>`))

var completeProfileTemplate = template.Must(template.New("complete-profile").Parse(`<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Data Pegawai - Akun Balai</title>` + accountPortalFavicon + `<style>` + accountPortalStyles + `
.v2-card{width:min(50rem,100%);margin:0 auto;border:1px solid var(--line);border-radius:14px;background:#fff;overflow:hidden;box-shadow:0 4px 20px rgba(15,23,42,.05)}
.v2-card-head{padding:18px 22px;border-bottom:1px solid var(--line);background:#f8fafc;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px}
.v2-card-body{padding:22px;display:flex;flex-direction:column;gap:18px}
.v2-card-foot{padding:14px 22px;border-top:1px solid var(--line);background:#f8fafc;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px}
.v2-info{display:flex;align-items:flex-start;gap:10px;padding:12px 14px;border-radius:10px;background:#f0f9ff;border:1px solid #bae6fd;color:#0c4a6e;font-size:13px;line-height:1.45}
.v2-tag{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;font-size:11.5px;font-weight:600}
.v2-tag.ok{background:#ecfdf5;color:#059669;border:1px solid #a7f3d0}
.v2-tag.warn{background:#fffbeb;color:#d97706;border:1px solid #fde68a}
.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px 16px}
.form-grid-3{display:grid;grid-template-columns:1fr 1.6fr 1fr;gap:14px 16px;grid-column:1/-1}
.form-grid .full{grid-column:1/-1}
.form-grid label,.form-grid-3 label{display:block;font-size:12.5px;font-weight:600;color:#334155;margin:0 0 6px}
.form-grid input,.form-grid-3 input,.form-grid textarea{width:100%;margin:0;padding:8.5px 12px;border:1px solid #cbd5e1;border-radius:8px;font:inherit;font-size:13px;background:#fff;color:var(--ink)}
.form-grid input:focus,.form-grid-3 input:focus,.form-grid textarea:focus{outline:none;border-color:#0b5d78;box-shadow:0 0 0 3px rgba(11,93,120,.12)}
input:disabled{background:#f1f5f9;color:#94a3b8;cursor:not-allowed}
.combo{position:relative}
.combo input{margin-top:0;padding-right:2.2rem}
.combo-arrow{position:absolute;right:.7rem;top:50%;transform:translateY(-50%);pointer-events:none;color:var(--muted);font-size:.75rem}
.combo-list{display:none;position:absolute;left:0;right:0;top:calc(100% + 4px);z-index:30;max-height:14rem;overflow-y:auto;background:#fff;border:1px solid #cbd5e1;border-radius:8px;box-shadow:0 12px 24px rgba(15,23,42,.12);padding:4px}
.combo-list.open{display:block}
.combo-item{display:flex;justify-content:space-between;gap:.5rem;width:100%;text-align:left;padding:7px 10px;border:0;border-radius:6px;background:transparent;font:inherit;font-size:13px;color:var(--ink);cursor:pointer}
.combo-item:hover,.combo-item.active{background:var(--accent-soft);color:var(--accent);font-weight:600}
.combo-empty{padding:8px 10px;font-size:12.5px;color:var(--muted)}
.ok{padding:11px 14px;border-radius:10px;background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;font-size:13px;font-weight:600;margin:0}
@media(max-width:640px){.form-grid,.form-grid-3{grid-template-columns:1fr}}
</style><script nonce="{{.Nonce}}">` + themeInitJS + `</script></head><body>` + accountPortalBrandHeader + `<div class="user-nav"><a class="button secondary sm" href="/">Portal Aplikasi</a>` + themeToggleButton + `<a class="button secondary sm" href="/logout?portal=1">Keluar</a></div></div></header><main><section class="v2-card"><div class="v2-card-head"><div><strong style="font-size:16px;display:block">Data Pegawai</strong><span class="muted" style="font-size:12.5px">Single Sign-On · BP3KP Sumatera II</span></div>{{if .IsComplete}}<span class="v2-tag ok">Lengkap</span>{{else}}<span class="v2-tag warn">Perlu Dilengkapi</span>{{end}}</div><div class="v2-card-body"><div class="v2-info"><div>Pastikan data kepegawaian Anda lengkap (<strong>Nama Lengkap</strong>, <strong>NIP atau NIK</strong>, dan <strong>Golongan</strong>). Kolom <em>Gelar</em>, <em>Jabatan</em>, dan <em>No. HP</em> bersifat opsional.</div></div>{{if .Message}}<p class="ok" role="status">{{.Message}}</p>{{end}}{{if .Error}}<p class="error" role="alert" style="margin:0">{{.Error}}</p>{{end}}<form method="post" action="/lengkapi-data" id="complete-profile-form" class="form-grid"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="return_to" value="{{.ReturnTo}}"><div class="form-grid-3"><div><label for="gelar_depan">Gelar Depan <span class="muted">(opsional)</span></label><input id="gelar_depan" name="gelar_depan" value="{{.GelarDepan}}" placeholder="mis. Dr., Ir."></div><div><label for="full_name">Nama Lengkap *</label><input id="full_name" name="full_name" value="{{.FullName}}" required></div><div><label for="gelar_belakang">Gelar Belakang <span class="muted">(opsional)</span></label><input id="gelar_belakang" name="gelar_belakang" value="{{.GelarBelakang}}" placeholder="mis. S.T., M.T."></div></div><div><label for="nip">NIP (isi salah satu NIP/NIK) *</label><input id="nip" name="nip" value="{{.NIP}}" placeholder="18 digit NIP"></div><div><label for="nik">NIK (isi salah satu NIP/NIK) *</label><input id="nik" name="nik" value="{{.NIK}}" placeholder="16 digit NIK"></div><div><label for="golongan_search">Golongan *</label><div class="combo" id="golongan-combo"><input type="hidden" id="golongan" name="golongan" value="{{.Golongan}}"><input id="golongan_search" type="text" autocomplete="off" placeholder="Cari golongan (mis. III/c, Penata, PPPK)..." required><span class="combo-arrow">&#9662;</span><div class="combo-list" id="golongan-list" role="listbox"></div></div></div><div><label for="jabatan_search">Jabatan <span class="muted">(opsional)</span></label><div class="combo" id="jabatan-combo"><input type="hidden" id="jabatan" name="jabatan" value="{{.Jabatan}}"><input id="jabatan_search" type="text" autocomplete="off" placeholder="Cari atau ketik jabatan..."><span class="combo-arrow">&#9662;</span><div class="combo-list" id="jabatan-list" role="listbox"></div></div></div><div><label for="phone">No. HP / WhatsApp <span class="muted">(opsional)</span></label><input id="phone" name="phone" value="{{.Phone}}" placeholder="0812..."></div><div><label for="alamat">Alamat <span class="muted">(opsional)</span></label><input id="alamat" name="alamat" value="{{.Alamat}}" placeholder="Alamat domisili"></div></form></div><div class="v2-card-foot">{{if .ReturnTo}}<a class="button secondary" href="{{.ReturnTo}}">&larr; Kembali ke Aplikasi</a>{{else}}<a class="button secondary" href="/">&larr; Kembali ke Portal</a>{{end}}<button class="button" type="submit" form="complete-profile-form">Simpan &amp; Lanjutkan</button></div></section></main><script nonce="{{.Nonce}}">
(function(){
  var nip = document.getElementById('nip');
  var nik = document.getElementById('nik');
  if (!nip || !nik) return;
  function sync(source) {
    var hasNip = nip.value.trim() !== '';
    var hasNik = nik.value.trim() !== '';
    if (source === 'nip' && hasNip) {
      nik.value = '';
      nik.disabled = true;
      nip.disabled = false;
      return;
    }
    if (source === 'nik' && hasNik) {
      nip.value = '';
      nip.disabled = true;
      nik.disabled = false;
      return;
    }
    if (hasNip && !hasNik) {
      nik.disabled = true;
      nip.disabled = false;
    } else if (hasNik && !hasNip) {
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
})();
(function(){
  var options = [
    {v:'Juru Muda - I/a', l:'Juru Muda - I/a'},
    {v:'Juru Muda Tingkat I - I/b', l:'Juru Muda Tingkat I - I/b'},
    {v:'Juru - I/c', l:'Juru - I/c'},
    {v:'Juru Tingkat I - I/d', l:'Juru Tingkat I - I/d'},
    {v:'Pengatur Muda - II/a', l:'Pengatur Muda - II/a'},
    {v:'Pengatur Muda Tingkat I - II/b', l:'Pengatur Muda Tingkat I - II/b'},
    {v:'Pengatur - II/c', l:'Pengatur - II/c'},
    {v:'Pengatur Tingkat I - II/d', l:'Pengatur Tingkat I - II/d'},
    {v:'Penata Muda - III/a', l:'Penata Muda - III/a'},
    {v:'Penata Muda Tingkat I - III/b', l:'Penata Muda Tingkat I - III/b'},
    {v:'Penata - III/c', l:'Penata - III/c'},
    {v:'Penata Tingkat I - III/d', l:'Penata Tingkat I - III/d'},
    {v:'Pembina - IV/a', l:'Pembina - IV/a'},
    {v:'Pembina Tingkat I - IV/b', l:'Pembina Tingkat I - IV/b'},
    {v:'Pembina Utama Muda - IV/c', l:'Pembina Utama Muda - IV/c'},
    {v:'Pembina Utama Madya - IV/d', l:'Pembina Utama Madya - IV/d'},
    {v:'Pembina Utama - IV/e', l:'Pembina Utama - IV/e'},
    {v:'PPPK Golongan I', l:'PPPK Golongan I'},
    {v:'PPPK Golongan II', l:'PPPK Golongan II'},
    {v:'PPPK Golongan III', l:'PPPK Golongan III'},
    {v:'PPPK Golongan IV', l:'PPPK Golongan IV'},
    {v:'PPPK Golongan V', l:'PPPK Golongan V'},
    {v:'PPPK Golongan VI', l:'PPPK Golongan VI'},
    {v:'PPPK Golongan VII', l:'PPPK Golongan VII'},
    {v:'PPPK Golongan VIII', l:'PPPK Golongan VIII'},
    {v:'PPPK Golongan IX', l:'PPPK Golongan IX'},
    {v:'PPPK Golongan X', l:'PPPK Golongan X'},
    {v:'PPPK Golongan XI', l:'PPPK Golongan XI'},
    {v:'PPPK Golongan XII', l:'PPPK Golongan XII'},
    {v:'PPPK Golongan XIII', l:'PPPK Golongan XIII'},
    {v:'PPPK Golongan XIV', l:'PPPK Golongan XIV'},
    {v:'PPPK Golongan XV', l:'PPPK Golongan XV'},
    {v:'PPPK Golongan XVI', l:'PPPK Golongan XVI'},
    {v:'PPPK Golongan XVII', l:'PPPK Golongan XVII'},
    {v:'Non-ASN / Kontrak', l:'Non-ASN / Kontrak'}
  ];
  var combo = document.getElementById('golongan-combo');
  var hidden = document.getElementById('golongan');
  var search = document.getElementById('golongan_search');
  var list = document.getElementById('golongan-list');
  if (!combo || !hidden || !search || !list) return;

  function labelFor(val) {
    for (var i = 0; i < options.length; i++) {
      if (options[i].v === val) return options[i].l;
    }
    return val;
  }

  function render(q) {
    var term = (q || '').trim().toLowerCase();
    var html = '';
    var count = 0;
    for (var i = 0; i < options.length; i++) {
      var o = options[i];
      if (term === '' || o.v.toLowerCase().indexOf(term) !== -1 || o.l.toLowerCase().indexOf(term) !== -1) {
        var cls = o.v === hidden.value ? 'combo-item active' : 'combo-item';
        html += '<button type="button" class="' + cls + '" data-val="' + o.v + '">' + o.l + '</button>';
        count++;
      }
    }
    list.innerHTML = count > 0 ? html : '<div class="combo-empty">Golongan tidak ditemukan</div>';
  }

  if (hidden.value) {
    search.value = labelFor(hidden.value);
  }
  render('');

  search.addEventListener('focus', function(){
    render('');
    list.classList.add('open');
  });
  search.addEventListener('input', function(){
    hidden.value = '';
    render(search.value);
    list.classList.add('open');
  });
  list.addEventListener('mousedown', function(e){
    var btn = e.target.closest('.combo-item');
    if (!btn) return;
    e.preventDefault();
    var val = btn.getAttribute('data-val') || '';
    hidden.value = val;
    search.value = labelFor(val);
    search.setCustomValidity('');
    list.classList.remove('open');
  });
  document.addEventListener('click', function(e){
    if (!combo.contains(e.target)) {
      list.classList.remove('open');
      search.value = hidden.value ? labelFor(hidden.value) : '';
    }
  });
  var form = combo.closest('form');
  if (form) {
    form.addEventListener('submit', function(e){
      if (!hidden.value.trim()) {
        e.preventDefault();
        search.setCustomValidity('Pilih golongan dari daftar yang tersedia.');
        search.reportValidity();
        list.classList.add('open');
      } else {
        search.setCustomValidity('');
      }
    });
  }
})();
(function(){
  var jabatanOptions = {{.JabatanOptions}};
  var lowerWords = {dan:1, atau:1, di:1, ke:1, dari:1, pada:1, untuk:1, yang:1};
  var upperWords = {apbn:1, apbd:1, sdm:1, ppk:1, ppspm:1, asn:1, pns:1, pppk:1, pkp:1, bp3kp:1, pupr:1, it:1, tu:1, bmn:1, spbe:1};
  function formatTitle(raw) {
    var words = (raw || '').trim().replace(/\s+/g, ' ').split(' ');
    if (words.length === 1 && words[0] === '') return '';
    return words.map(function(w, idx){
      var clean = w.toLowerCase();
      var stripped = clean.replace(/[()]/g, '');
      if (upperWords[stripped]) {
        return w.toUpperCase();
      }
      if (idx > 0 && lowerWords[clean]) {
        return clean;
      }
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

  var combo = document.getElementById('jabatan-combo');
  var hidden = document.getElementById('jabatan');
  var search = document.getElementById('jabatan_search');
  var list = document.getElementById('jabatan-list');
  if (!combo || !hidden || !search || !list) return;

  function render(q) {
    var raw = (q || '').trim();
    var term = raw.toLowerCase();
    var html = '';
    var exact = false;
    for (var i = 0; i < jabatanOptions.length; i++) {
      var opt = jabatanOptions[i];
      if (opt.toLowerCase() === term) exact = true;
      if (term === '' || opt.toLowerCase().indexOf(term) !== -1) {
        var cls = opt === hidden.value ? 'combo-item active' : 'combo-item';
        html += '<button type="button" class="' + cls + '" data-val="' + escHtml(opt) + '">' + escHtml(opt) + '</button>';
      }
    }
    if (raw !== '' && !exact) {
      var formatted = formatTitle(raw);
      html += '<button type="button" class="combo-item" data-val="' + escHtml(formatted) + '">+ Tambahkan &ldquo;' + escHtml(formatted) + '&rdquo;</button>';
    }
    list.innerHTML = html || '<div class="combo-empty">Ketik nama jabatan untuk menambahkan</div>';
  }

  if (hidden.value) {
    search.value = hidden.value;
  }
  render('');

  search.addEventListener('focus', function(){
    render('');
    list.classList.add('open');
  });
  search.addEventListener('input', function(){
    if (search.value.trim() === '') {
      hidden.value = '';
    } else if (hidden.value !== search.value.trim()) {
      hidden.value = '';
    }
    search.setCustomValidity('');
    render(search.value);
    list.classList.add('open');
  });
  list.addEventListener('mousedown', function(e){
    var btn = e.target.closest('.combo-item');
    if (!btn) return;
    e.preventDefault();
    var val = btn.getAttribute('data-val') || '';
    hidden.value = val;
    search.value = val;
    search.setCustomValidity('');
    list.classList.remove('open');
  });
  document.addEventListener('click', function(e){
    if (!combo.contains(e.target)) {
      list.classList.remove('open');
      search.value = hidden.value || '';
    }
  });
  var jForm = combo.closest('form');
  if (jForm) {
    jForm.addEventListener('submit', function(e){
      if (search.value.trim() !== '' && hidden.value.trim() === '') {
        e.preventDefault();
        search.setCustomValidity('Klik salah satu jabatan atau klik "+ Tambahkan" di daftar.');
        search.reportValidity();
        list.classList.add('open');
      } else {
        search.setCustomValidity('');
      }
    });
  }
})();
</script></body></html>`))
