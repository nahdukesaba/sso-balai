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

const completeProfileCSRFCookie = "balai_profile_csrf"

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
	jabatan := strings.TrimSpace(c.FormValue("jabatan"))
	golongan := strings.TrimSpace(c.FormValue("golongan"))
	nip := strings.TrimSpace(c.FormValue("nip"))
	nik := strings.TrimSpace(c.FormValue("nik"))
	alamat := strings.TrimSpace(c.FormValue("alamat"))
	gelarDepan := strings.TrimSpace(c.FormValue("gelar_depan"))
	gelarBelakang := strings.TrimSpace(c.FormValue("gelar_belakang"))

	if fullName == "" || phone == "" || golongan == "" || (nip == "" && nik == "") {
		return h.renderCompleteProfile(
			c,
			identity,
			csrf,
			returnTo,
			"Nama Lengkap, No. HP, Golongan, serta minimal salah satu dari NIP atau NIK wajib diisi.",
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
		Email         string
		FullName      string
		Phone         string
		Jabatan       string
		Golongan      string
		NIP           string
		NIK           string
		Alamat        string
		GelarDepan    string
		GelarBelakang string
		CSRF          string
		ReturnTo      string
		Error         string
		Message       string
		IsComplete    bool
	}{
		Email:         identity.User.Email,
		FullName:      fullNameVal,
		Phone:         phoneVal,
		Jabatan:       p.Jabatan,
		Golongan:      p.Golongan,
		NIP:           derefStr(p.NIP),
		NIK:           derefStr(p.NIK),
		Alamat:        derefStr(p.Alamat),
		GelarDepan:    derefStr(p.GelarDepan),
		GelarBelakang: derefStr(p.GelarBelakang),
		CSRF:          csrf,
		ReturnTo:      returnTo,
		Error:         errMsg,
		Message:       okMsg,
		IsComplete:    p.IsProfileComplete(),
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

var completeProfileTemplate = template.Must(template.New("complete-profile").Parse(`<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Lengkapi Data Pegawai - Akun Balai</title>` + accountPortalFavicon + `<style>` + accountPortalStyles + `
.profile-card{width:min(44rem,100%);margin:0 auto;padding:2rem;border:1px solid var(--line);border-radius:1.25rem;background:var(--surface);box-shadow:var(--shadow)}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:.85rem 1rem;margin-top:1.25rem}
.form-grid .full{grid-column:1/-1}
.form-grid label{margin-top:0}
textarea{width:100%;margin-top:.35rem;padding:.68rem .85rem;border:1px solid #cbd5e1;border-radius:.55rem;font:inherit;font-size:.92rem;background:#fff}
.ok{padding:.75rem .95rem;border-radius:.6rem;background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;font-size:.88rem;font-weight:600;margin:1rem 0 0}
</style></head><body>` + accountPortalBrandHeader + `<div class="user-nav"><a class="button secondary sm" href="/">Portal Aplikasi</a><a class="button secondary sm" href="/logout?portal=1">Keluar</a></div></div></header><main><section class="profile-card"><div class="hero-badge">Single Sign-On · BP3KP Sumatera II</div><h1>Lengkapi Data Pegawai</h1><p class="lead">Pastikan data kepegawaian Anda lengkap agar seluruh aplikasi internal BP3KP Sumatera II dapat menggunakan profil yang akurat.</p>{{if .Message}}<p class="ok" role="status">{{.Message}}</p>{{end}}{{if .Error}}<p class="error" role="alert" style="margin-top:1rem">{{.Error}}</p>{{end}}<form method="post" action="/lengkapi-data" class="form-grid"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="return_to" value="{{.ReturnTo}}"><div class="full"><label for="email">Email Akun Balai</label><input id="email" value="{{.Email}}" disabled></div><div class="full"><label for="full_name">Nama Lengkap *</label><input id="full_name" name="full_name" value="{{.FullName}}" required></div><div><label for="gelar_depan">Gelar Depan</label><input id="gelar_depan" name="gelar_depan" value="{{.GelarDepan}}" placeholder="mis. Dr., Ir."></div><div><label for="gelar_belakang">Gelar Belakang</label><input id="gelar_belakang" name="gelar_belakang" value="{{.GelarBelakang}}" placeholder="mis. S.T., M.T."></div><div><label for="nip">NIP (isi salah satu NIP/NIK) *</label><input id="nip" name="nip" value="{{.NIP}}" placeholder="18 digit NIP"></div><div><label for="nik">NIK (isi salah satu NIP/NIK) *</label><input id="nik" name="nik" value="{{.NIK}}" placeholder="16 digit NIK"></div><div><label for="jabatan">Jabatan (opsional)</label><input id="jabatan" name="jabatan" value="{{.Jabatan}}" placeholder="mis. Kepala Seksi Perencanaan"></div><div><label for="golongan">Golongan *</label><input id="golongan" name="golongan" value="{{.Golongan}}" placeholder="mis. III/c, IV/a, IX" required></div><div><label for="phone">No. HP / WhatsApp *</label><input id="phone" name="phone" value="{{.Phone}}" placeholder="0812..." required></div><div class="full"><label for="alamat">Alamat</label><textarea id="alamat" name="alamat" rows="2" placeholder="Alamat domisili">{{.Alamat}}</textarea></div><div class="full actions" style="margin-top:.5rem">{{if .ReturnTo}}<a class="button secondary" href="{{.ReturnTo}}">Kembali ke Aplikasi</a>{{else}}<a class="button secondary" href="/">Kembali ke Portal</a>{{end}}<button class="button" type="submit">Simpan &amp; Lanjutkan</button></div></form></section></main></body></html>`))
