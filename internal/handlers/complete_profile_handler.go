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
		Nonce         string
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
		Nonce:         nonce,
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

	fullName := strings.TrimSpace(c.FormValue("full_name"))
	phone := strings.TrimSpace(c.FormValue("phone"))
	alamat := strings.TrimSpace(c.FormValue("alamat"))
	newPassword := c.FormValue("new_password")
	confirmPassword := c.FormValue("confirm_password")

	if fullName == "" {
		return h.renderEditProfile(c, identity, csrf, returnTo, "Nama Lengkap wajib diisi.", "")
	}
	if newPassword != "" {
		if len(newPassword) < 8 {
			return h.renderEditProfile(c, identity, csrf, returnTo, "Password baru minimal 8 karakter.", "")
		}
		if newPassword != confirmPassword {
			return h.renderEditProfile(c, identity, csrf, returnTo, "Konfirmasi password baru tidak cocok.", "")
		}
	}

	// Strictly bind update to authenticated identity.User.ID (no IDOR).
	if err := h.adminRepo.UpdateBasicProfile(
		c.UserContext(),
		identity.User.ID,
		fullName,
		phone,
		alamat,
	); err != nil {
		return h.renderEditProfile(c, identity, csrf, returnTo, "Gagal menyimpan profil: "+err.Error(), "")
	}

	if h.adminAuth != nil && identity.User.AuthUserID != nil && strings.TrimSpace(*identity.User.AuthUserID) != "" {
		if err := h.adminAuth.UpdateUser(c.UserContext(), strings.TrimSpace(*identity.User.AuthUserID), fullName, newPassword); err != nil {
			return h.renderEditProfile(c, identity, csrf, returnTo, "Profil tersimpan, tetapi gagal memperbarui password/auth: "+err.Error(), "")
		}
	}

	if returnTo != "" {
		return c.Redirect(returnTo, fiber.StatusSeeOther)
	}
	return c.Redirect("/profile?msg="+url.QueryEscape("Profil akun Anda berhasil diperbarui."), fiber.StatusSeeOther)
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

var editProfileTemplate = template.Must(template.New("edit-profile").Parse(`<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Edit Profil - Akun Balai</title>` + accountPortalFavicon + `<style>` + accountPortalStyles + `
.profile-card{width:min(42rem,100%);margin:0 auto;padding:2rem;border:1px solid var(--line);border-radius:1.25rem;background:var(--surface);box-shadow:var(--shadow)}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:.85rem 1rem;margin-top:1.25rem}
.form-grid .full{grid-column:1/-1}
.form-grid label{margin-top:0}
textarea{width:100%;margin-top:.35rem;padding:.68rem .85rem;border:1px solid #cbd5e1;border-radius:.55rem;font:inherit;font-size:.92rem;background:#fff}
.ok{padding:.75rem .95rem;border-radius:.6rem;background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;font-size:.88rem;font-weight:600;margin:1rem 0 0}
.ro-box{display:grid;grid-template-columns:repeat(auto-fit,minmax(11rem,1fr));gap:.65rem;padding:.9rem 1rem;border-radius:.75rem;background:#f8fafc;border:1px solid var(--line);margin-top:1rem;font-size:.82rem}
.ro-label{color:var(--muted);font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.ro-val{font-weight:600;color:var(--ink);margin-top:.15rem}
.divider{grid-column:1/-1;border-top:1px solid var(--line);margin:.35rem 0}
</style></head><body>` + accountPortalBrandHeader + `<div class="user-nav"><a class="button secondary sm" href="/">Portal Aplikasi</a><a class="button secondary sm" href="/logout?portal=1">Keluar</a></div></div></header><main><section class="profile-card"><div class="hero-badge">Single Sign-On · BP3KP Sumatera II</div><h1>Edit Profil Akun</h1><p class="lead">Perbarui nama, nomor telepon, alamat, atau password akun SSO Anda.</p>{{if not .IsComplete}}<div class="notice-box"><strong>Data Kepegawaian Belum Lengkap</strong>NIP/NIK atau Golongan Anda belum lengkap. <a class="footer-link" href="/lengkapi-data{{if .ReturnTo}}?return_to={{.ReturnTo}}{{end}}">Lengkapi Data Pegawai &rarr;</a></div>{{end}}{{if .Message}}<p class="ok" role="status">{{.Message}}</p>{{end}}{{if .Error}}<p class="error" role="alert" style="margin-top:1rem">{{.Error}}</p>{{end}}<div class="ro-box"><div><div class="ro-label">Email</div><div class="ro-val">{{.Email}}</div></div><div><div class="ro-label">NIP / NIK</div><div class="ro-val">{{if .NIP}}{{.NIP}}{{else if .NIK}}{{.NIK}}{{else}}-{{end}}</div></div><div><div class="ro-label">Jabatan</div><div class="ro-val">{{if .Jabatan}}{{.Jabatan}}{{else}}-{{end}}</div></div><div><div class="ro-label">Golongan</div><div class="ro-val">{{if .Golongan}}{{.Golongan}}{{else}}-{{end}}</div></div></div><form method="post" action="/profile" class="form-grid"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="return_to" value="{{.ReturnTo}}"><div class="full"><label for="full_name">Nama Lengkap *</label><input id="full_name" name="full_name" value="{{.FullName}}" required></div><div><label for="phone">No. HP / Telepon</label><input id="phone" name="phone" value="{{.Phone}}" placeholder="0812..."></div><div class="full"><label for="alamat">Alamat</label><textarea id="alamat" name="alamat" rows="2" placeholder="Alamat domisili">{{.Alamat}}</textarea></div><div class="divider"></div><div><label for="new_password">Password Baru (opsional)</label><input id="new_password" name="new_password" type="password" minlength="8" autocomplete="new-password" placeholder="Min. 8 karakter"></div><div><label for="confirm_password">Konfirmasi Password Baru</label><input id="confirm_password" name="confirm_password" type="password" minlength="8" autocomplete="new-password" placeholder="Ulangi password baru"></div><div class="full actions" style="margin-top:.5rem">{{if .ReturnTo}}<a class="button secondary" href="{{.ReturnTo}}">Kembali ke Aplikasi</a>{{else}}<a class="button secondary" href="/">Kembali ke Portal</a>{{end}}<button class="button" type="submit">Simpan Profil</button></div></form></section></main></body></html>`))

var completeProfileTemplate = template.Must(template.New("complete-profile").Parse(`<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Lengkapi Data Pegawai - Akun Balai</title>` + accountPortalFavicon + `<style>` + accountPortalStyles + `
.profile-card{width:min(44rem,100%);margin:0 auto;padding:2rem;border:1px solid var(--line);border-radius:1.25rem;background:var(--surface);box-shadow:var(--shadow)}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:.85rem 1rem;margin-top:1.25rem}
.form-grid .full{grid-column:1/-1}
.form-grid label{margin-top:0}
textarea{width:100%;margin-top:.35rem;padding:.68rem .85rem;border:1px solid #cbd5e1;border-radius:.55rem;font:inherit;font-size:.92rem;background:#fff}
input:disabled{background:#f1f5f9;color:#94a3b8;cursor:not-allowed}
.combo{position:relative;margin-top:.35rem}
.combo input{margin-top:0;padding-right:2.2rem}
.combo-arrow{position:absolute;right:.7rem;top:50%;transform:translateY(-50%);pointer-events:none;color:var(--muted);font-size:.75rem}
.combo-list{display:none;position:absolute;left:0;right:0;top:calc(100% + 4px);z-index:30;max-height:14rem;overflow-y:auto;background:#fff;border:1px solid #cbd5e1;border-radius:.6rem;box-shadow:0 12px 24px rgba(15,23,42,.12);padding:.25rem}
.combo-list.open{display:block}
.combo-item{display:flex;justify-content:space-between;gap:.5rem;width:100%;text-align:left;padding:.5rem .7rem;border:0;border-radius:.4rem;background:transparent;font:inherit;font-size:.86rem;color:var(--ink);cursor:pointer}
.combo-item:hover,.combo-item.active{background:var(--accent-soft);color:var(--accent);font-weight:600}
.combo-empty{padding:.6rem .75rem;font-size:.82rem;color:var(--muted)}
.ok{padding:.75rem .95rem;border-radius:.6rem;background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;font-size:.88rem;font-weight:600;margin:1rem 0 0}
</style></head><body>` + accountPortalBrandHeader + `<div class="user-nav"><a class="button secondary sm" href="/">Portal Aplikasi</a><a class="button secondary sm" href="/logout?portal=1">Keluar</a></div></div></header><main><section class="profile-card"><div class="hero-badge">Single Sign-On · BP3KP Sumatera II</div><h1>Lengkapi Data Pegawai</h1><p class="lead">Pastikan data kepegawaian Anda lengkap agar seluruh aplikasi internal BP3KP Sumatera II dapat menggunakan profil yang akurat.</p>{{if .Message}}<p class="ok" role="status">{{.Message}}</p>{{end}}{{if .Error}}<p class="error" role="alert" style="margin-top:1rem">{{.Error}}</p>{{end}}<form method="post" action="/lengkapi-data" class="form-grid"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="return_to" value="{{.ReturnTo}}"><div class="full"><label for="email">Email Akun Balai</label><input id="email" value="{{.Email}}" disabled></div><div class="full"><label for="full_name">Nama Lengkap *</label><input id="full_name" name="full_name" value="{{.FullName}}" required></div><div><label for="gelar_depan">Gelar Depan</label><input id="gelar_depan" name="gelar_depan" value="{{.GelarDepan}}" placeholder="mis. Dr., Ir."></div><div><label for="gelar_belakang">Gelar Belakang</label><input id="gelar_belakang" name="gelar_belakang" value="{{.GelarBelakang}}" placeholder="mis. S.T., M.T."></div><div><label for="nip">NIP (isi salah satu NIP/NIK) *</label><input id="nip" name="nip" value="{{.NIP}}" placeholder="18 digit NIP"></div><div><label for="nik">NIK (isi salah satu NIP/NIK) *</label><input id="nik" name="nik" value="{{.NIK}}" placeholder="16 digit NIK"></div><div><label for="jabatan_search">Jabatan (opsional)</label><div class="combo" id="jabatan-combo"><input type="hidden" id="jabatan" name="jabatan" value="{{.Jabatan}}"><input id="jabatan_search" type="text" autocomplete="off" placeholder="Cari atau ketik jabatan (mis. Kepala Seksi, Penata Kelola)..."><span class="combo-arrow">&#9662;</span><div class="combo-list" id="jabatan-list" role="listbox"></div></div></div><div><label for="golongan_search">Golongan *</label><div class="combo" id="golongan-combo"><input type="hidden" id="golongan" name="golongan" value="{{.Golongan}}"><input id="golongan_search" type="text" autocomplete="off" placeholder="Cari golongan (mis. III/c, Penata, PPPK)..." required><span class="combo-arrow">&#9662;</span><div class="combo-list" id="golongan-list" role="listbox"></div></div></div><div><label for="phone">No. HP / WhatsApp *</label><input id="phone" name="phone" value="{{.Phone}}" placeholder="0812..." required></div><div class="full"><label for="alamat">Alamat</label><textarea id="alamat" name="alamat" rows="2" placeholder="Alamat domisili">{{.Alamat}}</textarea></div><div class="full actions" style="margin-top:.5rem">{{if .ReturnTo}}<a class="button secondary" href="{{.ReturnTo}}">Kembali ke Aplikasi</a>{{else}}<a class="button secondary" href="/">Kembali ke Portal</a>{{end}}<button class="button" type="submit">Simpan &amp; Lanjutkan</button></div></form></section></main><script nonce="{{.Nonce}}">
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
    {v:'I/a', l:'I/a — Juru Muda'},
    {v:'I/b', l:'I/b — Juru Muda Tingkat I'},
    {v:'I/c', l:'I/c — Juru'},
    {v:'I/d', l:'I/d — Juru Tingkat I'},
    {v:'II/a', l:'II/a — Pengatur Muda'},
    {v:'II/b', l:'II/b — Pengatur Muda Tingkat I'},
    {v:'II/c', l:'II/c — Pengatur'},
    {v:'II/d', l:'II/d — Pengatur Tingkat I'},
    {v:'III/a', l:'III/a — Penata Muda'},
    {v:'III/b', l:'III/b — Penata Muda Tingkat I'},
    {v:'III/c', l:'III/c — Penata'},
    {v:'III/d', l:'III/d — Penata Tingkat I'},
    {v:'IV/a', l:'IV/a — Pembina'},
    {v:'IV/b', l:'IV/b — Pembina Tingkat I'},
    {v:'IV/c', l:'IV/c — Pembina Utama Muda'},
    {v:'IV/d', l:'IV/d — Pembina Utama Madya'},
    {v:'IV/e', l:'IV/e — Pembina Utama'},
    {v:'PPPK I', l:'PPPK Golongan I'},
    {v:'PPPK II', l:'PPPK Golongan II'},
    {v:'PPPK III', l:'PPPK Golongan III'},
    {v:'PPPK IV', l:'PPPK Golongan IV'},
    {v:'PPPK V', l:'PPPK Golongan V'},
    {v:'PPPK VI', l:'PPPK Golongan VI'},
    {v:'PPPK VII', l:'PPPK Golongan VII'},
    {v:'PPPK VIII', l:'PPPK Golongan VIII'},
    {v:'PPPK IX', l:'PPPK Golongan IX'},
    {v:'PPPK X', l:'PPPK Golongan X'},
    {v:'PPPK XI', l:'PPPK Golongan XI'},
    {v:'PPPK XII', l:'PPPK Golongan XII'},
    {v:'PPPK XIII', l:'PPPK Golongan XIII'},
    {v:'PPPK XIV', l:'PPPK Golongan XIV'},
    {v:'PPPK XV', l:'PPPK Golongan XV'},
    {v:'PPPK XVI', l:'PPPK Golongan XVI'},
    {v:'PPPK XVII', l:'PPPK Golongan XVII'},
    {v:'Non-ASN', l:'Non-ASN / Kontrak'}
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
  var jabatanOptions = [
    'Kepala Balai',
    'Kepala Subbagian Umum dan Tata Usaha',
    'Kepala Seksi Perencanaan',
    'Kepala Seksi Pelaksanaan',
    'Kepala Satuan Kerja',
    'Pejabat Pembuat Komitmen (PPK)',
    'Pejabat Penandatangan Surat Perintah Membayar (PPSPM)',
    'Bendahara Pengeluaran',
    'Bendahara Penerimaan',
    'Penata Kelola Perumahan Ahli Pertama',
    'Penata Kelola Perumahan Ahli Muda',
    'Penata Kelola Perumahan Ahli Madya',
    'Penata Kelola Bangunan Gedung dan Kawasan Permukiman Ahli Pertama',
    'Penata Kelola Bangunan Gedung dan Kawasan Permukiman Ahli Muda',
    'Penata Kelola Bangunan Gedung dan Kawasan Permukiman Ahli Madya',
    'Teknik Tata Bangunan dan Perumahan Terampil',
    'Teknik Tata Bangunan dan Perumahan Mahir',
    'Teknik Tata Bangunan dan Perumahan Penyelia',
    'Teknik Tata Bangunan dan Perumahan Ahli Pertama',
    'Teknik Tata Bangunan dan Perumahan Ahli Muda',
    'Teknik Tata Bangunan dan Perumahan Ahli Madya',
    'Penata Ruang Ahli Pertama',
    'Penata Ruang Ahli Muda',
    'Penata Ruang Ahli Madya',
    'Pengelola Pengadaan Barang/Jasa Ahli Pertama',
    'Pengelola Pengadaan Barang/Jasa Ahli Muda',
    'Pengelola Pengadaan Barang/Jasa Ahli Madya',
    'Pembina Jasa Konstruksi Ahli Pertama',
    'Pembina Jasa Konstruksi Ahli Muda',
    'Pembina Jasa Konstruksi Ahli Madya',
    'Surveyor Pemetaan Terampil',
    'Surveyor Pemetaan Ahli Pertama',
    'Pranata Komputer Terampil',
    'Pranata Komputer Mahir',
    'Pranata Komputer Penyelia',
    'Pranata Komputer Ahli Pertama',
    'Pranata Komputer Ahli Muda',
    'Pranata Komputer Ahli Madya',
    'Arsiparis Terampil',
    'Arsiparis Mahir',
    'Arsiparis Penyelia',
    'Arsiparis Ahli Pertama',
    'Arsiparis Ahli Muda',
    'Arsiparis Ahli Madya',
    'Analis Kebijakan Ahli Pertama',
    'Analis Kebijakan Ahli Muda',
    'Analis Kebijakan Ahli Madya',
    'Analis Pengelolaan Keuangan APBN Ahli Pertama',
    'Analis Pengelolaan Keuangan APBN Ahli Muda',
    'Analis Pengelolaan Keuangan APBN Ahli Madya',
    'Pranata Keuangan APBN Terampil',
    'Pranata Keuangan APBN Mahir',
    'Pranata Keuangan APBN Penyelia',
    'Analis Sumber Daya Manusia Aparatur Ahli Pertama',
    'Analis Sumber Daya Manusia Aparatur Ahli Muda',
    'Pranata Sumber Daya Manusia Aparatur Terampil',
    'Pranata Sumber Daya Manusia Aparatur Mahir',
    'Perencana Ahli Pertama',
    'Perencana Ahli Muda',
    'Perencana Ahli Madya',
    'Pranata Hubungan Masyarakat Terampil',
    'Pranata Hubungan Masyarakat Ahli Pertama',
    'Auditor Ahli Pertama',
    'Auditor Ahli Muda',
    'Analis Hukum Ahli Pertama',
    'Analis Hukum Ahli Muda',
    'Statistisi Ahli Pertama',
    'Penata Layanan Operasional',
    'Pengelola Layanan Operasional',
    'Operator Layanan Operasional',
    'Penelaah Teknis Kebijakan',
    'Pengadministrasi Perkantoran',
    'Pengolah Data dan Informasi',
    'Tenaga Pendukung Teknis',
    'Tenaga Administrasi',
    'Pramubakti',
    'Satpam',
    'Pengemudi'
  ];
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
