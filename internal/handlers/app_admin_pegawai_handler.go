package handlers

import (
	"strings"

	"github.com/gofiber/fiber/v2"

	"github.com/nahdukesaba/sso-balai/internal/middleware"
)

type appAdminCreatePegawaiRequest struct {
	ClientID           string `json:"clientId"`
	ClientIDSnake      string `json:"client_id"`
	AppCode            string `json:"appCode"`
	AppCodeSnake       string `json:"app_code"`
	Email              string `json:"email"`
	FullName           string `json:"fullName"`
	FullNameSnake      string `json:"full_name"`
	Nama               string `json:"nama"`
	NIP                string `json:"nip"`
	NIK                string `json:"nik"`
	Jabatan            string `json:"jabatan"`
	Golongan           string `json:"golongan"`
	Phone              string `json:"phone"`
	NoHP               string `json:"no_hp"`
	GelarDepan         string `json:"gelarDepan"`
	GelarDepanSnake    string `json:"gelar_depan"`
	GelarBelakang      string `json:"gelarBelakang"`
	GelarBelakangSnake string `json:"gelar_belakang"`
	Alamat             string `json:"alamat"`
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// AppAdminCreatePegawai allows an approved admin of a registered application
// (even if they are not a Superadmin SSO) to create/enroll an employee + SSO user
// with minimal required fields (email, fullName; nip/jabatan/golongan/etc. optional)
// and automatic default password "balaisumut" for newly created users.
func (h *BrowserSSOHandler) AppAdminCreatePegawai(c *fiber.Ctx) error {
	if h == nil || h.adminRepo == nil {
		return browserSSOError(c, fiber.StatusServiceUnavailable, "sso_unavailable", "Layanan SSO admin belum dikonfigurasi.")
	}

	identity, ok := middleware.GetAuthenticatedIdentity(c)
	if !ok || identity == nil || identity.User == nil {
		return browserSSOError(c, fiber.StatusUnauthorized, "unauthorized", "Access token tidak valid.")
	}

	var req appAdminCreatePegawaiRequest
	if err := c.BodyParser(&req); err != nil {
		return browserSSOError(c, fiber.StatusBadRequest, "invalid_request", "Body JSON tidak valid.")
	}

	clientRef := firstNonEmptyStr(req.ClientID, req.ClientIDSnake, req.AppCode, req.AppCodeSnake, c.Get("X-SSO-Client-Id"))
	if clientRef == "" {
		return browserSSOError(c, fiber.StatusBadRequest, "missing_client_id", "clientId atau appCode wajib diisi.")
	}

	app, err := h.adminRepo.FindActiveApplication(c.UserContext(), clientRef)
	if err != nil {
		return browserSSOError(c, fiber.StatusInternalServerError, "app_lookup_failed", "Gagal memeriksa data aplikasi.")
	}
	if app == nil {
		return browserSSOError(c, fiber.StatusNotFound, "application_not_found", "Aplikasi tidak ditemukan atau tidak aktif.")
	}

	allowed, err := h.adminRepo.IsApplicationAdmin(c.UserContext(), identity.User.ID, app.ID)
	if err != nil {
		return browserSSOError(c, fiber.StatusInternalServerError, "authz_failed", "Gagal memverifikasi hak admin aplikasi.")
	}
	if !allowed {
		return browserSSOError(c, fiber.StatusForbidden, "forbidden", "Hanya admin aplikasi "+app.Name+" yang diizinkan menambahkan pegawai.")
	}

	cleanEmail := strings.ToLower(strings.TrimSpace(req.Email))
	if cleanEmail == "" || !strings.Contains(cleanEmail, "@") {
		return browserSSOError(c, fiber.StatusBadRequest, "invalid_email", "Email pegawai wajib diisi dan valid.")
	}
	cleanName := firstNonEmptyStr(req.FullName, req.FullNameSnake, req.Nama)
	if cleanName == "" {
		return browserSSOError(c, fiber.StatusBadRequest, "missing_full_name", "Nama lengkap pegawai wajib diisi.")
	}

	cleanNIP := strings.TrimSpace(req.NIP)
	cleanNIK := strings.TrimSpace(req.NIK)
	cleanJabatan := formatJabatan(req.Jabatan)
	cleanGolongan := normalizeGolongan(req.Golongan)
	cleanPhone := firstNonEmptyStr(req.Phone, req.NoHP)
	cleanGelarDepan := firstNonEmptyStr(req.GelarDepan, req.GelarDepanSnake)
	cleanGelarBelakang := firstNonEmptyStr(req.GelarBelakang, req.GelarBelakangSnake)
	cleanAlamat := strings.TrimSpace(req.Alamat)

	existing, _ := h.adminRepo.GetUserByEmail(c.UserContext(), cleanEmail)
	created := existing == nil || strings.TrimSpace(existing.ID) == ""

	appUserID, err := h.provisionAuthAndAppUser(
		c,
		cleanEmail,
		cleanName,
		cleanJabatan,
		cleanPhone,
		defaultSSOUserPassword,
		false,
		false,
	)
	if err != nil {
		return browserSSOError(c, fiber.StatusBadRequest, "provision_failed", "Gagal membuat akun pegawai: "+err.Error())
	}

	if _, err := h.adminRepo.BackfillPegawaiMissingFields(
		c.UserContext(),
		appUserID,
		cleanName,
		cleanJabatan,
		cleanGolongan,
		cleanPhone,
		cleanNIP,
		cleanNIK,
		cleanAlamat,
		cleanGelarDepan,
		cleanGelarBelakang,
	); err != nil {
		return browserSSOError(c, fiber.StatusConflict, "pegawai_conflict", "Gagal menyimpan data pegawai (periksa duplikasi NIP/NIK): "+err.Error())
	}

	if err := h.adminRepo.UpsertMembership(c.UserContext(), appUserID, app.ID, "user", "approved"); err != nil {
		return browserSSOError(c, fiber.StatusInternalServerError, "membership_failed", "Akun pegawai dibuat, tetapi gagal mendaftarkan akses aplikasi.")
	}

	saved, _ := h.adminRepo.GetUserByID(c.UserContext(), appUserID)
	profileComplete := false
	resp := fiber.Map{
		"ok":      true,
		"created": created,
		"user": fiber.Map{
			"id":       appUserID,
			"email":    cleanEmail,
			"fullName": cleanName,
		},
		"pegawai": fiber.Map{
			"fullName":      cleanName,
			"nip":           cleanNIP,
			"nik":           cleanNIK,
			"jabatan":       cleanJabatan,
			"golongan":      cleanGolongan,
			"phone":         cleanPhone,
			"gelarDepan":    cleanGelarDepan,
			"gelarBelakang": cleanGelarBelakang,
			"alamat":        cleanAlamat,
		},
		"membership": fiber.Map{
			"applicationId":   app.ID,
			"applicationCode": app.Code,
			"clientId":        app.ClientID,
			"role":            "user",
			"status":          "approved",
		},
	}
	if created {
		resp["defaultPassword"] = defaultSSOUserPassword
	}
	if saved != nil {
		profileComplete = strings.TrimSpace(saved.FullName) != "" &&
			strings.TrimSpace(saved.Golongan) != "" &&
			(strings.TrimSpace(saved.NIP) != "" || strings.TrimSpace(saved.NIK) != "")
		resp["user"] = fiber.Map{
			"id":       saved.ID,
			"email":    saved.Email,
			"fullName": saved.FullName,
		}
		resp["pegawai"] = fiber.Map{
			"id":            saved.PegawaiID,
			"fullName":      saved.FullName,
			"nip":           saved.NIP,
			"nik":           saved.NIK,
			"jabatan":       saved.Jabatan,
			"golongan":      saved.Golongan,
			"phone":         saved.Phone,
			"gelarDepan":    saved.GelarDepan,
			"gelarBelakang": saved.GelarBelakang,
			"alamat":        saved.Alamat,
		}
	}
	resp["profileComplete"] = profileComplete

	if created {
		return c.Status(fiber.StatusCreated).JSON(resp)
	}
	return c.Status(fiber.StatusOK).JSON(resp)
}
