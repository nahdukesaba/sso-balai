package handlers

import (
	"errors"
	"net/mail"
	"strings"

	"github.com/gofiber/fiber/v2"

	"github.com/nahdukesaba/sso-balai/internal/middleware"
	"github.com/nahdukesaba/sso-balai/internal/models"
	"github.com/nahdukesaba/sso-balai/internal/services"
)

type AuthHandler struct {
	authService               *services.AuthService
	klinikContextService      *services.KlinikContextService
	applicationContextService *services.ApplicationContextService
}

func NewAuthHandler(
	authService *services.AuthService,
	klinikContextService *services.KlinikContextService,
	applicationContextService *services.ApplicationContextService,
) *AuthHandler {
	return &AuthHandler{
		authService:               authService,
		klinikContextService:      klinikContextService,
		applicationContextService: applicationContextService,
	}
}

type loginRequest struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	Application string `json:"application"`
}

type registerRequest struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	FullName    string `json:"fullName"`
	Phone       string `json:"phone"`
	Application string `json:"application"`
}

type refreshRequest struct {
	RefreshToken string `json:"refreshToken"`
}

type forgotPasswordRequest struct {
	Email       string `json:"email"`
	Application string `json:"application"`
}

type resetPasswordRequest struct {
	Token     string `json:"token"`
	TokenHash string `json:"tokenHash"`
	Password  string `json:"password"`
}

type acceptInviteRequest struct {
	AccessToken string `json:"accessToken"`
	Password    string `json:"password"`
}

type applicationEnrollmentRequest struct {
	Application string `json:"application"`
}

type requestAccessRequest struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	Application string `json:"application"`
}

type changePasswordRequest struct {
	OldPassword string `json:"oldPassword"`
	NewPassword string `json:"newPassword"`
}

type loginResponse struct {
	AccessToken  string       `json:"accessToken"`
	RefreshToken string       `json:"refreshToken"`
	TokenType    string       `json:"tokenType"`
	ExpiresIn    int          `json:"expiresIn"`
	ExpiresAt    int64        `json:"expiresAt"`
	User         userResponse `json:"user"`
}

type meResponse struct {
	User userResponse `json:"user"`
}

type klinikContextResponse struct {
	ID         string  `json:"id"`
	AppUserID  string  `json:"appUserId"`
	AuthUserID string  `json:"authUserId"`
	Email      string  `json:"email"`
	FullName   string  `json:"fullName"`
	Phone      *string `json:"phone,omitempty"`
	NIP        *string `json:"nip,omitempty"`
	Role       string  `json:"role"`
	Status     string  `json:"status"`
}

type userResponse struct {
	ID              string           `json:"id"`
	Email           string           `json:"email"`
	FullName        string           `json:"fullName"`
	Phone           *string          `json:"phone,omitempty"`
	ProfileComplete bool             `json:"profileComplete"`
	MissingFields   []string         `json:"missingFields,omitempty"`
	Pegawai         *pegawaiResponse `json:"pegawai,omitempty"`
}

type pegawaiResponse struct {
	NIP           *string `json:"nip,omitempty"`
	NIK           *string `json:"nik,omitempty"`
	Jabatan       string  `json:"jabatan,omitempty"`
	Golongan      string  `json:"golongan,omitempty"`
	Alamat        *string `json:"alamat,omitempty"`
	GelarDepan    *string `json:"gelarDepan,omitempty"`
	GelarBelakang *string `json:"gelarBelakang,omitempty"`
}

func (h *AuthHandler) Login(c *fiber.Ctx) error {
	var request loginRequest

	if err := c.BodyParser(&request); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_request",
			"message": "Request body tidak valid.",
		})
	}

	request.Email = strings.TrimSpace(request.Email)
	request.Application = strings.ToLower(
		strings.TrimSpace(request.Application),
	)

	if request.Email == "" ||
		request.Password == "" ||
		request.Application == "" {

		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Email, password, dan aplikasi wajib diisi.",
		})
	}

	result, err := h.authService.Login(
		c.UserContext(),
		request.Email,
		request.Password,
		request.Application,
	)

	if err != nil {
		return handleLoginError(c, err)
	}

	return c.Status(fiber.StatusOK).JSON(loginResponse{
		AccessToken:  result.Session.AccessToken,
		RefreshToken: result.Session.RefreshToken,
		TokenType:    result.Session.TokenType,
		ExpiresIn:    result.Session.ExpiresIn,
		ExpiresAt:    result.Session.ExpiresAt,
		User:         buildUserResponse(result.Identity),
	})
}

func (h *AuthHandler) Register(c *fiber.Ctx) error {
	var request registerRequest

	if err := c.BodyParser(&request); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_request",
			"message": "Request body tidak valid.",
		})
	}

	request.Email = strings.TrimSpace(request.Email)
	request.FullName = strings.TrimSpace(request.FullName)
	request.Phone = strings.TrimSpace(request.Phone)
	request.Application = strings.ToLower(
		strings.TrimSpace(request.Application),
	)

	if request.Email == "" ||
		request.Password == "" ||
		request.FullName == "" ||
		request.Application == "" {

		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Email, password, nama lengkap, dan aplikasi wajib diisi.",
		})
	}

	parsedEmail, err := mail.ParseAddress(request.Email)
	if err != nil ||
		parsedEmail.Address == "" ||
		!strings.EqualFold(parsedEmail.Address, request.Email) {

		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Format email tidak valid.",
		})
	}

	if len(request.Password) < 8 ||
		len(request.Password) > 128 {

		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_password",
			"message": "Password harus terdiri dari 8 sampai 128 karakter.",
		})
	}

	identity, err := h.authService.RegisterCentralIdentity(
		c.UserContext(),
		request.Email,
		request.Password,
		request.FullName,
		request.Phone,
		request.Application,
	)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrAccountAlreadyExists):
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":   "account_already_exists",
				"message": "Akun Balai dengan email tersebut sudah tersedia. Silakan masuk menggunakan akun yang sudah ada.",
			})

		case errors.Is(err, services.ErrRegistrationIdentityConflict):
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":   "identity_conflict",
				"message": "Identitas akun tidak dapat dibuat secara otomatis.",
			})

		case errors.Is(err, services.ErrInvalidRegistrationRequest):
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error":   "validation_error",
				"message": "Data registrasi tidak valid.",
			})

		case errors.Is(err, services.ErrUnsupportedApplication):
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error":   "unsupported_application",
				"message": "Aplikasi tidak didukung atau sedang tidak aktif.",
			})

		case errors.Is(err, services.ErrAdminUnavailable),
			errors.Is(err, services.ErrAuthUnavailable):

			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
				"error":   "auth_unavailable",
				"message": "Layanan autentikasi sedang tidak tersedia.",
			})

		default:
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
				"error":   "internal_error",
				"message": "Terjadi kesalahan pada server.",
			})
		}
	}

	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"user": buildUserResponse(identity),
	})
}

func (h *AuthHandler) ForgotPassword(
	c *fiber.Ctx,
) error {
	var request forgotPasswordRequest

	if err := c.BodyParser(&request); err != nil {
		return c.Status(
			fiber.StatusBadRequest,
		).JSON(fiber.Map{
			"error":   "invalid_request",
			"message": "Payload permintaan tidak valid.",
		})
	}

	request.Email = strings.TrimSpace(
		request.Email,
	)

	if request.Email == "" {
		return c.Status(
			fiber.StatusBadRequest,
		).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Email wajib diisi.",
		})
	}

	parsedEmail, err := mail.ParseAddress(
		request.Email,
	)
	if err != nil ||
		parsedEmail.Address == "" ||
		!strings.EqualFold(
			parsedEmail.Address,
			request.Email,
		) {

		return c.Status(
			fiber.StatusBadRequest,
		).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Format email tidak valid.",
		})
	}

	if err := h.authService.RequestPasswordRecovery(
		c.UserContext(),
		request.Email,
	); err != nil {
		return handlePasswordRecoveryError(
			c,
			err,
		)
	}

	return c.Status(
		fiber.StatusOK,
	).JSON(fiber.Map{
		"message": "Jika email terdaftar, instruksi reset password akan dikirim.",
	})
}

func (h *AuthHandler) ResetPassword(
	c *fiber.Ctx,
) error {
	var request resetPasswordRequest

	if err := c.BodyParser(&request); err != nil {
		return c.Status(
			fiber.StatusBadRequest,
		).JSON(fiber.Map{
			"error":   "invalid_request",
			"message": "Payload permintaan tidak valid.",
		})
	}

	request.TokenHash = strings.TrimSpace(
		request.TokenHash,
	)
	request.Token = strings.TrimSpace(
		request.Token,
	)

	// token remains a temporary compatibility alias. Both fields carry the
	// Supabase recovery token hash; the self-hosted protocol is not used.
	if request.TokenHash == "" {
		request.TokenHash = request.Token
	}

	if request.TokenHash == "" {
		return c.Status(
			fiber.StatusBadRequest,
		).JSON(fiber.Map{
			"error":   "invalid_recovery_token",
			"message": "Sesi reset password tidak valid atau sudah kedaluwarsa.",
		})
	}

	if err := h.authService.ResetPassword(
		c.UserContext(),
		request.TokenHash,
		request.Password,
	); err != nil {
		return handleResetPasswordError(
			c,
			err,
		)
	}

	return c.Status(
		fiber.StatusOK,
	).JSON(fiber.Map{
		"message": "Password berhasil diperbarui. Silakan masuk kembali.",
	})
}

func (h *AuthHandler) AcceptInvite(
	c *fiber.Ctx,
) error {
	var request acceptInviteRequest

	if err := c.BodyParser(&request); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_request",
			"message": "Payload permintaan tidak valid.",
		})
	}

	request.AccessToken = strings.TrimSpace(request.AccessToken)
	if request.AccessToken == "" || request.Password == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Token aktivasi dan password wajib diisi.",
		})
	}

	if err := h.authService.AcceptInvite(
		c.UserContext(),
		request.AccessToken,
		request.Password,
	); err != nil {
		return handleAcceptInviteError(c, err)
	}

	return c.Status(fiber.StatusOK).JSON(fiber.Map{
		"message": "Password berhasil dibuat. Silakan masuk menggunakan Akun Balai.",
	})
}

func (h *AuthHandler) ChangePassword(c *fiber.Ctx) error {
	identity, ok := middleware.GetAuthenticatedIdentity(c)
	if !ok ||
		identity == nil ||
		identity.User == nil {

		return c.Status(
			fiber.StatusInternalServerError,
		).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Identitas pengguna tidak tersedia.",
		})
	}

	var request changePasswordRequest

	if err := c.BodyParser(&request); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_request",
			"message": "Request body tidak valid.",
		})
	}

	if request.OldPassword == "" ||
		request.NewPassword == "" {

		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Password lama dan password baru wajib diisi.",
		})
	}

	if len(request.NewPassword) < 8 ||
		len(request.NewPassword) > 128 {

		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_password",
			"message": "Password baru harus terdiri dari 8 sampai 128 karakter.",
		})
	}

	if err := h.authService.ChangePassword(
		c.UserContext(),
		identity.User.ID,
		identity.User.Email,
		request.OldPassword,
		request.NewPassword,
	); err != nil {
		return handleChangePasswordError(c, err)
	}

	return c.SendStatus(fiber.StatusNoContent)
}

func (h *AuthHandler) RequestAccess(c *fiber.Ctx) error {
	var request requestAccessRequest

	if err := c.BodyParser(&request); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_request",
			"message": "Payload permintaan tidak valid.",
		})
	}

	request.Email = strings.ToLower(strings.TrimSpace(request.Email))
	request.Application = strings.ToLower(
		strings.TrimSpace(request.Application),
	)

	if request.Email == "" || request.Password == "" ||
		request.Application == "" {

		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Email, password, dan aplikasi wajib diisi.",
		})
	}

	result, err := h.authService.RequestAccess(
		c.UserContext(),
		request.Email,
		request.Password,
		request.Application,
	)
	if err != nil {
		return handleRequestAccessError(c, err)
	}

	return c.Status(fiber.StatusOK).JSON(fiber.Map{
		"message":     "Permintaan akses berhasil dikirim.",
		"application": result.Application,
		"status":      result.Status,
		"created":     result.CreatedPendingRequest(),
	})
}

func (h *AuthHandler) EnrollApplication(
	c *fiber.Ctx,
) error {
	var request applicationEnrollmentRequest

	if err := c.BodyParser(&request); err != nil {
		return c.Status(
			fiber.StatusBadRequest,
		).JSON(fiber.Map{
			"error":   "invalid_request",
			"message": "Payload permintaan tidak valid.",
		})
	}

	request.Application = strings.ToLower(
		strings.TrimSpace(
			request.Application,
		),
	)

	if request.Application == "" {
		return c.Status(
			fiber.StatusBadRequest,
		).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Application wajib diisi.",
		})
	}

	header := strings.TrimSpace(
		c.Get(
			fiber.HeaderAuthorization,
		),
	)

	parts := strings.Fields(
		header,
	)

	if len(parts) != 2 ||
		!strings.EqualFold(
			parts[0],
			"Bearer",
		) ||
		strings.TrimSpace(
			parts[1],
		) == "" {

		return c.Status(
			fiber.StatusUnauthorized,
		).JSON(fiber.Map{
			"error":   "invalid_token",
			"message": "Access token tidak valid.",
		})
	}

	status, err :=
		h.authService.EnrollApplication(
			c.UserContext(),
			parts[1],
			request.Application,
		)
	if err != nil {
		switch {
		case errors.Is(
			err,
			services.ErrInvalidApplicationEnrollment,
		):
			return c.Status(
				fiber.StatusBadRequest,
			).JSON(fiber.Map{
				"error":   "invalid_application",
				"message": "Permintaan akses aplikasi tidak valid.",
			})

		case errors.Is(
			err,
			services.ErrApplicationEnrollmentUnavailable,
		):
			return c.Status(
				fiber.StatusNotFound,
			).JSON(fiber.Map{
				"error":   "application_unavailable",
				"message": "Aplikasi tidak tersedia.",
			})

		case errors.Is(
			err,
			services.ErrApplicationEnrollmentBlocked,
		):
			return c.Status(
				fiber.StatusForbidden,
			).JSON(fiber.Map{
				"error":   "application_access_blocked",
				"message": "Akses ke aplikasi ini tidak dapat diajukan.",
			})

		case errors.Is(
			err,
			services.ErrInvalidToken,
		),
			errors.Is(
				err,
				services.ErrAccountUnavailable,
			):

			return c.Status(
				fiber.StatusUnauthorized,
			).JSON(fiber.Map{
				"error":   "invalid_token",
				"message": "Access token tidak valid.",
			})

		default:
			return c.Status(
				fiber.StatusInternalServerError,
			).JSON(fiber.Map{
				"error":   "internal_error",
				"message": "Gagal memproses akses aplikasi.",
			})
		}
	}

	return c.Status(
		fiber.StatusOK,
	).JSON(fiber.Map{
		"message":     "Permintaan akses aplikasi berhasil diproses.",
		"application": request.Application,
		"status":      status,
	})
}

func handleRequestAccessError(c *fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, services.ErrInvalidCredentials):
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   "invalid_credentials",
			"message": "Email atau password salah.",
		})

	case errors.Is(err, services.ErrInvalidApplicationEnrollment):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_application",
			"message": "Permintaan akses aplikasi tidak valid.",
		})

	case errors.Is(err, services.ErrApplicationEnrollmentUnavailable):
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
			"error":   "application_unavailable",
			"message": "Aplikasi tidak tersedia.",
		})

	case errors.Is(err, services.ErrApplicationAccessAlreadyGranted):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":   "application_access_exists",
			"message": "Akun sudah memiliki akses ke aplikasi ini.",
		})

	case errors.Is(err, services.ErrApplicationEnrollmentBlocked):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error":   "application_access_blocked",
			"message": "Akses ke aplikasi ini tidak dapat diajukan.",
		})

	case errors.Is(err, services.ErrAuthRateLimited):
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":   "rate_limited",
			"message": "Terlalu banyak percobaan autentikasi. Coba kembali nanti.",
		})

	case errors.Is(err, services.ErrAuthUnavailable):
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":   "auth_unavailable",
			"message": "Layanan autentikasi sedang tidak tersedia.",
		})

	default:
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Gagal memproses permintaan akses aplikasi.",
		})
	}
}

func (h *AuthHandler) Refresh(c *fiber.Ctx) error {
	var request refreshRequest

	if err := c.BodyParser(&request); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_request",
			"message": "Request body tidak valid.",
		})
	}

	request.RefreshToken = strings.TrimSpace(request.RefreshToken)

	if request.RefreshToken == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Refresh token wajib diisi.",
		})
	}

	result, err := h.authService.Refresh(
		c.UserContext(),
		request.RefreshToken,
	)
	if err != nil {
		return handleRefreshError(c, err)
	}

	return c.Status(fiber.StatusOK).JSON(loginResponse{
		AccessToken:  result.Session.AccessToken,
		RefreshToken: result.Session.RefreshToken,
		TokenType:    result.Session.TokenType,
		ExpiresIn:    result.Session.ExpiresIn,
		ExpiresAt:    result.Session.ExpiresAt,
		User:         buildUserResponse(result.Identity),
	})
}

func (h *AuthHandler) Logout(c *fiber.Ctx) error {
	header := strings.TrimSpace(c.Get(fiber.HeaderAuthorization))

	if header == "" {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   "missing_token",
			"message": "Access token diperlukan.",
		})
	}

	parts := strings.Fields(header)

	if len(parts) != 2 ||
		!strings.EqualFold(parts[0], "Bearer") ||
		strings.TrimSpace(parts[1]) == "" {

		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   "invalid_token",
			"message": "Format access token tidak valid.",
		})
	}

	if err := h.authService.Logout(
		c.UserContext(),
		parts[1],
	); err != nil {
		return handleLogoutError(c, err)
	}

	return c.SendStatus(fiber.StatusNoContent)
}

func (h *AuthHandler) Me(c *fiber.Ctx) error {
	identity, ok := middleware.GetAuthenticatedIdentity(c)
	if !ok || identity == nil || identity.User == nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Identitas pengguna tidak tersedia.",
		})
	}

	return c.Status(fiber.StatusOK).JSON(meResponse{
		User: buildUserResponse(identity),
	})
}

func buildUserResponse(identity *models.Identity) userResponse {
	missing := identity.Pegawai.MissingProfileFields()
	response := userResponse{
		ID:              identity.User.ID,
		Email:           identity.User.Email,
		FullName:        identity.User.FullName,
		Phone:           identity.User.Phone,
		ProfileComplete: len(missing) == 0,
		MissingFields:   missing,
	}

	if identity.Pegawai != nil {
		if response.FullName == "" && identity.Pegawai.FullName != "" {
			response.FullName = identity.Pegawai.FullName
		}
		if response.Phone == nil && identity.Pegawai.Phone != nil {
			response.Phone = identity.Pegawai.Phone
		}
		response.Pegawai = &pegawaiResponse{
			NIP:           identity.Pegawai.NIP,
			NIK:           identity.Pegawai.NIK,
			Jabatan:       identity.Pegawai.Jabatan,
			Golongan:      identity.Pegawai.Golongan,
			Alamat:        identity.Pegawai.Alamat,
			GelarDepan:    identity.Pegawai.GelarDepan,
			GelarBelakang: identity.Pegawai.GelarBelakang,
		}
	}

	return response
}

func (h *AuthHandler) KlinikContext(c *fiber.Ctx) error {
	identity, ok := middleware.GetAuthenticatedIdentity(c)
	if !ok ||
		identity == nil ||
		identity.User == nil {

		return c.Status(
			fiber.StatusInternalServerError,
		).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Identitas pengguna tidak tersedia.",
		})
	}

	klinikIdentity, err := h.klinikContextService.GetByAppUserID(
		c.UserContext(),
		identity.User.ID,
	)
	if err != nil {
		if errors.Is(
			err,
			services.ErrKlinikAccountUnavailable,
		) {
			return c.Status(
				fiber.StatusForbidden,
			).JSON(fiber.Map{
				"error":   "klinik_account_unavailable",
				"message": "Pengguna tidak memiliki akses aktif ke Klinik PKP.",
			})
		}

		return c.Status(
			fiber.StatusInternalServerError,
		).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Terjadi kesalahan pada server.",
		})
	}

	return c.Status(fiber.StatusOK).JSON(
		klinikContextResponse{
			ID:         klinikIdentity.AppUserID,
			AppUserID:  klinikIdentity.AppUserID,
			AuthUserID: klinikIdentity.AuthUserID,
			Email:      klinikIdentity.Email,
			FullName:   klinikIdentity.FullName,
			Phone:      klinikIdentity.Phone,
			NIP:        klinikIdentity.NIP,
			Role:       klinikIdentity.Role,
			Status:     klinikIdentity.Status,
		},
	)
}

func (h *AuthHandler) ApplicationContext(c *fiber.Ctx) error {
	identity, ok := middleware.GetAuthenticatedIdentity(c)
	if !ok ||
		identity == nil ||
		identity.User == nil {

		return c.Status(
			fiber.StatusInternalServerError,
		).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Identitas pengguna tidak tersedia.",
		})
	}

	applicationCode := strings.TrimSpace(c.Query("application"))
	if applicationCode == "" {
		applicationCode = strings.TrimSpace(c.Query("app"))
	}
	if applicationCode == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Parameter application wajib diisi.",
		})
	}

	appContext, err := h.applicationContextService.GetByAppUserID(
		c.UserContext(),
		identity.User.ID,
		applicationCode,
	)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrApplicationUnavailable):
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
				"error":   "application_unavailable",
				"message": "Aplikasi tidak tersedia.",
			})

		case errors.Is(
			err,
			services.ErrApplicationMembershipUnavailable,
		):
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error":   "application_access_unavailable",
				"message": "Pengguna tidak terdaftar pada aplikasi ini.",
			})

		default:
			return c.Status(
				fiber.StatusInternalServerError,
			).JSON(fiber.Map{
				"error":   "internal_error",
				"message": "Terjadi kesalahan pada server.",
			})
		}
	}

	return c.Status(fiber.StatusOK).JSON(appContext)
}

func handleChangePasswordError(
	c *fiber.Ctx,
	err error,
) error {
	switch {
	case errors.Is(err, services.ErrInvalidCurrentPassword):
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   "invalid_password",
			"message": "Password saat ini tidak benar.",
		})

	case errors.Is(err, services.ErrSamePassword):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "same_password",
			"message": "Password baru harus berbeda dari password sebelumnya.",
		})

	case errors.Is(err, services.ErrInvalidPassword):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_password",
			"message": "Password baru tidak memenuhi ketentuan.",
		})

	case errors.Is(err, services.ErrInvalidToken):
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   "invalid_token",
			"message": "Sesi autentikasi tidak valid atau sudah kedaluwarsa.",
		})

	case errors.Is(err, services.ErrAuthRateLimited):
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":   "rate_limited",
			"message": "Terlalu banyak permintaan. Coba kembali nanti.",
		})

	case errors.Is(err, services.ErrAuthUnavailable):
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":   "auth_unavailable",
			"message": "Layanan autentikasi sedang tidak tersedia.",
		})

	default:
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Terjadi kesalahan pada server.",
		})
	}
}

func handleResetPasswordError(
	c *fiber.Ctx,
	err error,
) error {
	switch {
	case errors.Is(err, services.ErrSamePassword):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "same_password",
			"message": "Password baru harus berbeda dari password sebelumnya.",
		})

	case errors.Is(err, services.ErrInvalidPassword):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_password",
			"message": "Password baru tidak memenuhi ketentuan.",
		})

	case errors.Is(err, services.ErrInvalidToken):
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   "invalid_recovery_token",
			"message": "Sesi reset password tidak valid atau sudah kedaluwarsa.",
		})

	case errors.Is(err, services.ErrAuthRateLimited):
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":   "rate_limited",
			"message": "Terlalu banyak permintaan. Coba kembali nanti.",
		})

	case errors.Is(err, services.ErrAuthUnavailable):
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":   "auth_unavailable",
			"message": "Layanan autentikasi sedang tidak tersedia.",
		})

	default:
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Terjadi kesalahan pada server.",
		})
	}
}

func handleAcceptInviteError(
	c *fiber.Ctx,
	err error,
) error {
	switch {
	case errors.Is(err, services.ErrInvalidToken):
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   "invalid_invite",
			"message": "Tautan aktivasi tidak valid atau sudah kedaluwarsa.",
		})

	case errors.Is(err, services.ErrSamePassword),
		errors.Is(err, services.ErrInvalidPassword):

		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "invalid_password",
			"message": "Password baru tidak memenuhi ketentuan.",
		})

	case errors.Is(err, services.ErrAuthRateLimited):
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":   "rate_limited",
			"message": "Terlalu banyak permintaan. Coba kembali nanti.",
		})

	case errors.Is(err, services.ErrAuthUnavailable):
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":   "auth_unavailable",
			"message": "Layanan autentikasi sedang tidak tersedia.",
		})

	default:
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Terjadi kesalahan pada server.",
		})
	}
}

func handlePasswordRecoveryError(
	c *fiber.Ctx,
	err error,
) error {
	switch {
	case errors.Is(err, services.ErrInvalidRecoveryRequest):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "validation_error",
			"message": "Permintaan reset password tidak valid.",
		})

	case errors.Is(err, services.ErrUnsupportedApplication):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":   "unsupported_application",
			"message": "Aplikasi tidak didukung.",
		})

	case errors.Is(err, services.ErrAuthRateLimited):
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":   "rate_limited",
			"message": "Terlalu banyak permintaan reset password. Coba kembali nanti.",
		})

	case errors.Is(err, services.ErrAuthUnavailable):
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":   "auth_unavailable",
			"message": "Layanan autentikasi sedang tidak tersedia.",
		})

	default:
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Terjadi kesalahan pada server.",
		})
	}
}

func handleLoginError(c *fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, services.ErrInvalidCredentials):
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   "invalid_credentials",
			"message": "Email atau password salah.",
		})

	case errors.Is(err, services.ErrAccountPending):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error":   "account_pending",
			"message": "Akun masih menunggu persetujuan.",
		})

	case errors.Is(err, services.ErrAccountRejected):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error":   "account_rejected",
			"message": "Akun tidak memiliki akses.",
		})

	case errors.Is(err, services.ErrAccountDisabled):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error":   "account_disabled",
			"message": "Akses aplikasi dinonaktifkan.",
		})

	case errors.Is(err, services.ErrAccountUnavailable):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error":   "account_unavailable",
			"message": "Akun tidak tersedia.",
		})

	case errors.Is(err, services.ErrAuthRateLimited):
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":   "rate_limited",
			"message": "Terlalu banyak percobaan login. Coba kembali nanti.",
		})

	case errors.Is(err, services.ErrAuthUnavailable):
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":   "auth_unavailable",
			"message": "Layanan autentikasi sedang tidak tersedia.",
		})

	default:
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Terjadi kesalahan pada server.",
		})
	}
}

func handleRefreshError(c *fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, services.ErrInvalidToken):
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   "invalid_refresh_token",
			"message": "Refresh token tidak valid atau sudah kedaluwarsa.",
		})

	case errors.Is(err, services.ErrAccountPending):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error":   "account_pending",
			"message": "Akun masih menunggu persetujuan.",
		})

	case errors.Is(err, services.ErrAccountRejected):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error":   "account_rejected",
			"message": "Akun tidak memiliki akses.",
		})

	case errors.Is(err, services.ErrAccountUnavailable):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error":   "account_unavailable",
			"message": "Akun tidak tersedia.",
		})

	case errors.Is(err, services.ErrAuthRateLimited):
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":   "rate_limited",
			"message": "Terlalu banyak permintaan autentikasi. Coba kembali nanti.",
		})

	case errors.Is(err, services.ErrAuthUnavailable):
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":   "auth_unavailable",
			"message": "Layanan autentikasi sedang tidak tersedia.",
		})

	default:
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Terjadi kesalahan pada server.",
		})
	}
}

func handleLogoutError(c *fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, services.ErrInvalidToken):
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   "invalid_token",
			"message": "Access token tidak valid atau sudah kedaluwarsa.",
		})

	case errors.Is(err, services.ErrAuthRateLimited):
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":   "rate_limited",
			"message": "Terlalu banyak permintaan autentikasi. Coba kembali nanti.",
		})

	case errors.Is(err, services.ErrAuthUnavailable):
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":   "auth_unavailable",
			"message": "Layanan autentikasi sedang tidak tersedia.",
		})

	default:
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error":   "internal_error",
			"message": "Terjadi kesalahan pada server.",
		})
	}
}
