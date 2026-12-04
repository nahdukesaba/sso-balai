package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"

	"github.com/nahdukesaba/sso-balai/internal/middleware"
	"github.com/nahdukesaba/sso-balai/internal/models"
	"github.com/nahdukesaba/sso-balai/internal/repository"
)

func TestFirstNonEmptyStr(t *testing.T) {
	if got := firstNonEmptyStr("", "  ", "arsiparis-web", "other"); got != "arsiparis-web" {
		t.Fatalf("expected arsiparis-web, got %q", got)
	}
	if got := firstNonEmptyStr("", "   "); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}
}

func TestAppAdminCreatePegawaiGuards(t *testing.T) {
	t.Run("unconfigured repo returns 503", func(t *testing.T) {
		app := fiber.New()
		h := &BrowserSSOHandler{}
		app.Post("/api/v1/auth/sso/pegawai", h.AppAdminCreatePegawai)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/pegawai", strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		res, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", res.StatusCode)
		}
	})

	t.Run("missing identity returns 401", func(t *testing.T) {
		app := fiber.New()
		h := &BrowserSSOHandler{adminRepo: &repository.SSOAdminRepository{}}
		app.Post("/api/v1/auth/sso/pegawai", h.AppAdminCreatePegawai)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/pegawai", strings.NewReader(`{"clientId":"arsiparis-web","email":"a@b.com","fullName":"Budi"}`))
		req.Header.Set("Content-Type", "application/json")
		res, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", res.StatusCode)
		}
	})

	t.Run("missing clientId returns 400", func(t *testing.T) {
		app := fiber.New()
		h := &BrowserSSOHandler{adminRepo: &repository.SSOAdminRepository{}}
		app.Post("/api/v1/auth/sso/pegawai", func(c *fiber.Ctx) error {
			c.Locals(middleware.AuthenticatedIdentityKey, &models.Identity{
				User: &models.AppUser{ID: "00000000-0000-0000-0000-000000000001"},
			})
			return h.AppAdminCreatePegawai(c)
		})

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/pegawai", strings.NewReader(`{"email":"a@b.com","fullName":"Budi"}`))
		req.Header.Set("Content-Type", "application/json")
		res, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", res.StatusCode)
		}
	})
}
