package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
)

func TestBuildDarkCSSIncludesManualAndMediaRules(t *testing.T) {
	css := buildDarkCSS([][2]string{
		{":root", "color-scheme:dark"},
		{"body,.card", "background:#0b1120"},
	})
	for _, want := range []string{
		`html[data-theme="dark"]{color-scheme:dark}`,
		`html[data-theme="dark"] body,html[data-theme="dark"] .card{background:#0b1120}`,
		`@media(prefers-color-scheme:dark){`,
		`html:not([data-theme="light"]){color-scheme:dark}`,
		`html:not([data-theme="light"]) body,html:not([data-theme="light"]) .card{background:#0b1120}`,
	} {
		if !strings.Contains(css, want) {
			t.Fatalf("expected %q in dark CSS, got %q", want, css)
		}
	}
}

func TestNightModeRenderedOnAuthAndRecoveryPages(t *testing.T) {
	authHandler := &AuthHandler{}
	app := fiber.New()
	app.Get("/forgot-password", authHandler.ForgotPasswordPage)
	app.Get("/reset-password", authHandler.ResetPasswordPage)
	app.Get("/accept-invite", authHandler.AcceptInvitePage)

	for _, path := range []string{"/forgot-password", "/reset-password", "/accept-invite"} {
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, path, nil))
		if err != nil {
			t.Fatalf("%s request failed: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s expected 200, got %d", path, resp.StatusCode)
		}
		raw, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			t.Fatalf("%s read body failed: %v", path, readErr)
		}
		html := string(raw)
		if !strings.Contains(html, `id="theme-toggle"`) {
			t.Fatalf("%s missing theme-toggle button", path)
		}
		if !strings.Contains(html, `sso_balai_theme`) {
			t.Fatalf("%s missing theme persistence script", path)
		}
	}
}
