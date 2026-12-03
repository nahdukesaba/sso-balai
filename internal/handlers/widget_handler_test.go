package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
)

func TestAppSwitcherWidgetIncludesProfilePrompt(t *testing.T) {
	app := fiber.New()
	handler := &BrowserSSOHandler{}
	app.Get("/widget/app-switcher.js", handler.AppSwitcherWidgetJS)

	request := httptest.NewRequest(http.MethodGet, "http://sso.test/widget/app-switcher.js", nil)
	response, err := app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	script := string(body)
	for _, expected := range []string{
		"'profile-complete'",
		"credentials: 'include'",
		"/api/v1/auth/sso/session",
		"bp3kp-sso-profile-prompt-dismissed",
		"bp3kp-profile-prompt-host",
		"(document.body || document.documentElement).appendChild(host)",
		"'sid:' + sid",
		"/portal/launch?app=",
		"Lengkapi Data Pegawai di SSO",
		"NIP/NIK, Golongan, dan No. HP",
		"Nanti Saja",
		"Lengkapi di SSO",
		"/lengkapi-data?return_to=' + encodeURIComponent(window.location.href)",
		"role=\"dialog\"",
		"http://sso.test",
	} {
		if !strings.Contains(script, expected) {
			t.Fatalf("widget script missing %q", expected)
		}
	}
	if strings.Contains(script, "__DEFAULT_SSO_ORIGIN__") {
		t.Fatal("widget script retained the default origin placeholder")
	}
}
