package handlers

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/nahdukesaba/sso-balai/internal/models"
	"github.com/nahdukesaba/sso-balai/internal/services"
)

type handlerPortalApplications struct {
	applications    []models.PortalApplicationAccess
	requestedUserID string
}

func TestDirectSessionLaunchStartsAppBeforeCentralLogin(t *testing.T) {
	handler, _, _ := newAccountPortalHandler(t, nil, nil, nil)
	app := fiber.New()
	app.Get("/portal/launch", handler.PortalLaunch)
	response, err := app.Test(httptest.NewRequest(http.MethodGet, "/portal/launch?app=silapet", nil))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "http://silapet.test:8081/api/auth/sso/start" {
		t.Fatalf("lost application target: %d %s", response.StatusCode, response.Header.Get("Location"))
	}
}

func (s *handlerPortalApplications) ListForPortalUser(
	_ context.Context,
	appUserID string,
) ([]models.PortalApplicationAccess, error) {
	s.requestedUserID = appUserID
	return s.applications, nil
}

func newAccountPortalHandler(
	t *testing.T,
	session *models.BrowserSSOSession,
	loginSession *models.SupabaseSession,
	applications []models.PortalApplicationAccess,
) (*BrowserSSOHandler, *handlerBrowserSSOStore, *handlerPortalApplications) {
	t.Helper()
	handler, store := newHandlerBrowserSSOTestSetup(
		t,
		session,
		"http://localhost:8081/auth/sso/callback",
		loginSession,
	)
	applicationStore := &handlerPortalApplications{applications: applications}
	portal, err := services.NewAccountPortalService(
		handler.service,
		applicationStore,
		"http://silapet.test:8081/api/auth/sso/start",
		"http://klinik-pkp.test:3000/api/auth/sso/start",
		"http://localhost:8083/api/auth/sso/start",
	)
	if err != nil {
		t.Fatalf("create account portal: %v", err)
	}
	handler.SetAccountPortalService(portal)
	return handler, store, applicationStore
}

func TestAccountPortalLoggedOutForMissingRevokedOrExpiredSession(t *testing.T) {
	tests := []struct {
		name    string
		session *models.BrowserSSOSession
		revoked bool
		cookie  bool
	}{
		{name: "missing"},
		{name: "revoked", session: &models.BrowserSSOSession{AuthUserID: "auth-user", AppUserID: "app-user"}, revoked: true, cookie: true},
		{name: "expired", session: &models.BrowserSSOSession{AuthUserID: "auth-user", AppUserID: "app-user", ExpiresAt: time.Now().Add(-time.Minute)}, cookie: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, store, _ := newAccountPortalHandler(t, test.session, nil, nil)
			store.revoked = test.revoked
			app := fiber.New()
			app.Get("/", handler.PortalHome)
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			if test.cookie {
				request.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
			}
			response, err := app.Test(request)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			html := string(body)
			for _, expected := range []string{
				"<title>Akun Balai Pegawai - BP3KP Sumatera II</title>",
				`<div class="brand-unit">Akun Balai Pegawai</div>`,
				"Portal Layanan Internal Balai PK3P Sumatera II",
				"<h1>Akun Balai Pegawai</h1>",
				`href="/account/login"`,
				`href="/forgot-password">Lupa Password</a>`,
			} {
				if !strings.Contains(html, expected) {
					t.Fatalf("logged-out portal missing %q: %s", expected, html)
				}
			}
			if response.StatusCode != http.StatusOK || strings.Contains(html, "Pegawai Contoh") ||
				strings.Contains(html, "Gunakan akun Balai untuk mengakses aplikasi internal yang tersedia.") {
				t.Fatalf("unexpected logged-out portal: status=%d body=%q", response.StatusCode, html)
			}
		})
	}
}

func TestAccountPortalShowsCurrentIdentityAndApplicationSpecificAccess(t *testing.T) {
	handler, _, applicationStore := newAccountPortalHandler(
		t,
		&models.BrowserSSOSession{AuthUserID: "auth-user", AppUserID: "app-user", ExpiresAt: time.Now().Add(time.Hour)},
		nil,
		[]models.PortalApplicationAccess{
			{Code: "silapet", Name: "Raw SILAPET", Role: "admin", Status: models.MembershipStatusApproved, HasMembership: true},
			{Code: "klinik_pkp", Name: "Klinik PKP", Role: "user", Status: models.MembershipStatusPending, HasMembership: true},
			{Code: "arsiparis", Name: "Arsiparis"},
		},
	)
	app := fiber.New()
	app.Get("/", handler.PortalHome)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	response, err := app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	html := string(body)
	for _, expected := range []string{
		"Akun Balai Pegawai", "Pegawai Contoh", "SILAPET", "Akses Aktif", `<p class="role">Admin</p>`,
		"Klinik PKP", "Menunggu Persetujuan", `<p class="role">Pengguna</p>`, "Belum Memiliki Akses",
		"Portal layanan peminjaman fasilitas sarana, prasarana, serta kendaraan operasional resmi BP3KP Sumatera II",
		"Portal layanan informasi, konsultasi, dan pendampingan teknis perumahan serta permukiman BP3KP Sumatera II",
		">Buka Aplikasi</a>",
		`href="/portal/launch?app=silapet"`, `href="/logout?portal=1"`,
	} {
		if !strings.Contains(html, expected) {
			t.Fatalf("portal missing %q: %s", expected, html)
		}
	}
	if applicationStore.requestedUserID != "app-user" {
		t.Fatalf("applications queried for wrong user: %q", applicationStore.requestedUserID)
	}
	if strings.Contains(html, "auth-user") || strings.Contains(html, "app-user") ||
		strings.Contains(html, "person@example.com") || strings.Contains(html, "Role:") {
		t.Fatal("removed or internal identity details leaked to portal HTML")
	}
	if strings.Contains(html, `href="/portal/launch?app=klinik_pkp"`) ||
		strings.Contains(html, `href="http://klinik-pkp.test:3000/api/auth/sso/start"`) {
		t.Fatal("pending Klinik membership received a launch link")
	}
}

func TestAccountPortalLoginCreatesBrowserSession(t *testing.T) {
	handler, store, _ := newAccountPortalHandler(t, nil, &models.SupabaseSession{
		AccessToken: "transient-access",
		User:        models.SupabaseAuthUser{ID: "auth-user"},
	}, nil)
	app := fiber.New()
	app.Get("/account/login", handler.PortalLoginPage)
	app.Post("/account/login", handler.PortalLoginSubmit)

	pageResponse, err := app.Test(httptest.NewRequest(http.MethodGet, "/account/login", nil))
	if err != nil {
		t.Fatal(err)
	}
	pageBody, err := io.ReadAll(pageResponse.Body)
	if err != nil {
		t.Fatal(err)
	}
	loginHTML := string(pageBody)
	for _, expected := range []string{
		"<title>Masuk - Akun Balai Pegawai</title>",
		"Gunakan Email & Password Akun Balai Anda",
		`href="/forgot-password">Lupa Password?</a>`,
	} {
		if !strings.Contains(loginHTML, expected) {
			t.Fatalf("portal login missing %q: %s", expected, loginHTML)
		}
	}
	if strings.Contains(loginHTML, "Kembali ke Akun Balai") {
		t.Fatal("portal login still contains removed return copy")
	}
	csrfCookie := responseCookie(pageResponse, accountPortalLoginCSRF)
	if csrfCookie == nil || csrfCookie.Value == "" {
		t.Fatal("portal login did not issue CSRF cookie")
	}
	form := url.Values{
		"csrf": {csrfCookie.Value}, "email": {"person@example.com"}, "password": {"password"},
	}
	request := httptest.NewRequest(http.MethodPost, "/account/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	response, err := app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/" || store.session == nil {
		t.Fatalf("portal login failed: status=%d location=%q session=%#v", response.StatusCode, response.Header.Get("Location"), store.session)
	}
	sessionCookie := responseCookie(response, browserSSOSessionCookie)
	if sessionCookie == nil || sessionCookie.Value == "" || !sessionCookie.HttpOnly || sessionCookie.Path != "/" {
		t.Fatalf("unexpected portal session cookie: %#v", sessionCookie)
	}
}

func TestAccountPortalLoginRejectsInvalidCredentialsAndCSRF(t *testing.T) {
	handler, store, _ := newAccountPortalHandler(t, nil, nil, nil)
	app := fiber.New()
	app.Get("/account/login", handler.PortalLoginPage)
	app.Post("/account/login", handler.PortalLoginSubmit)

	invalidCSRFRequest := httptest.NewRequest(http.MethodPost, "/account/login", strings.NewReader("csrf=wrong"))
	invalidCSRFRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidCSRFRequest.AddCookie(&http.Cookie{Name: accountPortalLoginCSRF, Value: "expected"})
	invalidCSRFResponse, err := app.Test(invalidCSRFRequest)
	if err != nil {
		t.Fatal(err)
	}
	if invalidCSRFResponse.StatusCode != http.StatusForbidden || store.session != nil {
		t.Fatalf("invalid CSRF was not rejected: %d", invalidCSRFResponse.StatusCode)
	}

	pageResponse, err := app.Test(httptest.NewRequest(http.MethodGet, "/account/login", nil))
	if err != nil {
		t.Fatal(err)
	}
	csrfCookie := responseCookie(pageResponse, accountPortalLoginCSRF)
	form := url.Values{"csrf": {csrfCookie.Value}, "email": {"person@example.com"}, "password": {"wrong"}}
	request := httptest.NewRequest(http.MethodPost, "/account/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	response, err := app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "Email atau password tidak valid") || store.session != nil {
		t.Fatalf("invalid credentials were not rejected safely: status=%d", response.StatusCode)
	}
}

func TestAccountPortalLogoutReturnsToPortal(t *testing.T) {
	handler, store, _ := newAccountPortalHandler(t,
		&models.BrowserSSOSession{AuthUserID: "auth-user", AppUserID: "app-user"}, nil, nil)
	app := fiber.New()
	app.Get("/logout", handler.LogoutPage)
	app.Post("/logout", handler.LogoutSubmit)

	pageRequest := httptest.NewRequest(http.MethodGet, "/logout?portal=1", nil)
	pageRequest.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	pageResponse, err := app.Test(pageRequest)
	if err != nil {
		t.Fatal(err)
	}
	pageBody, err := io.ReadAll(pageResponse.Body)
	if err != nil {
		t.Fatal(err)
	}
	logoutHTML := string(pageBody)
	for _, expected := range []string{
		"<title>Konfirmasi Keluar Akun Balai Pegawai</title>",
		"<h1>Keluar dari Akun Balai?</h1>",
		"Anda akan keluar dari semua aplikasi yang menggunakan sesi Akun Balai Pegawai!",
		`<button type="submit">Keluar</button>`,
		`name="portal" value="1"`,
		`href="/">Batal</a>`,
	} {
		if !strings.Contains(logoutHTML, expected) {
			t.Fatalf("portal logout missing %q: %s", expected, logoutHTML)
		}
	}
	csrfCookie := responseCookie(pageResponse, browserSSOLogoutCSRF)
	form := url.Values{"csrf": {csrfCookie.Value}, "portal": {"1"}}
	request := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	request.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	response, err := app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/" || store.revokeCalls != 1 {
		t.Fatalf("unexpected portal logout: status=%d location=%q calls=%d", response.StatusCode, response.Header.Get("Location"), store.revokeCalls)
	}
}

func TestAccountPortalLaunchCardFlows(t *testing.T) {
	session := &models.BrowserSSOSession{
		ID:         "test-session-id",
		AuthUserID: "auth-user",
		AppUserID:  "app-user",
		ExpiresAt:  time.Now().Add(time.Hour),
	}
	handler, _, _ := newAccountPortalHandler(
		t,
		session,
		nil,
		[]models.PortalApplicationAccess{
			{Code: "silapet", Name: "SILAPET", Role: "admin", Status: models.MembershipStatusApproved, HasMembership: true},
			{Code: "klinik_pkp", Name: "Klinik PKP", Role: "user", Status: models.MembershipStatusPending, HasMembership: true},
		},
	)
	app := fiber.New()
	app.Get("/portal/launch", handler.PortalLaunch)
	app.Get("/authorize", handler.Authorize)
	app.Get("/authorize/continue", handler.ContinueAuthorize)
	app.Get("/", handler.PortalHome)

	// 1. Pending app launch directly is forbidden
	pendingReq := httptest.NewRequest(http.MethodGet, "/portal/launch?app=klinik_pkp", nil)
	pendingReq.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	pendingResp, err := app.Test(pendingReq)
	if err != nil {
		t.Fatal(err)
	}
	if pendingResp.StatusCode != http.StatusForbidden {
		t.Fatalf("pending app launch was not forbidden: status=%d", pendingResp.StatusCode)
	}

	// 2. Approved app launch sets cookie and redirects to app launch URL
	approvedReq := httptest.NewRequest(http.MethodGet, "/portal/launch?app=silapet", nil)
	approvedReq.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	approvedResp, err := app.Test(approvedReq)
	if err != nil {
		t.Fatal(err)
	}
	if approvedResp.StatusCode != http.StatusSeeOther ||
		approvedResp.Header.Get("Location") != "http://silapet.test:8081/api/auth/sso/start" {
		t.Fatalf("unexpected launch redirect: status=%d location=%q", approvedResp.StatusCode, approvedResp.Header.Get("Location"))
	}
	launchCookie := responseCookie(approvedResp, portalLaunchCookie)
	if launchCookie == nil || launchCookie.Value != "silapet" {
		t.Fatalf("missing or invalid portal launch cookie: %#v", launchCookie)
	}

	// 3. Central /authorize with portal launch cookie skips "Lanjut ke aplikasi" and directly authorizes
	authorizeURL := "/authorize?client_id=silapet-web&redirect_uri=" + url.QueryEscape("http://localhost:8081/auth/sso/callback") +
		"&response_type=code&state=test-state&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
	directReq := httptest.NewRequest(http.MethodGet, authorizeURL, nil)
	directReq.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	directReq.AddCookie(launchCookie)
	directResp, err := app.Test(directReq)
	if err != nil {
		t.Fatal(err)
	}
	if directResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d", directResp.StatusCode)
	}
	directLoc := directResp.Header.Get("Location")
	if strings.Contains(directLoc, "/?request=") {
		t.Fatalf("portal card launch showed redundant continue screen: %q", directLoc)
	}
	if !strings.HasPrefix(directLoc, "http://localhost:8081/auth/sso/callback?code=") ||
		!strings.Contains(directLoc, "state=test-state") {
		t.Fatalf("expected direct app redirect with code, got %q", directLoc)
	}

	// 4. App-initiated login with active browser session directly authorizes
	modeAReq := httptest.NewRequest(http.MethodGet, authorizeURL, nil)
	modeAReq.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	modeAResp, err := app.Test(modeAReq)
	if err != nil {
		t.Fatal(err)
	}
	if modeAResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d", modeAResp.StatusCode)
	}
	modeALoc := modeAResp.Header.Get("Location")
	if strings.Contains(modeALoc, "/?request=") {
		t.Fatalf("app-initiated login showed redundant continue screen: %q", modeALoc)
	}
	if !strings.HasPrefix(modeALoc, "http://localhost:8081/auth/sso/callback?code=") ||
		!strings.Contains(modeALoc, "state=test-state") {
		t.Fatalf("expected direct app redirect with code, got %q", modeALoc)
	}

	// 5. Unauthenticated authorize request redirects to portal login with pending request
	unauthReq := httptest.NewRequest(http.MethodGet, authorizeURL, nil)
	unauthResp, err := app.Test(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	if unauthResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d", unauthResp.StatusCode)
	}
	unauthLoc := unauthResp.Header.Get("Location")
	if !strings.HasPrefix(unauthLoc, "/?request=") {
		t.Fatalf("unauthenticated authorize did not redirect to portal: %q", unauthLoc)
	}

	loggedInPortalRequest := httptest.NewRequest(http.MethodGet, unauthLoc, nil)
	loggedInPortalRequest.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	loggedInPortalResponse, err := app.Test(loggedInPortalRequest)
	if err != nil {
		t.Fatal(err)
	}
	loggedInPortalBody, err := io.ReadAll(loggedInPortalResponse.Body)
	if err != nil {
		t.Fatal(err)
	}
	loggedInPortalHTML := string(loggedInPortalBody)
	if !strings.Contains(loggedInPortalHTML, ">Lanjut ke SILAPET</a>") ||
		strings.Contains(loggedInPortalHTML, "Permintaan masuk sudah divalidasi") ||
		strings.Contains(loggedInPortalHTML, "<h2>Lanjut ke") {
		t.Fatalf("logged-in pending authorization copy is incorrect: %s", loggedInPortalHTML)
	}

	loggedOutPortalResponse, err := app.Test(httptest.NewRequest(http.MethodGet, unauthLoc, nil))
	if err != nil {
		t.Fatal(err)
	}
	loggedOutPortalBody, err := io.ReadAll(loggedOutPortalResponse.Body)
	if err != nil {
		t.Fatal(err)
	}
	loggedOutPortalHTML := string(loggedOutPortalBody)
	if !strings.Contains(loggedOutPortalHTML, `<p class="status">SILAPET</p>`) ||
		strings.Contains(loggedOutPortalHTML, "Target aplikasi:") {
		t.Fatalf("logged-out pending authorization copy is incorrect: %s", loggedOutPortalHTML)
	}
}

func TestBrowserSSOLogoutCancelPreservesExactAppURLAndRejectsOpenRedirect(t *testing.T) {
	session := &models.BrowserSSOSession{
		ID:         "test-session-id",
		AuthUserID: "auth-user",
		AppUserID:  "app-user",
		ExpiresAt:  time.Now().Add(time.Hour),
	}
	handler, _, _ := newAccountPortalHandler(t, session, nil, nil)
	app := fiber.New()
	app.Get("/logout", handler.LogoutPage)

	// Valid in-app cancel return target (e.g. /admin/users?page=2)
	validReq := httptest.NewRequest(http.MethodGet, "/logout?client_id=klinik-pkp-web&post_logout_redirect_uri="+
		url.QueryEscape("http://klinik-pkp.test:3000/login")+"&cancel_return="+url.QueryEscape("/admin/users?page=2&status=active"), nil)
	validReq.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	validResp, err := app.Test(validReq)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(validResp.Body)
	if !strings.Contains(string(body), `href="http://klinik-pkp.test:3000/admin/users?page=2&amp;status=active"`) {
		t.Fatalf("Cancel link did not preserve exact in-app target: %s", string(body))
	}

	// Unsafe external open redirect attempt is rejected and falls back safely
	unsafeReq := httptest.NewRequest(http.MethodGet, "/logout?client_id=klinik-pkp-web&post_logout_redirect_uri="+
		url.QueryEscape("http://klinik-pkp.test:3000/login")+"&cancel_return="+url.QueryEscape("https://evil.example/phish"), nil)
	unsafeReq.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	unsafeResp, err := app.Test(unsafeReq)
	if err != nil {
		t.Fatal(err)
	}
	unsafeBody, _ := io.ReadAll(unsafeResp.Body)
	if strings.Contains(string(unsafeBody), "evil.example") {
		t.Fatalf("Cancel link leaked unsafe open redirect target: %s", string(unsafeBody))
	}
	if !strings.Contains(string(unsafeBody), `href="http://klinik-pkp.test:3000/login"`) {
		t.Fatalf("unsafe cancel did not fall back to post_logout_redirect_uri: %s", string(unsafeBody))
	}
}

func TestImmediateLogoutAndSessionEndpoint(t *testing.T) {
	session := &models.BrowserSSOSession{
		ID:         "test-session-id",
		AuthUserID: "auth-user",
		AppUserID:  "app-user",
		ExpiresAt:  time.Now().Add(time.Hour),
	}
	handler, store, _ := newAccountPortalHandler(t, session, nil, []models.PortalApplicationAccess{
		{Code: "silapet", Name: "SILAPET", Status: models.MembershipStatusApproved, HasMembership: true},
	})
	app := fiber.New()
	app.Get("/logout", handler.LogoutPage)
	app.Get("/api/v1/auth/sso/session", handler.Session)

	// 1. Session endpoint with active session returns authenticated: true and user apps
	sessReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/sso/session", nil)
	sessReq.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	sessResp, err := app.Test(sessReq)
	if err != nil {
		t.Fatal(err)
	}
	if sessResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", sessResp.StatusCode)
	}
	sessBody, _ := io.ReadAll(sessResp.Body)
	if !strings.Contains(string(sessBody), `"authenticated":true`) || !strings.Contains(string(sessBody), `"code":"silapet"`) {
		t.Fatalf("expected authenticated session with apps, got: %s", string(sessBody))
	}

	// 2. Immediate logout revokes session and redirects without confirmation page
	immReq := httptest.NewRequest(http.MethodGet, "/logout?client_id=klinik-pkp-web&post_logout_redirect_uri="+
		url.QueryEscape("http://klinik-pkp.test:3000/login")+"&immediate=1", nil)
	immReq.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	immResp, err := app.Test(immReq)
	if err != nil {
		t.Fatal(err)
	}
	if immResp.StatusCode != http.StatusSeeOther || immResp.Header.Get("Location") != "http://klinik-pkp.test:3000/login" {
		t.Fatalf("expected 303 redirect to app login, got %d loc=%s", immResp.StatusCode, immResp.Header.Get("Location"))
	}
	if store.revokeCalls != 1 {
		t.Fatalf("expected 1 revoke call, got %d", store.revokeCalls)
	}
	clearedCookie := responseCookie(immResp, browserSSOSessionCookie)
	if clearedCookie == nil || clearedCookie.Value != "" || !clearedCookie.Expires.Before(time.Now()) {
		t.Fatalf("expected cleared session cookie, got %#v", clearedCookie)
	}
}

func TestBrowserSSOSessionCORS(t *testing.T) {
	handler := newHandlerBrowserSSO(t, nil)
	app := fiber.New()
	app.Get("/api/v1/auth/sso/session", handler.Session)
	app.Options("/api/v1/auth/sso/session", handler.Session)

	request := httptest.NewRequest(http.MethodOptions, "/api/v1/auth/sso/session", nil)
	request.Header.Set("Origin", "http://silapet.test:8081")
	response, err := app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 preflight response, got %d", response.StatusCode)
	}
	if got := response.Header.Get("Access-Control-Allow-Origin"); got != "http://silapet.test:8081" {
		t.Fatalf("unexpected allowed origin %q", got)
	}
	if response.Header.Get("Access-Control-Allow-Credentials") != "true" ||
		!strings.Contains(response.Header.Get("Access-Control-Allow-Methods"), http.MethodGet) {
		t.Fatal("session preflight did not allow credentialed GET requests")
	}
}

func TestWidgetAppsRequiresAuthenticationAndFiltersApprovedOnly(t *testing.T) {
	session := &models.BrowserSSOSession{
		ID:         "test-session-id",
		AuthUserID: "auth-user",
		AppUserID:  "app-user",
		ExpiresAt:  time.Now().Add(time.Hour),
	}
	handler, _, _ := newAccountPortalHandler(t, session, nil, []models.PortalApplicationAccess{
		{Code: "silapet", Name: "SILAPET", Status: models.MembershipStatusApproved, HasMembership: true},
		{Code: "klinik_pkp", Name: "Klinik PKP", Status: models.MembershipStatusPending, HasMembership: true},
		{Code: "arsiparis", Name: "Arsiparis", Status: models.MembershipStatusRejected, HasMembership: true},
	})
	app := fiber.New()
	app.Get("/api/v1/auth/apps", handler.PublicApps)
	app.Get("/api/v1/public/apps", handler.PublicApps)

	unauthReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/apps", nil)
	unauthResp, err := app.Test(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated widget apps request, got %d", unauthResp.StatusCode)
	}

	authReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/apps", nil)
	authReq.AddCookie(&http.Cookie{Name: browserSSOSessionCookie, Value: "opaque-session"})
	authResp, err := app.Test(authReq)
	if err != nil {
		t.Fatal(err)
	}
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for authenticated widget apps request, got %d", authResp.StatusCode)
	}
	body, _ := io.ReadAll(authResp.Body)
	raw := string(body)
	if !strings.Contains(raw, `"code":"silapet"`) {
		t.Fatalf("expected approved app silapet in response, got %s", raw)
	}
	if strings.Contains(raw, `"code":"klinik_pkp"`) || strings.Contains(raw, `"code":"arsiparis"`) {
		t.Fatalf("unapproved apps leaked into widget apps response: %s", raw)
	}
	if !strings.Contains(raw, `"profileComplete":false`) ||
		!strings.Contains(raw, `"completeProfileUrl":"/lengkapi-data"`) {
		t.Fatalf("profile completion fields missing from widget apps response: %s", raw)
	}
}

func TestAccountPortalLoginCSPIncludesFrontendOriginForBackendCallbackClient(t *testing.T) {
	handler, _, _ := newAccountPortalHandler(t, nil, nil, nil)
	if err := handler.service.UpsertClient(services.BrowserSSOClient{
		ClientID:               "arsiparis-web",
		ApplicationCode:        models.ApplicationCodeArsiparis,
		AccessPolicy:           services.ApplicationAccessAutoUser,
		IntrospectionSecret:    "12345678901234567890123456789012",
		RedirectURIs:           []string{"http://localhost:8084/api/auth/sso/callback"},
		PostLogoutRedirectURIs: []string{"http://localhost:3004/login"},
	}); err != nil {
		t.Fatalf("upsert arsiparis client: %v", err)
	}
	sealed, err := handler.service.SealAuthorizeRequest(models.BrowserSSOAuthorizeRequest{
		ClientID:            "arsiparis-web",
		RedirectURI:         "http://localhost:8084/api/auth/sso/callback",
		ResponseType:        "code",
		State:               "state-value-1234567890",
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("seal authorize request: %v", err)
	}

	app := fiber.New()
	app.Get("/account/login", handler.PortalLoginPage)
	app.Get("/login", handler.LoginPage)

	for _, path := range []string{"/account/login", "/login"} {
		req := httptest.NewRequest(http.MethodGet, path+"?request="+url.QueryEscape(sealed), nil)
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("%s request failed: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s expected 200, got %d", path, resp.StatusCode)
		}
		csp := resp.Header.Get("Content-Security-Policy")
		want := "form-action 'self' http://localhost:8084 http://localhost:3004;"
		if !strings.Contains(csp, want) {
			t.Fatalf("%s expected CSP containing %q, got %q", path, want, csp)
		}
	}
}
