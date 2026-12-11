package services

import "testing"

func TestApplicationLaunchURL(t *testing.T) {
	for _, host := range []string{"https://app.example", "http://localhost:3001", "http://silapet.test:3001"} {
		for _, code := range []string{"silapet", "klinik_pkp", "arsiparis", "kompu", "sijabu"} {
			want := host + "/api/auth/sso/start"
			if code == "sijabu" {
				want = host + "/?sso=1"
			}
			if got := applicationLaunchURL(code, host+"/old?x=1"); got != want {
				t.Errorf("%s: got %s, want %s", code, got, want)
			}
		}
	}
	if got := applicationLaunchURL("external", "https://other.example/custom"); got != "https://other.example/custom" {
		t.Fatal(got)
	}
}

func TestMetadataEditPreservesManagedClientConfiguration(t *testing.T) {
	config := BrowserSSOClient{ClientID: "silapet-web", ApplicationCode: "silapet",
		IntrospectionSecret: "original-secret-at-least-32-characters", RedirectURIs: []string{"http://localhost:3001/auth/sso/callback"},
		PostLogoutRedirectURIs: []string{"http://localhost:3001/login"}}
	clients, err := buildBrowserSSOClientRegistry([]BrowserSSOClient{config})
	if err != nil {
		t.Fatal(err)
	}
	s := &BrowserSSOService{clients: clients}
	original := clients[config.ClientID]
	config.IntrospectionSecret = "replacement-secret-at-least-32-characters"
	config.RedirectURIs = []string{"https://prod.example/auth/sso/callback"}
	config.PostLogoutRedirectURIs = []string{"https://prod.example/"}
	if err := s.UpsertClient(config); err != nil {
		t.Fatal(err)
	}
	got := s.clients[config.ClientID]
	if got.secretHash != original.secretHash {
		t.Fatal("metadata edit rotated the service secret")
	}
	if _, ok := got.redirectURIs["http://localhost:3001/auth/sso/callback"]; !ok {
		t.Fatal("metadata edit replaced environment callback")
	}
	if err := s.ValidatePostLogoutRedirect(config.ClientID, "http://localhost:3001/"); err != nil {
		t.Fatal(err)
	}
	if err := s.ValidatePostLogoutRedirect(config.ClientID, "https://evil.example/"); err == nil {
		t.Fatal("accepted unregistered origin")
	}
	portal := &AccountPortalService{metadata: map[string]accountPortalApplicationMetadata{"silapet": {LaunchURL: "http://localhost:8081/api/auth/sso/start"}}}
	if err := portal.RegisterApplication("silapet", "New name", "", "https://prod.example/"); err != nil {
		t.Fatal(err)
	}
	if got := portal.ConfiguredLaunchURL("silapet"); got != "http://localhost:8081/api/auth/sso/start" {
		t.Fatal(got)
	}
}
