package services

import "net/url"

// ManagedApplication keeps the five integrated apps on the environment's SSO entrypoints.
func ManagedApplication(code string) bool {
	switch code {
	case "silapet", "klinik_pkp", "arsiparis", "kompu", "sijabu":
		return true
	}
	return false
}

func applicationLaunchURL(code, value string) string {
	if !ManagedApplication(code) {
		return value
	}
	u, err := url.Parse(value)
	if err != nil || !validPortalLaunchURL(value) {
		return value
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment = "/api/auth/sso/start", "", "", ""
	if code == "sijabu" {
		u.Path, u.RawQuery = "/", "sso=1"
	}
	return u.String()
}
