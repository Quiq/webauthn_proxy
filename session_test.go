package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	util "github.com/Quiq/webauthn_proxy/util"
)

// login completes a login and returns the resulting cookies.
func login(t *testing.T) []*http.Cookie {
	t.Helper()
	w := finishLogin(signLogin(t, setupLogin(t), 0))
	if w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	return w.Result().Cookies()
}

func openLoginPage(redirectURL, ip string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/webauthn/login?redirect_url="+url.QueryEscape(redirectURL), nil)
	r.Host = "wiki.lab.test"
	r.Header.Set("X-Forwarded-Proto", "https")
	if ip != "" {
		r.Header.Set("X-Forwarded-For", ip)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	HandleLogin(w, r)
	return w
}

// A session refused by /webauthn/auth must get the login page, not a redirect back (#11).
func TestLoginPageDoesNotLoop(t *testing.T) {
	cookies := login(t)
	if w := openLoginPage("/app", "", cookies); w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "/app" {
		t.Fatalf("valid session: got %d to %q", w.Code, w.Header().Get("Location"))
	}

	check := func(name string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusOK || w.Header().Get("Location") != "" {
			t.Errorf("%s: got %d to %q, want the login page", name, w.Code, w.Header().Get("Location"))
		}
		if c := w.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
			t.Errorf("%s: expected the session cookie to be expired, got %v", name, c)
		}
	}
	check("changed IP", openLoginPage("/app", "203.0.113.9", cookies))
	configuration.SessionHardTimeoutSeconds = 0
	check("hard timeout", openLoginPage("/app", "", cookies))
}

func TestRedirectAllowed(t *testing.T) {
	setupLogin(t)
	if _, _, err := createWebAuthnClient("https://*.example.com"); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]bool{
		"/":                                true,
		"/app/page?a=1&b=https://x.test#c": true,
		"/my file":                         true,
		"https://admin.lab.test/x":         true,
		"https://app.example.com/x":        true,
		"https://evil.test/x":              false,
		"http://admin.lab.test/x":          false,
		"https://admin.lab.test.evil.test": false,
		"https://admin.lab.test@evil.test": false,
		"https://a@admin.lab.test":         false,
		"//evil.test":                      false,
		"///evil.test":                     false,
		"/\\evil.test":                     false,
		"/\t/evil.test":                    false,
		"https:evil.test":                  false,
		"https:/evil.test":                 false,
		"javascript:alert(1)":              false,
		"evil.test":                        false,
	} {
		if got := redirectAllowed(target); got != want {
			t.Errorf("%q: got %v, want %v", target, got, want)
		}
	}

	// A refused target shows the regular page instead.
	if w := openLoginPage("https://evil.test/x", "", login(t)); w.Code != http.StatusOK || w.Header().Get("Location") != "" {
		t.Errorf("got %d to %q", w.Code, w.Header().Get("Location"))
	}
}

func TestInvalidCookieMeansLoggedOut(t *testing.T) {
	cookies := login(t)

	// Soft timeout. The cookie timestamp has a resolution of one second.
	sessionStores[testOrigin].MaxAge(1)
	time.Sleep(2100 * time.Millisecond)
	if w := send(HandleAuth, "GET", "wiki.lab.test", nil, cookies); w.Code != http.StatusUnauthorized {
		t.Errorf("auth after the soft timeout: got %d", w.Code)
	}

	// Changed secret
	configuration.CookieSessionSecrets = []string{"another-secret-another-secret-00"}
	if _, _, err := createWebAuthnClient(testOrigin); err != nil {
		t.Fatal(err)
	}
	if w := send(HandleAuth, "GET", "wiki.lab.test", nil, cookies); w.Code != http.StatusUnauthorized {
		t.Errorf("auth after changing the secret: got %d", w.Code)
	}
	if w := openLoginPage("/app", "", cookies); w.Code != http.StatusOK {
		t.Errorf("login page after changing the secret: got %d", w.Code)
	}
	if w := send(GetCredentialRequestOptions, "GET", "wiki.lab.test", nil, cookies); w.Code != http.StatusOK {
		t.Errorf("starting a login after changing the secret: got %d", w.Code)
	}
}

// The store must use the configured soft timeout to check cookies.
func TestSoftTimeoutIsConfigured(t *testing.T) {
	key := setupLogin(t)
	configuration.SessionSoftTimeoutSeconds = 1
	if _, _, err := createWebAuthnClient(testOrigin); err != nil {
		t.Fatal(err)
	}
	cookies := finishLogin(signLogin(t, key, 0)).Result().Cookies()
	if w := send(HandleAuth, "GET", "wiki.lab.test", nil, cookies); w.Code != http.StatusOK {
		t.Fatalf("fresh session: got %d", w.Code)
	}
	time.Sleep(2100 * time.Millisecond)
	if w := send(HandleAuth, "GET", "wiki.lab.test", nil, cookies); w.Code != http.StatusUnauthorized {
		t.Errorf("after the soft timeout: got %d", w.Code)
	}
}

func TestGetUserIP(t *testing.T) {
	for remote, want := range map[string]string{
		"192.0.2.1:1234":     "192.0.2.1",
		"[2001:db8::1]:1234": "2001:db8::1",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if got := util.GetUserIP(r); got != want {
			t.Errorf("%s: got %q, want %q", remote, got, want)
		}
	}
}
