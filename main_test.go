package main

import (
	"fmt"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	u "github.com/Quiq/webauthn_proxy/user"
	util "github.com/Quiq/webauthn_proxy/util"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/sessions"
)

func resetState() {
	configuration = Configuration{}
	users = make(map[string]u.User)
	registrations = make(map[string]u.User)
	registrationTimes = make(map[string]time.Time)
	webAuthns = make(map[string]*webauthn.WebAuthn)
	sessionStores = make(map[string]*sessions.CookieStore)
	loginVerifications = make(map[string]*LoginVerification)
	usedChallenges = make(map[string]time.Time)
	startTime = time.Now()
	logger = util.SetupLogging("webauthn_proxy", "info")
}

func TestWildcardOrigins(t *testing.T) {
	resetState()

	if _, _, err := createWebAuthnClient("https://*.example.com"); err != nil {
		t.Fatal(err)
	}

	for host, wantAllowed := range map[string]bool{
		"app.example.com": true,
		"example.com":     false,
		"a.b.example.com": false,
		"app.example.org": false,
		"App.Example.com": true,
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = host
		r.Header.Set("X-Forwarded-Proto", "https")

		_, _, err := checkOrigin(r)
		allowed := (err == nil)
		if allowed != wantAllowed {
			t.Errorf("%s: wantAllowed=%v, allowed=%v", host, wantAllowed, allowed)
		}
	}
}

func TestValidateWildcardOrigin(t *testing.T) {
	for origin, wantValid := range map[string]bool{
		"https://service.example.com": true, // not a wildcard, left alone
		"https://192.168.0.123":       true, // not a wildcard, left alone
		"https://*.example.com":       true,
		"http://*.example.com:8080":   true,
		"https://app*.example.com":    false,
		"https://*":                   false,
		"https://*.":                  false,
		"https://*.*.example.com":     false,
		"https://a.*.example.com":     false,
		"https://*.example.com/path":  false,
		"https://*.Example.com":       false,
		"ftp://*.example.com":         false,
		"*.example.com":               false,
	} {
		err := validateWildcardOrigin(origin)
		if valid := (err == nil); valid != wantValid {
			t.Errorf("%s: wantValid=%v, valid=%v (err: %v)", origin, wantValid, valid, err)
		}
	}
}

// Run with -race: concurrent wildcard origins checks must not corrupt shared maps.
func TestWildcardOriginsConcurrent(t *testing.T) {
	resetState()

	if _, _, err := createWebAuthnClient("https://*.example.com"); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()

			host := fmt.Sprintf("sub%d.example.com", i)

			r := httptest.NewRequest("GET", "/", nil)
			r.Host = host
			r.Header.Set("X-Forwarded-Proto", "https")

			_, store, err := checkOrigin(r)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if store == nil {
				t.Errorf("nil session store for host %s", host)
			}
		}(i)
	}
	wg.Wait()
}

// Run with -race: concurrent unauthenticated registrations must not corrupt shared maps.
func TestConcurrentRegistrations(t *testing.T) {
	resetState()
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("user%d", i)
			if _, err := getOrCreateRegistrant(name); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			lookupUserOrRegistrant(name)
			findCredentialOwner([]byte("x"))
		}(i)
	}
	wg.Wait()
	if len(registrations) != 200 {
		t.Fatalf("expected 200 registrations, got %d", len(registrations))
	}
}

func TestPendingRegistrationsCapAndExpiry(t *testing.T) {
	resetState()
	for i := range maxPendingRegistrations {
		if _, err := getOrCreateRegistrant(fmt.Sprintf("u%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := getOrCreateRegistrant("overflow"); err == nil {
		t.Fatal("expected cap error")
	}
	// Existing registrants are still served at the cap.
	if _, err := getOrCreateRegistrant("u1"); err != nil {
		t.Fatal(err)
	}
	// Expired entries are pruned to make room.
	for name := range registrationTimes {
		registrationTimes[name] = time.Now().Add(-2 * registrationTTL)
	}
	if _, err := getOrCreateRegistrant("overflow"); err != nil {
		t.Fatalf("expected expired entries to be pruned: %v", err)
	}
	if len(registrations) != 1 {
		t.Fatalf("expected 1 registration after prune, got %d", len(registrations))
	}
}
