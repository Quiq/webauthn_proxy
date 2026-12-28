package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	u "github.com/Quiq/webauthn_proxy/user"
	util "github.com/Quiq/webauthn_proxy/util"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	testRPID   = "lab.test"
	testOrigin = "https://wiki.lab.test"
	testUser   = "alice"
)

var testCredentialID = []byte("test-credential")

// setupLogin configures two origins sharing a cookie secret and a user with a software key.
func setupLogin(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	resetState()
	configuration.RPID = testRPID
	configuration.RPDisplayName = "Lab"
	configuration.UsernameRegex = "^.+$"
	configuration.SessionCookieName = "session"
	configuration.UserCookieName = "username"
	configuration.SessionSoftTimeoutSeconds = 60
	configuration.SessionHardTimeoutSeconds = 60
	configuration.CookieSessionSecrets = []string{"0123456789abcdef0123456789abcdef"}
	for _, origin := range []string{testOrigin, "https://admin.lab.test"} {
		if _, _, err := createWebAuthnClient(origin); err != nil {
			t.Fatal(err)
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]})
	if err != nil {
		t.Fatal(err)
	}
	user := u.NewUser(testUser)
	user.AddCredential(webauthn.Credential{ID: testCredentialID, PublicKey: publicKey})
	users[testUser] = *user
	return key
}

func send(handler http.HandlerFunc, method, host string, body []byte, cookies []*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/?username="+testUser, bytes.NewReader(body))
	r.Host = host
	r.Header.Set("X-Forwarded-Proto", "https")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

// signLogin requests a challenge and signs it, returning everything needed to complete the login.
func signLogin(t *testing.T, key *ecdsa.PrivateKey, counter uint32) ([]byte, []*http.Cookie) {
	t.Helper()
	w := send(GetCredentialRequestOptions, "GET", "wiki.lab.test", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("request options: %d %s", w.Code, w.Body)
	}
	var options struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &options); err != nil {
		t.Fatal(err)
	}

	clientData, _ := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": options.PublicKey.Challenge, "origin": testOrigin,
	})
	rpIDHash := sha256.Sum256([]byte(testRPID))
	authData := append(rpIDHash[:], 0x01) // user present
	authData = binary.BigEndian.AppendUint32(authData, counter)
	clientDataHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(bytes.Clone(authData), clientDataHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	b64 := base64.RawURLEncoding.EncodeToString
	body, _ := json.Marshal(map[string]any{
		"id": b64(testCredentialID), "rawId": b64(testCredentialID), "type": "public-key",
		"response": map[string]string{
			"authenticatorData": b64(authData), "clientDataJSON": b64(clientData), "signature": b64(signature),
		},
	})
	return body, w.Result().Cookies()
}

func finishLogin(body []byte, cookies []*http.Cookie) *httptest.ResponseRecorder {
	return send(ProcessLoginAssertion, "POST", "wiki.lab.test", body, cookies)
}

func TestLoginCannotBeReplayed(t *testing.T) {
	key := setupLogin(t)
	// Counter 0, as sent by synced passkeys, so only the challenge can stop the replay.
	body, cookies := signLogin(t, key, 0)
	if w := finishLogin(body, cookies); w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}

	w := finishLogin(body, cookies)
	if w.Code != http.StatusBadRequest || len(w.Result().Cookies()) != 0 {
		t.Errorf("replay: got %d with cookies %v", w.Code, w.Result().Cookies())
	}

	// Having the cookie re-signed by the registration endpoint must not help.
	refreshed := send(GetCredentialCreationOptions, "GET", "wiki.lab.test", nil, cookies).Result().Cookies()
	if len(refreshed) == 0 {
		t.Fatal("expected a refreshed cookie")
	}
	if w := finishLogin(body, refreshed); w.Code != http.StatusBadRequest {
		t.Errorf("replay with refreshed cookie: got %d", w.Code)
	}

	// Neither must a restart, which loses the record of used challenges.
	usedChallenges = make(map[string]time.Time)
	startTime = time.Now()
	if w := finishLogin(body, cookies); w.Code != http.StatusBadRequest {
		t.Errorf("replay after restart: got %d", w.Code)
	}

	// The user can still log in again.
	if w := finishLogin(signLogin(t, key, 0)); w.Code != http.StatusOK {
		t.Errorf("second login: %d %s", w.Code, w.Body)
	}
}

// Run with -race: only one of many concurrent replays may succeed.
func TestLoginConcurrentReplay(t *testing.T) {
	key := setupLogin(t)
	body, cookies := signLogin(t, key, 0)
	codes := make([]int, 50)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Go(func() { codes[i] = finishLogin(body, cookies).Code })
	}
	wg.Wait()
	succeeded := 0
	for _, code := range codes {
		if code == http.StatusOK {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Errorf("expected 1 successful login, got %d", succeeded)
	}
}

func TestExpiredChallengeIsBadRequest(t *testing.T) {
	setupLogin(t)
	for key, handler := range map[string]http.HandlerFunc{
		"authentication": ProcessLoginAssertion,
		"registration":   ProcessRegistrationAttestation,
	} {
		r := httptest.NewRequest("GET", "/", nil)
		w := httptest.NewRecorder()
		session, err := sessionStores[testOrigin].Get(r, configuration.SessionCookieName)
		if err != nil {
			t.Fatal(err)
		}
		data := &webauthn.SessionData{Challenge: "x", Expires: time.Now().Add(-time.Second)}
		if err := util.SaveWebauthnSession(session, key, data, r, w); err != nil {
			t.Fatal(err)
		}
		if got := send(handler, "POST", "wiki.lab.test", nil, w.Result().Cookies()); got.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", key, got.Code)
		}
	}
}

func TestConsumeChallengeExpiry(t *testing.T) {
	resetState()
	startTime = time.Now().Add(-time.Hour)
	usedChallenges["old"] = time.Now().Add(-time.Second)

	if err := consumeChallenge("expired", time.Now().Add(-time.Second)); err == nil {
		t.Error("expected an expired challenge to be refused")
	}
	if err := consumeChallenge("no expiry", time.Time{}); err == nil {
		t.Error("expected a challenge without expiry to be refused")
	}
	if err := consumeChallenge("valid", time.Now().Add(ceremonyTimeout)); err != nil {
		t.Error(err)
	}
	if len(usedChallenges) != 1 {
		t.Errorf("expected only the valid challenge to be kept, got %v", usedChallenges)
	}
}

func TestSignCounterIsRemembered(t *testing.T) {
	key := setupLogin(t)
	for _, step := range []struct {
		counter uint32
		want    int
	}{
		{5, http.StatusOK},
		{5, http.StatusBadRequest},
		{4, http.StatusBadRequest},
		{6, http.StatusOK}, // a refused login must not lock the user out
	} {
		if w := finishLogin(signLogin(t, key, step.counter)); w.Code != step.want {
			t.Errorf("counter %d: got %d, want %d", step.counter, w.Code, step.want)
		}
	}
}

func TestSessionIsBoundToOrigin(t *testing.T) {
	key := setupLogin(t)
	w := finishLogin(signLogin(t, key, 0))
	if w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	cookies := w.Result().Cookies()

	for _, step := range []struct {
		host, cookieDomain string
		want               int
	}{
		{"wiki.lab.test", "", http.StatusOK},
		{"admin.lab.test", "", http.StatusUnauthorized},
		{"admin.lab.test", "lab.test", http.StatusOK},
	} {
		configuration.CookieDomain = step.cookieDomain
		if w := send(HandleAuth, "GET", step.host, nil, cookies); w.Code != step.want {
			t.Errorf("%s with cookieDomain %q: got %d, want %d", step.host, step.cookieDomain, w.Code, step.want)
		}
	}
}
