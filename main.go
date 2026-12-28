package main

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	u "github.com/Quiq/webauthn_proxy/user"
	util "github.com/Quiq/webauthn_proxy/util"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/sessions"
	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
)

type Configuration struct {
	RPDisplayName string   // Relying party display name
	RPID          string   // Relying party ID
	RPOrigins     []string // Relying party origin

	// Note: enabling this can be risky as it allows anyone to add themselves to the proxy.
	// Only enable test mode during testing!
	TestMode bool

	UserVerificationRequired  bool
	ServerAddress             string
	ServerPort                string
	SessionSoftTimeoutSeconds int
	SessionHardTimeoutSeconds int
	SessionCookieName         string
	UserCookieName            string
	UsernameRegex             string
	CookieSecure              bool
	CookieDomain              string
	CidrNetworks              map[string][]string

	CookieSessionSecrets []string `mapstructure:"cookie_session_secrets"`
}

type WebAuthnMessage struct {
	Message string
}

type VerificationSuccess struct {
	Status      string `json:"status"`
	MatchMethod string `json:"match_method"`
	WebAuthnIP  string `json:"webauthn_ip,omitempty"`
	UserIP      string `json:"user_ip,omitempty"`
	NetworkName string `json:"network_name,omitempty"`
	MatchedCIDR string `json:"matched_cidr,omitempty"`
}

type RegistrationSuccess struct {
	Message string
	Data    string
}

type LoginVerification struct {
	IPAddr    string
	LoginTime time.Time
}

const (
	AuthenticatedUsernameHeader = "X-Authenticated-User"
	loginVerificationInterval   = 5 * time.Minute
	ceremonyTimeout             = 5 * time.Minute
	registrationTTL             = 15 * time.Minute
	maxPendingRegistrations     = 1000
	staticPath                  = "static/"
	maxHeaderBytes              = 64 << 10
	maxBodyBytes                = 256 << 10
)

var (
	configuration     Configuration
	loginError        WebAuthnMessage
	cookieError       WebAuthnMessage
	registrationError WebAuthnMessage
	authError         WebAuthnMessage
	users             map[string]u.User
	registrations     map[string]u.User
	registrationTimes map[string]time.Time
	// usedChallenges holds the challenges of completed logins until they expire.
	usedChallenges map[string]time.Time
	// startTime is used to refuse challenges issued before this process started,
	// as the record of used ones does not survive a restart.
	startTime = time.Now()
	// stateMu guards users, registrations, registrationTimes, loginVerifications and
	// usedChallenges, which are mutated while serving concurrent requests.
	stateMu            sync.Mutex
	webAuthns          map[string]*webauthn.WebAuthn
	sessionStores      map[string]*sessions.CookieStore
	loginVerifications map[string]*LoginVerification
	logger             *logrus.Entry
)

func main() {
	var (
		genSecretFlag, versionFlag bool
		loggingLevel               string
	)
	flag.StringVar(&loggingLevel, "log-level", "info", "logging level")
	flag.BoolVar(&genSecretFlag, "generate-secret", false, "generate a random string suitable as a cookie secret")
	flag.BoolVar(&versionFlag, "version", false, "show version")
	flag.Parse()
	logger = util.SetupLogging("webauthn_proxy", loggingLevel)

	if genSecretFlag {
		fmt.Println(util.GenChallenge())
		return
	} else if versionFlag {
		fmt.Println(version)
		return
	}

	var err error
	// Standard error messages
	loginError = WebAuthnMessage{Message: "Unable to login"}
	cookieError = WebAuthnMessage{Message: "Missing or invalid session cookie"}
	registrationError = WebAuthnMessage{Message: "Error during registration"}
	authError = WebAuthnMessage{Message: "Unauthenticated"}

	users = make(map[string]u.User)
	registrations = make(map[string]u.User)
	registrationTimes = make(map[string]time.Time)
	webAuthns = make(map[string]*webauthn.WebAuthn)
	sessionStores = make(map[string]*sessions.CookieStore)
	loginVerifications = make(map[string]*LoginVerification)
	usedChallenges = make(map[string]time.Time)

	// Set configuration defaults
	viper.SetDefault("configpath", "./config")
	viper.SetEnvPrefix("webauthn_proxy")
	viper.BindEnv("configpath")

	viper.SetDefault("rpdisplayname", "MyCompany")
	viper.SetDefault("rpid", "localhost")
	viper.SetDefault("rporigins", []string{})
	viper.SetDefault("testmode", false)
	viper.SetDefault("userverificationrequired", false)
	viper.SetDefault("serveraddress", "0.0.0.0")
	viper.SetDefault("serverport", "8080")
	viper.SetDefault("sessionsofttimeoutseconds", 28800)
	viper.SetDefault("sessionhardtimeoutseconds", 86400)
	viper.SetDefault("sessioncookiename", "webauthn-proxy-session")
	viper.SetDefault("usercookiename", "webauthn-proxy-username")
	viper.SetDefault("usernameregex", "^.+$")
	viper.SetDefault("cookiesecure", true)
	viper.SetDefault("cookiedomain", "")

	configpath := viper.GetString("configpath")

	// Read configuration from all the YAML files
	userCredentials, err := loadConfiguration(configpath, logger)
	if err != nil {
		logger.Fatalf("Unable to load configuration: %s", err)
	}
	if err = viper.Unmarshal(&configuration); err != nil {
		logger.Fatalf("Unable to unmarshal Viper configuration: %s", err)
	}

	// Do not log cookie secrets
	debugConfiguration := configuration
	debugConfiguration.CookieSessionSecrets = nil
	logger.Debugf("Configuration (cookie secrets omitted): %+v\n", debugConfiguration)

	// Ensure that session soft timeout <= hard timeout
	if configuration.SessionSoftTimeoutSeconds < 1 {
		logger.Fatalf("Invalid session soft timeout of %d, must be > 0", configuration.SessionSoftTimeoutSeconds)
	} else if configuration.SessionHardTimeoutSeconds < 1 {
		logger.Fatalf("Invalid session hard timeout of %d, must be > 0", configuration.SessionHardTimeoutSeconds)
	} else if configuration.SessionHardTimeoutSeconds < configuration.SessionSoftTimeoutSeconds {
		logger.Fatal("Invalid session hard timeout, must be > session soft timeout")
	}

	if len(configuration.CookieSessionSecrets) == 0 {
		logger.Warnf("You did not set any cookie_session_secrets in your configuration files.")
		logger.Warnf("So it will be dynamic and your cookie sessions will not persist proxy restart.")
		logger.Warnf("Generate one using `-generate-secret` flag and add it to a YAML file in %s.", configpath)
	}
	if len(configuration.CookieSessionSecrets) > 0 && configuration.CookieSessionSecrets[0] == "your-own-cookie-secret" {
		logger.Warnf("You did not set any valid cookie_session_secrets in your configuration files.")
		logger.Fatalf("Generate one using `-generate-secret` flag and add it to a YAML file in %s.", configpath)
	}

	for username, credential := range userCredentials {
		unmarshaledUser, err := u.UnmarshalUser(credential)
		if err != nil {
			logger.Fatalf("Error unmarshalling user credential %s: %s", username, err)
		}
		if username != unmarshaledUser.Name {
			logger.Fatalf("Credentials for user %s are designated for another one %s", username, unmarshaledUser.Name)
		}
		users[username] = *unmarshaledUser
		if logrus.GetLevel() == logrus.DebugLevel {
			util.PrettyPrint(unmarshaledUser)
		}
	}

	// Print the effective config.
	fmt.Println()
	fmt.Printf("Relying Party Display Name: %s\n", configuration.RPDisplayName)
	fmt.Printf("Relying Party ID: %s\n", configuration.RPID)
	fmt.Printf("Relying Party Origins: %v\n", configuration.RPOrigins)
	fmt.Printf("Test Mode: %v\n", configuration.TestMode)
	fmt.Printf("Server Address: %s\n", configuration.ServerAddress)
	fmt.Printf("Server Port: %s\n", configuration.ServerPort)
	fmt.Printf("Session Soft Timeout: %d\n", configuration.SessionSoftTimeoutSeconds)
	fmt.Printf("Session Hard Timeout: %d\n", configuration.SessionHardTimeoutSeconds)
	fmt.Printf("Session Cookie Name: %s\n", configuration.SessionCookieName)
	fmt.Printf("User Cookie Name: %s\n", configuration.UserCookieName)
	fmt.Printf("Username Regex: %s\n", configuration.UsernameRegex)
	fmt.Printf("Cookie secure: %v\n", configuration.CookieSecure)
	fmt.Printf("Cookie domain: %s\n", configuration.CookieDomain)
	fmt.Printf("Cookie secrets: %d\n", len(configuration.CookieSessionSecrets))
	fmt.Printf("User credentials: %d\n", len(users))
	fmt.Println()
	if configuration.TestMode {
		fmt.Printf("Warning!!! Test Mode enabled! This is not safe for production!\n\n")
	}

	// The list of relying party origins is a strict allow-list. Never derive it from
	// request headers, as those are user-controllable and would allow origin spoofing.
	if len(configuration.RPOrigins) == 0 {
		logger.Fatal("Configuration error: 'rpOrigins' cannot be empty, configure at least one valid origin")
	}
	// Create one Webauthn config / Session store per origin.
	for _, origin := range configuration.RPOrigins {
		if err := validateWildcardOrigin(origin); err != nil {
			logger.Fatalf("Configuration error: %s", err)
		}
		if _, _, err := createWebAuthnClient(origin); err != nil {
			logger.Fatalf("Failed to create WebAuthn from config: %s", err)
		}
	}

	util.CookieSecure = configuration.CookieSecure
	util.CookieDomain = configuration.CookieDomain
	r := http.NewServeMux()
	fileServer := http.FileServer(http.Dir("./static"))
	r.Handle("/webauthn/static/", http.StripPrefix("/webauthn/static/", fileServer))
	r.HandleFunc("/", HandleIndex)
	r.HandleFunc("/webauthn/login", HandleLogin)
	r.HandleFunc("/webauthn/login/get_credential_request_options", GetCredentialRequestOptions)
	r.HandleFunc("/webauthn/login/process_login_assertion", ProcessLoginAssertion)
	r.HandleFunc("/webauthn/register", HandleRegister)
	r.HandleFunc("/webauthn/register/get_credential_creation_options", GetCredentialCreationOptions)
	r.HandleFunc("/webauthn/register/process_registration_attestation", ProcessRegistrationAttestation)
	r.HandleFunc("/webauthn/auth", HandleAuth)
	r.HandleFunc("/webauthn/verify", HandleVerify)
	r.HandleFunc("/webauthn/logout", HandleLogout)

	listenAddress := fmt.Sprintf("%s:%s", configuration.ServerAddress, configuration.ServerPort)
	logger.Infof("Starting server at %s", listenAddress)
	server := &http.Server{
		Addr:              listenAddress,
		Handler:           http.MaxBytesHandler(r, maxBodyBytes),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	logger.Fatal(server.ListenAndServe())
}

// Root page
func HandleIndex(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/webauthn/login", http.StatusTemporaryRedirect)
}

// /webauthn/auth - Check if user has an authenticated session
// This endpoint can be used for internal nginx checks.
// Also this endpoint prolongs the user session by soft limit interval.
func HandleAuth(w http.ResponseWriter, r *http.Request) {
	_, sessionStore, err := checkOrigin(r)
	if err != nil {
		logger.Errorf("Error validating origin: %s", err)
		util.JSONResponse(w, authError, http.StatusBadRequest)
		return
	}

	session, err := getSession(sessionStore, r)
	if err != nil {
		logger.Errorf("Error getting session from session store during user auth handler: %s", err)
		util.JSONResponse(w, authError, http.StatusInternalServerError)
		return
	}

	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		util.JSONResponse(w, authError, http.StatusUnauthorized)
		return
	}
	username, _ := session.Values["authenticated_user"].(string)
	if err := validateSession(session, r); err != nil {
		logger.Infof("Expiring user %s session: %s", username, err)
		util.ExpireWebauthnSession(session, r, w)
		util.JSONResponse(w, authError, http.StatusUnauthorized)
		return
	}

	// Update the session to reset the soft timeout
	session.Save(r, w)
	w.Header().Set(AuthenticatedUsernameHeader, username)
	util.JSONResponse(w, WebAuthnMessage{Message: "OK"}, http.StatusOK)
}

// /webauthn/login - Show authenticated page or serve up login page
func HandleLogin(w http.ResponseWriter, r *http.Request) {
	_, sessionStore, err := checkOrigin(r)
	if err != nil {
		logger.Errorf("Error validating origin: %s", err)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	session, err := getSession(sessionStore, r)
	if err != nil {
		logger.Errorf("Error getting session from session store during login handler: %s", err)
		util.JSONResponse(w, cookieError, http.StatusInternalServerError)
		return
	}

	// Prevents html caching because this page serves two different pages.
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, post-check=0, pre-check=0")
	auth, _ := session.Values["authenticated"].(bool)
	if auth {
		// Apply the same checks as /webauthn/auth. Otherwise a session refused there would be
		// taken as a valid one here and the user would be redirected back and forth forever.
		if err := validateSession(session, r); err != nil {
			logger.Infof("Expiring session on the login page: %s", err)
			util.ExpireWebauthnSession(session, r, w)
			auth = false
		}
	}
	if !auth {
		content, err := os.ReadFile(filepath.Join(staticPath, "login.html"))
		if err != nil {
			util.JSONResponse(w, loginError, http.StatusNotFound)
			return
		}
		content = []byte(strings.Replace(string(content), configuration.UserCookieName, configuration.UserCookieName, 1))
		reader := bytes.NewReader(content)
		http.ServeContent(w, r, "", time.Time{}, reader)
		return
	}

	if redirectUrl := r.URL.Query().Get("redirect_url"); redirectUrl != "" {
		if redirectAllowed(redirectUrl) {
			http.Redirect(w, r, redirectUrl, http.StatusTemporaryRedirect)
			return
		}
		logger.Warnf("Ignoring redirect_url %q, it is neither a local path nor one of rpOrigins", redirectUrl)
	}
	http.ServeFile(w, r, filepath.Join(staticPath, "authenticated.html"))
}

// /webauthn/logout - Logout page
func HandleLogout(w http.ResponseWriter, r *http.Request) {
	_, sessionStore, err := checkOrigin(r)
	if err != nil {
		logger.Errorf("Error validating origin: %s", err)
		util.JSONResponse(w, authError, http.StatusBadRequest)
		return
	}

	session, err := getSession(sessionStore, r)
	if err == nil {
		util.ExpireWebauthnSession(session, r, w)
	}
	http.Redirect(w, r, "/webauthn/login", http.StatusTemporaryRedirect)
}

// /webauthn/verify - one-time verification if user has recently authenticated, useful as 2FA check.
func HandleVerify(w http.ResponseWriter, r *http.Request) {
	_, _, err := checkOrigin(r)
	if err != nil {
		logger.Errorf("Error validating origin: %s", err)
		util.JSONResponse(w, authError, http.StatusBadRequest)
		return
	}

	username := r.URL.Query().Get("username")
	userIP := r.URL.Query().Get("ip")
	if result := consumeVerification(username, userIP); result != nil {
		util.JSONResponse(w, result, http.StatusOK)
		return
	}
	util.JSONResponse(w, authError, http.StatusUnauthorized)
}

// consumeVerification atomically checks and (on success) consumes the one-time login
// verification for the user. Returns nil if there is no valid match.
func consumeVerification(username, userIP string) *VerificationSuccess {
	stateMu.Lock()
	defer stateMu.Unlock()

	data, exists := loginVerifications[username]
	if !exists {
		return nil
	}
	// Check whether this is within last 5 min.
	if data.LoginTime.Add(loginVerificationInterval).Before(time.Now()) {
		delete(loginVerifications, username)
		return nil
	}
	webAuthnIPStr := data.IPAddr
	// Check for exact IP match first
	if webAuthnIPStr == userIP {
		delete(loginVerifications, username)
		logger.Infof("User %s verified successfully with exact IP match from %s", username, userIP)
		return &VerificationSuccess{Status: "OK", MatchMethod: "exact"}
	}

	// If exact match fails, check for cidr_network CIDR match
	parsedWebAuthnIP := net.ParseIP(webAuthnIPStr)
	parsedUserIP := net.ParseIP(userIP)
	if parsedWebAuthnIP != nil && parsedUserIP != nil {
		for networkName, cidrs := range configuration.CidrNetworks {
			for _, cidrStr := range cidrs {
				_, ipNet, err := net.ParseCIDR(cidrStr)
				if err != nil {
					logger.Warnf("Invalid CIDR in config for %s: %s", networkName, cidrStr)
					continue
				}
				if ipNet.Contains(parsedWebAuthnIP) && ipNet.Contains(parsedUserIP) {
					delete(loginVerifications, username)
					logger.Infof("User %s verified successfully with CIDR match: WebAuthnIP=%s, UserIP=%s, Network=%s, CIDR=%s",
						username, webAuthnIPStr, userIP, networkName, cidrStr)
					return &VerificationSuccess{
						Status:      "OK",
						MatchMethod: "cidr",
						WebAuthnIP:  webAuthnIPStr,
						UserIP:      userIP,
						NetworkName: networkName,
						MatchedCIDR: cidrStr,
					}
				}
			}
		}
	}

	// both checks failed
	logger.Warnf("User %s failed verification: auth IP %s, validating IP %s. No exact or CIDR match found.", username, webAuthnIPStr, userIP)
	return nil
}

// /webauthn/register - Serve up registration page
func HandleRegister(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, filepath.Join(staticPath, "register.html"))
}

/*
/webauthn/login/get_credential_request_options -
Step 1 of the login process, get credential request options for the user
*/
func GetCredentialRequestOptions(w http.ResponseWriter, r *http.Request) {
	webAuthn, sessionStore, err := checkOrigin(r)
	if err != nil {
		logger.Errorf("Error validating origin: %s", err)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	username, err := util.GetUsername(r, configuration.UsernameRegex)
	if err != nil {
		logger.Errorf("Error getting username: %s", err)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	user, exists := lookupUser(username)
	if !exists {
		logger.Warnf("User %s does not exist", username)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	// Begin the login process
	// Begin the login process
	var loginOptions []webauthn.LoginOption
	if configuration.UserVerificationRequired {
		loginOptions = append(loginOptions, webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	options, sessionData, err := webAuthn.BeginLogin(user, loginOptions...)
	if err != nil {
		logger.Errorf("Error beginning the login process: %s", err)
		util.JSONResponse(w, loginError, http.StatusInternalServerError)
		return
	}

	// Store Webauthn session data
	session, err := getSession(sessionStore, r)
	if err != nil {
		logger.Errorf("Error getting session from session store during login: %s", err)
		util.JSONResponse(w, loginError, http.StatusInternalServerError)
		return
	}

	err = util.SaveWebauthnSession(session, "authentication", sessionData, r, w)
	if err != nil {
		logger.Errorf("Error saving Webauthn session during login: %s", err)
		util.JSONResponse(w, loginError, http.StatusInternalServerError)
		return
	}

	util.JSONResponse(w, options, http.StatusOK)
}

/*
/webauthn/login/process_login_assertion -
Step 2 of the login process, process the assertion from the client authenticator
*/
func ProcessLoginAssertion(w http.ResponseWriter, r *http.Request) {
	webAuthn, sessionStore, err := checkOrigin(r)
	if err != nil {
		logger.Errorf("Error validating origin: %s", err)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	username, err := util.GetUsername(r, configuration.UsernameRegex)
	if err != nil {
		logger.Errorf("Error getting username: %s", err)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	user, exists := lookupUser(username)
	if !exists {
		logger.Errorf("User %s does not exist", username)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	// Load the session data
	session, err := getSession(sessionStore, r)
	if err != nil {
		logger.Errorf("Error getting session from session store during login: %s", err)
		util.JSONResponse(w, loginError, http.StatusInternalServerError)
		return
	}

	sessionData, err := util.FetchWebauthnSession(session, "authentication", r)
	if err != nil {
		logger.Errorf("Error getting Webauthn session during login: %s", err)
		util.JSONResponse(w, loginError, http.StatusInternalServerError)
		return
	}

	// Checked here as well to tell an expired challenge from a server error
	if !time.Now().Before(sessionData.Expires) {
		logger.Warnf("Refusing login for user %s, the challenge has expired", username)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	cred, err := webAuthn.FinishLogin(user, sessionData, r)
	if err != nil {
		logger.Errorf("Error finishing Webauthn login: %s", err)
		util.JSONResponse(w, loginError, http.StatusInternalServerError)
		return
	}

	// Check for cloned authenticators
	if cred.Authenticator.CloneWarning {
		logger.Errorf("Error. Authenticator for %s appears to be cloned, failing login", username)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	// A challenge is good for one login only, otherwise a captured request could be replayed
	if err := consumeChallenge(sessionData.Challenge, sessionData.Expires); err != nil {
		logger.Errorf("Refusing login for user %s from %s: %s", username, util.GetUserIP(r), err)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	// Increment sign counter on user to help avoid clones
	if err := updateSignCount(username, cred.ID, cred.Authenticator.SignCount); err != nil {
		logger.Errorf("Error incrementing sign counter on user authenticator: %s", err)
		util.JSONResponse(w, loginError, http.StatusBadRequest)
		return
	}

	// Set user as authenticated
	userIP := util.GetUserIP(r)
	stateMu.Lock()
	loginVerifications[username] = &LoginVerification{IPAddr: userIP, LoginTime: time.Now()}
	stateMu.Unlock()
	// session cookie
	session.Values["authenticated"] = true
	session.Values["authenticated_user"] = username
	session.Values["authenticated_time"] = time.Now().Unix()
	session.Values["authenticated_ip"] = userIP
	session.Values["authenticated_origin"] = requestOrigin(r)
	session.Save(r, w)
	// username cookie
	ck := http.Cookie{
		Name:    configuration.UserCookieName,
		Domain:  configuration.CookieDomain,
		Path:    "/",
		Value:   username,
		Expires: time.Now().AddDate(1, 0, 0), // 1 year
		Secure:  configuration.CookieSecure,
	}
	http.SetCookie(w, &ck)
	logger.Infof("User %s authenticated successfully from %s", username, userIP)
	util.JSONResponse(w, WebAuthnMessage{Message: "Authentication Successful"}, http.StatusOK)
}

/*
/webauthn/register/get_credential_creation_options -
Step 1 of the registration process, get credential creation options
*/
func GetCredentialCreationOptions(w http.ResponseWriter, r *http.Request) {
	webAuthn, sessionStore, err := checkOrigin(r)
	if err != nil {
		logger.Errorf("Error validating origin: %s", err)
		util.JSONResponse(w, registrationError, http.StatusBadRequest)
		return
	}

	username, err := util.GetUsername(r, configuration.UsernameRegex)
	if err != nil {
		logger.Errorf("Error getting username: %s", err)
		util.JSONResponse(w, registrationError, http.StatusBadRequest)
		return
	}

	// We allow a user to register multiple time with different authenticators.
	// First check if they are an existing user
	user, err := getOrCreateRegistrant(username)
	if err != nil {
		logger.Errorf("Error creating registrant %s: %s", username, err)
		util.JSONResponse(w, registrationError, http.StatusServiceUnavailable)
		return
	}

	// Generate PublicKeyCredentialCreationOptions, session data}
	var registrationOptions []webauthn.RegistrationOption
	registrationOptions = append(registrationOptions, user.UserRegistrationOptions)

	if configuration.UserVerificationRequired {
		registrationOptions = append(registrationOptions, func(options *protocol.PublicKeyCredentialCreationOptions) error {
			options.AuthenticatorSelection.UserVerification = protocol.VerificationRequired
			return nil
		})
	}

	options, sessionData, err := webAuthn.BeginRegistration(user, registrationOptions...)

	if err != nil {
		logger.Errorf("Error beginning Webauthn registration: %s", err)
		util.JSONResponse(w, registrationError, http.StatusInternalServerError)
		return
	}

	// Store session data as marshaled JSON
	session, err := getSession(sessionStore, r)
	if err != nil {
		logger.Errorf("Error getting session from session store during registration: %s", err)
		util.JSONResponse(w, registrationError, http.StatusInternalServerError)
		return
	}

	if err = util.SaveWebauthnSession(session, "registration", sessionData, r, w); err != nil {
		logger.Errorf("Error saving Webauthn session during registration: %s", err)
		util.JSONResponse(w, registrationError, http.StatusInternalServerError)
		return
	}

	util.JSONResponse(w, options, http.StatusOK)
}

/*
/webauthn/register/process_registration_attestation -
Step 2 of the registration process, process the attestation (new credential) from the client authenticator
*/
func ProcessRegistrationAttestation(w http.ResponseWriter, r *http.Request) {
	webAuthn, sessionStore, err := checkOrigin(r)
	if err != nil {
		logger.Errorf("Error validating origin: %s", err)
		util.JSONResponse(w, registrationError, http.StatusBadRequest)
		return
	}

	username, err := util.GetUsername(r, configuration.UsernameRegex)
	if err != nil {
		logger.Errorf("Error getting username: %s", err)
		util.JSONResponse(w, registrationError, http.StatusBadRequest)
		return
	}

	// First check if they are an existing user
	user, exists := lookupUserOrRegistrant(username)
	if !exists {
		// Somethings wrong here. We made it here without the registrant going
		// through GetCredentialCreationOptions. Fail this request.
		logger.Errorf("Registrant %s skipped GetCredentialCreationOptions step, failing registration", username)
		util.JSONResponse(w, registrationError, http.StatusBadRequest)
		return
	}

	// Load the session data
	session, err := getSession(sessionStore, r)
	if err != nil {
		logger.Errorf("Error getting session from session store during registration: %s", err)
		util.JSONResponse(w, registrationError, http.StatusInternalServerError)
		return
	}

	sessionData, err := util.FetchWebauthnSession(session, "registration", r)
	if err != nil {
		logger.Errorf("Error getting Webauthn session during registration: %s", err)
		util.JSONResponse(w, registrationError, http.StatusInternalServerError)
		return
	}

	// Checked here as well to tell an expired challenge from a server error
	if !time.Now().Before(sessionData.Expires) {
		logger.Warnf("Refusing registration for user %s, the challenge has expired", username)
		util.JSONResponse(w, registrationError, http.StatusBadRequest)
		return
	}

	credential, err := webAuthn.FinishRegistration(user, sessionData, r)
	if err != nil {
		logger.Errorf("Error finishing Webauthn registration: %s", err)
		util.JSONResponse(w, registrationError, http.StatusInternalServerError)
		return
	}

	// Check that the credential doesn't belong to another user or registrant
	if owner, found := findCredentialOwner(credential.ID); found {
		logger.Errorf("Error registering credential for user %s, matching credential ID with %s", username, owner)
		util.JSONResponse(w, registrationError, http.StatusBadRequest)
		return
	}

	// Add the credential to the user
	user.AddCredential(*credential)

	// Note: enabling this can be risky as it allows anyone to add themselves to the proxy.
	// Only enable test mode during testing!
	if configuration.TestMode {
		stateMu.Lock()
		users[username] = user
		delete(registrations, username)
		delete(registrationTimes, username)
		stateMu.Unlock()
	}

	// Marshal the user so it can be added to the credentials file
	marshaledUser, err := user.Marshal()
	if err != nil {
		logger.Errorf("Error marshalling user object: %s", err)
		util.JSONResponse(w, registrationError, http.StatusInternalServerError)
		return
	}

	userCredText := fmt.Sprintf("%s: %s", username, marshaledUser)
	successMessage := RegistrationSuccess{
		Message: "Registration Successful. Please share the values below with your system administrator so they can add you!",
		Data:    userCredText,
	}
	logger.Infof("New user registration: %s", userCredText)
	util.JSONResponse(w, successMessage, http.StatusOK)
}

// consumeChallenge marks the challenge of a successful login as used. It fails if the challenge
// was used already, has expired or was issued before this process started. Only completed logins
// are recorded, so unauthenticated callers cannot grow memory.
func consumeChallenge(challenge string, expires time.Time) error {
	stateMu.Lock()
	defer stateMu.Unlock()

	now := time.Now()
	for c, t := range usedChallenges {
		if !now.Before(t) {
			delete(usedChallenges, c)
		}
	}
	// This also refuses challenges with no expiry, issued by versions that did not set it.
	if !now.Before(expires) {
		return fmt.Errorf("login challenge has expired")
	}
	if expires.Add(-ceremonyTimeout).Before(startTime) {
		return fmt.Errorf("login challenge was issued before the proxy started")
	}
	if _, used := usedChallenges[challenge]; used {
		return fmt.Errorf("login challenge has already been used")
	}
	usedChallenges[challenge] = expires
	return nil
}

// updateSignCount stores the new sign counter of the user credential. It fails if the counter did
// not increase, which can happen when another login has completed in the meantime.
func updateSignCount(username string, credentialID []byte, signCount uint32) error {
	stateMu.Lock()
	defer stateMu.Unlock()

	cred, err := users[username].CredentialById(credentialID)
	if err != nil {
		return err
	}
	// Work on a copy: a stored clone warning would fail all further logins.
	authenticator := cred.Authenticator
	authenticator.UpdateCounter(signCount)
	if authenticator.CloneWarning {
		return fmt.Errorf("sign counter %d is not greater than the last seen %d", signCount, cred.Authenticator.SignCount)
	}
	cred.Authenticator = authenticator
	return nil
}

// getSession returns the session of the request. A cookie that cannot be decoded, e.g. because it is
// older than the soft timeout or cookie_session_secrets have changed, counts as no session at all.
func getSession(store *sessions.CookieStore, r *http.Request) (*sessions.Session, error) {
	session, err := store.Get(r, configuration.SessionCookieName)
	if err != nil && session != nil {
		logger.Debugf("Ignoring invalid session cookie: %s", err)
		session.Values = make(map[any]any)
		return session, nil
	}
	return session, err
}

// validateSession checks that an authenticated session may still be used for the request.
func validateSession(session *sessions.Session, r *http.Request) error {
	if !sessionOriginAllowed(session, r) {
		return fmt.Errorf("not issued for origin %s", requestOrigin(r))
	}
	authTime, ok := session.Values["authenticated_time"].(int64)
	if !ok || time.Now().Unix()-authTime >= int64(configuration.SessionHardTimeoutSeconds) {
		return fmt.Errorf("hard timeout exceeded")
	}
	if ip, ok := session.Values["authenticated_ip"].(string); !ok || ip != util.GetUserIP(r) {
		return fmt.Errorf("created from IP %s but used from %s", ip, util.GetUserIP(r))
	}
	return nil
}

// redirectAllowed reports whether it is safe to send the user to the target after login: it must be
// a path on the same host or a URL on one of the configured origins.
func redirectAllowed(target string) bool {
	// Browsers treat a backslash as a slash
	if strings.Contains(target, "\\") {
		return false
	}
	u, err := url.Parse(target)
	if err != nil || u.User != nil {
		return false
	}
	if u.Scheme == "" && u.Host == "" {
		return strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	_, ok := matchOrigin(u.Scheme, u.Host)
	return ok
}

// sessionOriginAllowed reports whether an authenticated session may be used on the request origin.
// Sessions are shared between origins only when cookieDomain is set.
func sessionOriginAllowed(session *sessions.Session, r *http.Request) bool {
	if configuration.CookieDomain != "" {
		return true
	}
	origin, ok := session.Values["authenticated_origin"].(string)
	return ok && origin == requestOrigin(r)
}

// requestOrigin returns the normalized origin of the request.
func requestOrigin(r *http.Request) string {
	return strings.ToLower(fmt.Sprintf("%s://%s", requestScheme(r), r.Host))
}

// requestScheme tries to determine the scheme, falling back to http.
func requestScheme(r *http.Request) string {
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		return proto
	} else if r.TLS != nil {
		return "https"
	}
	return "http"
}

// ceremonyTimeouts makes login and registration challenges expire on the server side.
func ceremonyTimeouts() webauthn.TimeoutsConfig {
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTimeout, TimeoutUVD: ceremonyTimeout}
	return webauthn.TimeoutsConfig{Login: timeout, Registration: timeout}
}

// matchOrigin returns the entry of rpOrigins that the origin matches, which can be a wildcard one.
func matchOrigin(scheme, host string) (string, bool) {
	// Check exact origin match
	origin := fmt.Sprintf("%s://%s", scheme, host)
	if _, exists := webAuthns[origin]; exists {
		return origin, true
	}

	// Check wildcard origin match. Note: this matches only exactly one
	// subdomain label (e.g. "https://*.example.com" will match
	// "https://app.example.com" but not "https://a.b.example.com")
	// Hostnames are case-insensitive, so match against the lowercased host.
	if hostSub, hostRest, ok := strings.Cut(strings.ToLower(host), "."); ok && hostSub != "" {
		wildcardOrigin := fmt.Sprintf("%s://*.%s", scheme, hostRest)
		if _, exists := webAuthns[wildcardOrigin]; exists {
			return wildcardOrigin, true
		}
	}
	return "", false
}

// Check that the origin is in our configuration. If a wildcard origin is matched, a WebAuthn client is
// created dynamically, but without caching it or mutating any shared maps
func checkOrigin(r *http.Request) (*webauthn.WebAuthn, *sessions.CookieStore, error) {
	origin := fmt.Sprintf("%s://%s", requestScheme(r), r.Host)
	matched, ok := matchOrigin(requestScheme(r), r.Host)
	if !ok {
		return nil, nil, fmt.Errorf("request origin %q is not a configured relying party origin", origin)
	}
	if matched == origin {
		return webAuthns[matched], sessionStores[matched], nil
	}

	webAuthn, err := webauthn.New(&webauthn.Config{
		RPDisplayName: configuration.RPDisplayName,
		RPID:          configuration.RPID,
		RPOrigins:     []string{origin},
		Timeouts:      ceremonyTimeouts(),
	})
	return webAuthn, sessionStores[matched], err
}

// validateWildcardOrigin checks the form of an rpOrigins entry that contains "*". Entries without
// "*" are left as they are. A wildcard entry must be "http://*.<host>" or "https://*.<host>" in
// lowercase, with no other "*", so that a typo fails at startup instead of silently never matching.
func validateWildcardOrigin(origin string) error {
	if !strings.Contains(origin, "*") {
		return nil
	}
	scheme, rest, _ := strings.Cut(origin, "://")
	domain, ok := strings.CutPrefix(rest, "*.")
	if (scheme != "http" && scheme != "https") || !ok || domain == "" ||
		strings.ContainsAny(domain, "*/") || origin != strings.ToLower(origin) {
		return fmt.Errorf("invalid wildcard origin %q: expected the form \"https://*.example.com\" (lowercase, one leading \"*.\" only)", origin)
	}
	return nil
}

// createWebAuthnClient add webauthn client and session store per origin
func createWebAuthnClient(origin string) (*webauthn.WebAuthn, *sessions.CookieStore, error) {
	webAuthn, err := webauthn.New(&webauthn.Config{
		RPDisplayName: configuration.RPDisplayName, // Relying party display name
		RPID:          configuration.RPID,          // Relying party ID
		RPOrigins:     []string{origin},            // Relying party origin
		Timeouts:      ceremonyTimeouts(),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create WebAuthn for origin: %s", origin)
	}
	webAuthns[origin] = webAuthn

	var stringKeys []string
	var byteKeyPairs [][]byte
	if len(configuration.CookieSessionSecrets) == 0 {
		stringKeys = []string{util.GenChallenge()}
	} else {
		stringKeys = configuration.CookieSessionSecrets
	}
	// Each keypair consists of auth key and enc key.
	// If auth or enc key is changed all users will have to re-login.
	// enc key is optional and should be up to 32 bytes!
	// Otherwise it will whether fail with unclear error on login/register
	// or if you are lucky complain about the length. Not using enc key (nil).
	for _, s := range stringKeys {
		byteKeyPairs = append(byteKeyPairs, []byte(s), nil)
	}
	var sessionStore = sessions.NewCookieStore(byteKeyPairs...)
	sessionStore.Options = &sessions.Options{
		Domain:   configuration.CookieDomain,
		Path:     "/",
		MaxAge:   configuration.SessionSoftTimeoutSeconds,
		HttpOnly: true,
		Secure:   configuration.CookieSecure,
	}
	// Enforce the soft timeout on the server too, not only through the cookie lifetime in the browser
	sessionStore.MaxAge(configuration.SessionSoftTimeoutSeconds)
	sessionStores[origin] = sessionStore
	return webAuthn, sessionStore, nil
}

// lookupUserOrRegistrant returns a configured user, or else a pending registrant.
func lookupUserOrRegistrant(username string) (u.User, bool) {
	stateMu.Lock()
	defer stateMu.Unlock()
	if user, ok := users[username]; ok {
		return user.Clone(), true
	}
	user, ok := registrations[username]
	return user.Clone(), ok
}

// getOrCreateRegistrant returns the existing user or pending registrant, creating a new
// pending registrant if needed. Expired pending registrations are pruned and their total
// number is capped, so unauthenticated callers cannot grow memory without bound.
func getOrCreateRegistrant(username string) (u.User, error) {
	stateMu.Lock()
	defer stateMu.Unlock()
	if user, ok := users[username]; ok {
		return user.Clone(), nil
	}
	now := time.Now()
	if t, ok := registrationTimes[username]; ok && now.Sub(t) > registrationTTL {
		delete(registrations, username)
		delete(registrationTimes, username)
	}
	if user, ok := registrations[username]; ok {
		return user, nil
	}
	if len(registrations) >= maxPendingRegistrations {
		for name, t := range registrationTimes {
			if now.Sub(t) > registrationTTL {
				delete(registrations, name)
				delete(registrationTimes, name)
			}
		}
		if len(registrations) >= maxPendingRegistrations {
			return u.User{}, fmt.Errorf("too many pending registrations")
		}
	}
	user := *u.NewUser(username)
	registrations[username] = user
	registrationTimes[username] = now
	return user, nil
}

// findCredentialOwner reports whether a credential ID already belongs to a user or registrant.
func findCredentialOwner(id []byte) (string, bool) {
	stateMu.Lock()
	defer stateMu.Unlock()
	for _, usr := range users {
		for _, c := range usr.Credentials {
			if bytes.Equal(c.ID, id) {
				return "user " + usr.Name, true
			}
		}
	}
	for _, reg := range registrations {
		for _, c := range reg.Credentials {
			if bytes.Equal(c.ID, id) {
				return "registrant " + reg.Name, true
			}
		}
	}
	return "", false
}

// lookupUser returns a configured user by name.
func lookupUser(username string) (u.User, bool) {
	stateMu.Lock()
	defer stateMu.Unlock()
	user, ok := users[username]
	return user.Clone(), ok
}
