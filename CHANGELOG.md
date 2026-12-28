## Changelog

### 0.8 (2026-12-28)

* **Security:** a login challenge can now be used only once and expires after 5 minutes. Before, a
  captured login request (cookie + assertion) could be replayed to get new sessions without the
  passkey, even after logout, the session hard timeout or a proxy restart.
* **Security:** a session is now accepted only on the origin it was issued on, unless `cookieDomain`
  is set. Users have to log in again after upgrading if `cookieDomain` is not set.
* **Security:** `redirect_url` on the login page is now followed only if it is a local path or a URL on
  one of `rpOrigins`. Before, it could send a logged in user to any site.
* **Security:** `sessionSoftTimeoutSeconds` is now enforced by the proxy too, not only by the browser.
* Fix the authenticator sign counter not being remembered between logins, so the cloned
  authenticator check never took previous logins into account.
* Support wildcard origins in `rpOrigins`, e.g. `https://*.example.com`. A wildcard matches exactly
  one subdomain label and must be written in that form, or the proxy refuses to start. Use with care:
  any matching subdomain can then be used to log in to the proxy. Prefer exact origins when you can.
* All `*.yml` and `*.yaml` files in the config directory are now loaded and merged, so settings,
  cookie secrets and user credentials can be kept in separate files. Existing `config.yml` +
  `credentials.yml` setups keep working.
* A root-level key defined in more than one config file is now a startup error, instead of one file
  silently overriding another. Check for leftover YAML files in the config directory when upgrading.
* `credentials.yml` is no longer required; without cookie secrets the proxy starts with dynamic ones,
  as before.
* Fix an endless redirect between the protected page and the login page once a session was refused by
  `/webauthn/auth`, e.g. after the hard timeout or a change of the user IP address (#11).
* A session cookie that cannot be decoded, e.g. after changing `cookie_session_secrets`, now means
  "not logged in" instead of a `500` error.
* Set timeouts and size limits on incoming HTTP requests.
* Fix detection of IPv6 client addresses when the proxy is accessed directly.
* Improve the NGINX examples in the README: pass on the session cookie, set the client IP address,
  check that the passkey user is the OAuth2 one. **Review your configuration against them.**

### 0.7 (2026-11-23)

* **Security:** fix a denial of service where concurrent requests to the unauthenticated
  `/webauthn/register/get_credential_creation_options` endpoint could crash the process with
  `fatal error: concurrent map writes`. Shared state (`users`, pending registrations, login
  verifications) is now guarded by a mutex, and the one-time `/webauthn/verify` check is atomic.
* Pending registrations now expire after 15 minutes and are capped at 1000 to prevent unbounded
  memory growth. When the cap is reached the endpoint returns `503`.
* New optional `userVerificationRequired` setting (default `false`) to require user verification
  (PIN or biometric) during passkey registration and login. Credentials registered without user
  verification may fail login once it is enabled and need to be registered again.
* Upgrade dependencies.

### 0.6 (2026-08-18)

* Upgrade dependencies.
* Better error handling and defaults.
* **Breaking:** `rpOrigins` is now required and is a strict allow-list. Dynamic origins derived from
  the request `Host` header have been removed, as they allowed origin spoofing. Configure every origin
  used to reach the proxy or it will refuse to start.
* **Breaking:** `cookieSecure` now defaults to `true`. Set it to `false` explicitly if you serve the
  proxy over plain HTTP.
* `config/credentials.yml` is now shipped as `config/credentials.yml.example` and is git-ignored, so
  forks do not accidentally commit credentials. Copy it into place before first run.

### 0.5 (2025-11-28)

* UI renovation.
* Dependency upgrade.

### 0.4 (2025-09-24)

* Support dark mode based on what you have set in the OS.
* Support for "cidrNetworks" in the config to handle user verification when user IP isn't an exact match.
* Upgrade Go version to 1.25.1 and all dependencies, alpine to 3.22.

### 0.3 (2025-06-11)

* Support for cookieDomain in config.
* Upgrade go version to 1.24.4 and all dependencies, alpine to 3.21.

### 0.2 (2024-12-11)

* Add new config options `userCookieName`, `sessionCookieName`, `cookieSecure` to customize cookie names.
* Update Go version, alpine and all dependencies.

### 0.1 (2024-04-17)

* Upgrade Go version to 1.22.2, alpine to 3.19 and other dependencies.
* Disable unnecessary 1Password auto-filling.

### 0.0.4 (2023-02-22)

* Upgrade Go version to 1.19.6, alpine to 3.16 and other dependencies.
* Switch from `github.com/duo-labs/webauthn` to `github.com/go-webauthn/webauthn`
* Implement better logging.
* Build multiarch Docker image including ARM now.
* Make cookie secrets configurable in credentials.yml so sessions can persist proxy restarts.
* Static files are now only served from `/webauthn/static/` and no directory index available.
* Add cmd flags to generate cookie secrets, enable debug logging etc.
* Credentials are now stored in `credentials.yml` by default in the same folder as `config.yml`.
  Remove config variable for it. Both, `config.yml` and `credentials.yml` are expected in the relative
  `config/` dir or the dir defined as the env var `WEBAUTHN_PROXY_CONFIGPATH` as previously.
* Better usability to quickly run w/o any config changes.
* Forbid storing credentials under the wrong user. Email should match credentials login name.
* Endpoint `/webauthn/auth` will now return `X-Authenticated-User` header to know who authenticated and
  to use that information further in nginx config for whatever purpose.
* Add `/webauthn/logout` endpoint, basically deletes the session cookie.
* Add `/webauthn/verify` endpoint to perform user authentication verification.
* Improve login page and redirect from any invalid path to the login page including /
  Useful as a 2FA check for external systems.
  For example, call to `http://localhost:8080/webauthn/verify?username=email@example.com&ip=127.0.0.1`
  returns ok if user is authenticated within the past 5 min. Also you need to specify IP address from where user did that. It doesn't have anything to do with the cookie session. It can be called from an external system.
  Once verified it can't be verified again. If IP mismatches nothing will happen but the result fails to verify.
* Store last logged username into a separate cookie, other minor tweaks for convenience.
* Fix session expiration by the hard limit.
* Fix JS decoding error after switching to `github.com/go-webauthn/webauthn` and messages for other JS errors.
* Compatibility with Chrome, Firefox and Safari. However, Touch ID only works in Chrome.

### 0.0.3 (2022-06-30)

* Initial public version.
