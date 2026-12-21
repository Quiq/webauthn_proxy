# WebAuthn Proxy

A standalone reverse-proxy for passwordless Webauthn authentication. Supports hardware authenticators like Yubikey, Touch ID etc.

| Login | Registration |
|:---:|:---:|
| ![WebAuthn Proxy Login Page](screenshots/login.png) | ![WebAuthn Proxy Registration](screenshots/register.png) |

## Quick Start

### Using Docker (Recommended)

```bash
# Run the proxy
docker run --rm -ti -p 8080:8080 quiq/webauthn_proxy:latest

# With custom config
docker run --rm -ti -p 8080:8080 -v /path/to/config:/opt/config:ro quiq/webauthn_proxy:latest

# Generate cookie secret for your configuration
docker run --rm --log-driver=none quiq/webauthn_proxy:latest -generate-secret
```

### Using Go

```bash
# Run directly
go run .

# Build
go build -o webauthn_proxy . && chmod +x webauthn_proxy
./webauthn_proxy -v
```

## Setup

1. **Configuration**: Create `config/config.yml` with your settings (see [Configuration](#configuration)).
   `rpOrigins` is required, the proxy will not start without it.
2. **Credentials**: Create a credentials file. You can use the example as starting point:

   ```bash
   cp config/credentials.yml.example config/credentials.yml
   ```

   Alternatively, you can separate cookie secrets and user credentials into independent files. See the [Multiple configuration files](#multiple-configuration-files) section below.

3. **Register**: Visit `http://localhost:8080/webauthn/register`
4. **Add User**: Copy the generated credential into the YAML file containing `user_credentials` (e.g. `config/credentials.yml`) and restart
5. **Login**: Visit `http://localhost:8080/webauthn/login`

## Configuration

### Required Options

```yaml
rpDisplayName: "MyCompany"          # Your organization name
rpID: "example.com"                 # Your domain
rpOrigins:                          # Allow-list of origins used to reach the proxy
  - "https://service.example.com"
  - "https://*.example.com"         # Wildcards like this are supported
```

`rpOrigins` is an allow-list (with support for `*` wildcards) and has no default. Requests whose origin is not listed
are rejected, so the `Host` header cannot be used to spoof an origin. The proxy refuses to
start if the list is empty.

A wildcard entry such as `https://*.example.com` matches exactly one subdomain label and must be
written in that form, or the proxy refuses to start. Use wildcards with care: the proxy then accepts
a login performed on *any* matching subdomain, so a compromised subdomain (XSS, a dangling DNS
record taken over by someone else, or user-hosted content) can be used to authenticate to the proxy.
Prefer listing exact origins when you can.

### Common Options

- `serverAddress`: Listen address (default: `0.0.0.0`)
- `serverPort`: Listen port (default: `8080`)
- `testMode`: Allow immediate login after registration (default: `false`)
- `cookieSecure`: Set the Secure flag on cookies (default: `true`, disable only for local plain HTTP testing)
- `sessionSoftTimeoutSeconds`: Session timeout (default: 28800 / 8 hours)

[Full configuration options](config/config.yml)

### Multiple configuration files

The proxy automatically loads all `*.yml` and `*.yaml` files from the
**configuration directory** (default: `./config`).

This allows you to organize your configuration into as many files as needed.
For example, you can separate cookie secrets and user credentials:

`config/config.yml`:

```yaml
rpDisplayName: "MyCompany"
rpID: "example.com"
rpOrigins:
  - "https://service.example.com"
```

`config/cookie-secrets.yml`:

```yaml
cookie_session_secrets:
  - your-generated-cookie-secret
```

`config/user-credentials.yml`:

```yaml
user_credentials:
  John@example.com: encoded-credential-for-john
  jane@example.com: encoded-credential-for-jane
```

This separation allows system administrators to apply different filesystem
permissions to the cookie secrets and user credentials files.

#### File loading and merge rules

Configuration files are **processed alphabetically by filename**.

The following rules apply:

- All `*.yml` and `*.yaml` files in the configuration directory are loaded
- Subdirectories and non-YAML files are ignored
- Configuration is merged by **root-level keys**
- Each root-level key may be defined in **only one file** (keys are compared
  case-insensitively); the proxy refuses to start if a key is defined twice

For example, if `config.yml` and `cookie-secrets.yml` both define
`cookie_session_secrets`, the proxy exits with an error naming both files.
Likewise, keep all `user_credentials` in a single file.

> [!IMPORTANT]
> Usernames in `user_credentials` are **case-sensitive**. The proxy preserves
> their original capitalization when loading credentials.

## Integration

### NGinx

```nginx
location / {
    auth_request /webauthn/auth;
    error_page 401 = /webauthn/login?redirect_url=$uri;
    # ...
}

location /webauthn/ {
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Host $http_host;
    proxy_pass http://127.0.0.1:8080;
}
```

### OpenResty (with OAuth2 Proxy)

```nginx
location / {
    auth_request /oauth2/auth;
    auth_request_set $email $upstream_http_x_auth_request_email;
    error_page 401 = /oauth2/start?rd=$uri;
    access_by_lua_block {
        local http = require "resty.http"
        local h = http.new()
        h:set_timeout(5 * 1000)
        local url = "http://127.0.0.1:8080/webauthn/auth"
        ngx.req.set_header("X-Forwarded-Proto", ngx.var.scheme)
        ngx.req.set_header("Host", ngx.var.host)
        local res, err = h:request_uri(url, {method = "GET", headers = ngx.req.get_headers()})
        if err or not res or res.status ~= 200 then
            ngx.redirect("/webauthn/login?redirect_url=" .. ngx.var.request_uri .. "&default_username=" .. ngx.var.email)
            ngx.exit(ngx.HTTP_OK)
        end
    }
    # ...
}

location /webauthn/ {
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Host $host;
    proxy_pass http://127.0.0.1:8080;
}
```

## Learn More

- [What is Webauthn?](https://webauthn.guide/)
- [Docker Hub](https://hub.docker.com/r/quiq/webauthn_proxy/tags)
