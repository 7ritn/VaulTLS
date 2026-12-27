![VaulTLS Logo](https://github.com/7ritn/VaulTLS/blob/main/assets/logoText.png)

VaulTLS is a modern solution for managing mTLS (mutual TLS) certificates with ease.
It provides a centralized platform for generating, managing, and distributing TLS certificates for your home lab.

The main reason why I developed VaulTLS was that I didn't like messing with shell scripts and OpenSSL.
I also did not have an overview about the expiration of individual certificates.

![WebUI Overview](https://github.com/7ritn/VaulTLS/blob/main/assets/vaultls-overview.png)

## Features

- 🔒 Comprehensive TLS X.509 certificate management
- 💻 SSH certificate management
- 📱 Modern web interface for certificate management
- 🔐 OpenID Connect authentication support
- 📨 Email notifications for certificate expiration
- 🚀 RESTful API for automation
- 🤖 ACME CA support (Traefik, acme.sh, and other ACME clients)
- 🛠 Docker/Podman container support
- ⚡ Built with Rust (backend) and Vue.js (frontend) for performance and reliability

## Screenshots
![WebUI CAs](https://github.com/7ritn/VaulTLS/blob/main/assets/vaultls-ca.png)
![WebUI Users](https://github.com/7ritn/VaulTLS/blob/main/assets/vaultls-users.png)

## Installation
Installation is managed through a Container. The app should be behind a reverse proxy for TLS handling.
`VAULTLS_API_SECRET` is required and should be a 256-bit base64 encoded string (`openssl rand -base64 32`).
If you want to access VaulTLS using non-HTTPS you need to add the following environmental variable:
`VAULTLS_INSECURE=true`.

```bash
podman run -d \
  --name vaultls \
  -p 5173:80 \
  -v vaultls-data:/app/data \
  -e VAULTLS_API_SECRET="[VAULTLS_API_SECRET]" \
  -e VAULTLS_URL="https://vaultls.example.com/" \
  ghcr.io/7ritn/vaultls:latest
```

### Encrypting the Database
By specifying the `VAULTLS_DB_SECRET` environmental variable, the database is encrypted. Data is retained. It is not possible to go back.

### Specifying log level
The default log level is moderate. If a different one is desired, please specify it using the `VAULTLS_LOG_LEVEL` environmental variable.
For bug reports, a trace or debug log report is desirable. Be aware logs can contain secrets. Please censor them before posting.
Available options are: `error`, `warn`, `info`, `debug` and `trace`.

### JSON logs
Set `VAULTLS_LOG_FORMAT=json` to emit logs as JSON. Default is plain text.

### Setting up OIDC
To set up OIDC you need to create a new client in your authentication provider. For Authelia a configuration could look like this
```yaml
- client_id: "[client_id]"
  client_name: "vautls"
  client_secret: "[client_secret_hash]"
  public: false
  authorization_policy: "one_factor"
  pkce_challenge_method: "S256"
  redirect_uris:
    - "https://vaultls.example.com/api/auth/oidc/callback"
  scopes:
    - "openid"
    - "profile"
    - "email"
  userinfo_signed_response_alg: "none"
```
For VaulTLS the required variables can be configured via environmental variables or web UI.

| Environment Variable        | Value                                                |
|-----------------------------|------------------------------------------------------|
| `VAULTLS_OIDC_AUTH_URL`     | `https://auth.example.com`                           |
| `VAULTLS_OIDC_CALLBACK_URL` | `https://vaultls.example.com/api/auth/oidc/callback` |
| `VAULTLS_OIDC_ID`           | `[client_id]`                                        |
| `VAULTLS_OIDC_SECRET`       | `[client_secret]`                                    |

Some OIDC providers such as Zitadel supply multiple elements in the `aud` claim.
To specify additional trusted audiences, specify them in a comma-separated list in the
`VAULTLS_OIDC_ADDITIONAL_AUDIENCES` env variable or in the settings file. Configuration
via web UI is not possible.

An OIDC login is only linked to an existing VaulTLS user with the same e-mail if the provider marks the e-mail as verified
(`email_verified` claim). If your provider does not send this claim and users cannot choose their own e-mail there, you can
skip this check in the settings or with `VAULTLS_OIDC_SKIP_EMAIL_VERIFICATION=true`.

### Container Secrets
Certain environment variables can be container secrets instead of regular variables.
VaulTLS will try to read secrets from `/run/secrets/<ENV_NAME>`, if you want to specify a different path, you can do so in the environmental variable.
The following variables support secrets:
- `VAULTLS_API_SECRET`
- `VAULTLS_DB_SECRET`
- `VAULTLS_OIDC_SECRET`

## Usage
During the first setup a TLS Certificate Authority is automatically created. If OIDC is configured, no password needs to be set.
Users can either log in via password or OIDC. If a user first logs in via OIDC, their verified e-mail is matched with all VaulTLS users and linked.
If no user is found, a new one is created.

Users can only see certificates created for them. Only admins can create new certificates.
User certificates can be downloaded through the web interface.

The current CA certificate to be integrated with your reverse proxy is available as a file at `/app/data/ca/ca-tls.cert` 
and as download via the API endpoint `/api/certificates/ca/download`.
If the current CA is an intermediate, both contain the intermediate followed by its root CA.
With nginx, this requires `ssl_verify_depth 2;` (default 1).

Further API documentation is available at the endpoint `/api`

### Intermediate TLS CAs
You can create an intermediate TLS CA from the CA tab by selecting its parent CA. Leave the parent empty to create a root CA. The intermediate CA's validity period cannot extend beyond its parent's validity period.

When importing an intermediate CA, select the CA that signed it as the parent. A CA with child CAs cannot be deleted; delete its children first.

An intermediate TLS CA can be revoked from the CA tab or via `POST /api/certificates/ca/<id>/revoke`. Revoking it adds the intermediate to its parent's CRL, so every certificate chain through it fails validation. The intermediate's own CRL is frozen: it is no longer re-signed, and the revoked CA can no longer issue certificates (manually, by renewal or via ACME). Certificates it issued are listed with the revoked certificates, marked "Issuer revoked", and are skipped by the expiry watcher; owners whose renew method includes notifying receive a one-time mail. Revocation cannot be undone, and root CAs cannot be revoked (delete them instead).

If `VAULTLS_CRL_DP_URL` is set, intermediate CAs carry a CRL Distribution Point pointing to their parent's CRL. This only applies to intermediates created with this version or later; existing intermediates would have to be re-created to get it. Validators that are configured with local CRL files (e.g. nginx `ssl_crl`) need the CRLs of all CAs in the chain.

### CA Successors and Automatic Renewal
When creating a TLS CA (or importing one through the API) you can optionally select the CA it replaces as its predecessor. SSH CAs have no predecessor, as SSH certificates are not renewed automatically. The predecessor must be a TLS CA, must not be revoked, must not already have a successor, and the new CA must expire after it. A CA without a predecessor, for example one created before this feature, can be linked once afterwards with `PUT /api/certificates/ca/<id>/predecessor` and the body `{"predecessor_id": <id>}` (admin only). Deleting a CA links its successor to its predecessor, so the chain stays intact.

Automatic renewal no longer uses the latest CA. A certificate is renewed by the newest usable (not revoked, currently valid) successor in the chain of its issuing CA. Without one, its own CA is used if it is valid for the whole validity of the renewed certificate. Otherwise the renewal is rejected; there is no fallback to another CA. Certificates issued by a revoked CA are not renewed. **If you rotate CAs, link the new CA to its predecessor, otherwise certificates of the old CA are not moved to the new one.**

On the first rejected renewal the certificate is marked with a warning in the certificate list (the reason is shown as tooltip) and the owner and all admins receive a mail. The expiry watcher keeps retrying, so creating or linking a successor CA fixes the renewal automatically and clears the warning.

### TLS Certificate Passwords
Certificates downloaded come in the PKCS#12 file format. They are a bundle consisting of the public certificate and private key. By default, PKCS#12 passwords are optional and certificates will be generated with no password. On the settings page, the PKCS#12 password requirements can be set with the following options:

| PKCS12 Password Rule  | Result                                           |
|-----------------------|--------------------------------------------------|
| Optional              | Passwords are optional and can be blank          |
| Required              | Passwords are required, and can be user supplied |
| System Generated      | Random passwords will be generated               |

Passwords are stored in the database and retrieved from the web interface only when the user clicks on view password.

### TLS Server Certificates
VaulTLS also has support for server certificates.
The user flow remains quite similar with the difference that SAN entries can be specified. Entries that are IPv4 or IPv6 addresses (e.g. `192.168.1.1`) are added as IP SANs, all others as DNS SANs.
Download is also using a possibly password-protected PKCS#12 file.
Since most reverse proxies require the certificate and private key to be supplied separately, the PKCS#12 file may need to be split.
This can be done, for example, with openssl:
```sh
openssl pkcs12 -in INFILE.p12 -out OUTFILE.crt -nokeys
openssl pkcs12 -in INFILE.p12 -out OUTFILE.key -nodes -nocerts
```

### Certificate Revocation Lists (CRL)
TLS certificates cannot be simply deleted since their validity period is cryptographically encoded in the
certificate. VaulTLS provides the CRL mechanism to revoke certificates. This file is used by the validation
side (such as the server for client certificates) to check if the certificate has been revoked.
A revoked certificate or intermediate CA stays on the CRL (or KRL for SSH) even after it is deleted from VaulTLS.
CRLs are stored as files under `/app/data/crl/`. They can be downloaded in the CA tab of the frontend and
can be retrieved from the API under `/api/certificates/ca/<id>/crl`. They do not require authentication to
be accessed. Furthermore, VaulTLS hosts the CRL file directory under port 2277. This port can be exposed publicly.
In combination with the CRL Distribution Point extension, you can specify the URL from where the CRL files are
available for automatic validation. Specify URL using the `VAULTLS_CRL_DP_URL` env variable.
A CRL is valid for the configured CRL validity (7 days by default, at least 2 hours). VaulTLS checks all CRLs at startup and every hour
(every quarter of the validity if that is shorter) and re-signs a CRL once less than half of its validity remains, so the stored files never expire. Validators that
load CRL files locally (e.g. nginx `ssl_crl`) must reload them more often than half the validity.

### Online Certificate Status Protocol (OCSP)
VaulTLS can also answer OCSP requests for its TLS CAs, so a validator can ask for the status of a single certificate instead of loading a CRL.
This is off by default. To enable it, set the `VAULTLS_OCSP_URL` env variable to the URL under which port 2277 is reachable for your validators,
e.g. `http://pki.example.com`. It must start with `http://` or `https://`, otherwise VaulTLS does not start. New TLS certificates (client, server, ACME and intermediate CAs) then contain the URL of the responder,
`<VAULTLS_OCSP_URL>/ocsp/<id of the issuing CA>`. Existing certificates do not change, they have to be renewed to get it.

The responder needs no authentication, like the CRLs. A revocation counts from the next request on, but validators may cache an answer for up to one hour.
Certificates that are not revoked are reported as `good`, even if VaulTLS does not know them, as with a CRL. For a revoked intermediate CA, its parent
reports the revocation, and the responder no longer answers for the certificates the intermediate CA issued.

Responses are signed with the key of the CA for every request. The nginx in the container therefore limits each client address to 50 OCSP requests
per second, with a burst of 100, and answers `429` above that. A validator that gets no answer may reject the certificate, so a busy server should cache
answers (`ssl_ocsp_cache` in nginx). If a reverse proxy is in front of port 2277, all requests come from its address and share one limit.
A request can ask for up to 8 certificates. Answers to GET requests without a nonce allow caching (`Cache-Control: max-age=3540`), so a cache
in front of port 2277 can take load off VaulTLS. All other answers are sent with `no-store`.

For example, nginx checks client certificates with OCSP as follows. It takes the URL from the certificate, and needs a `resolver` if the URL contains a hostname:
```nginx
ssl_client_certificate /etc/nginx/ca.pem;
ssl_verify_client on;
ssl_ocsp on;
resolver 192.168.1.1;
```

### SSH Certificates
VaulTLS also supports SSH certificates. To use these you must manually create a new SSH CA in the CA tab. Since SSH does not provide a bundled file format to store the private key and certificate, the file is provided as a ZIP archive.

### Caddy
To use caddy as a reverse proxy for the VaulTLS app, a configuration like the following is required.
```caddyfile
reverse_proxy 127.0.0.1:5173
```
To integrate the CA cert for client validation, you can either use a file or http based approach. Extend your TLS instruction for that with the client_auth section. Documentation here: [https://caddyserver.com/docs/caddyfile/directives/tls#client_auth](https://caddyserver.com/docs/caddyfile/directives/tls#client_auth).

File based:
```caddyfile
tls {
  client_auth {
    mode <usually verify_if_given OR require_and_verify>
    trust_pool file {
      pem_file <Path to VaulTLS Directory>/ca.cert
    }
  }
}
```

HTTP based:
```caddyfile
tls {
  client_auth {
    mode <usually verify_if_given OR require_and_verify>
    trust_pool http {
      endpoints <Address of VaulTLS Instance such as 127.0.0.1:5173>/api/certificates/ca/download
    }
  }
}
```

If you choose `verify_if_given`, you can still block clients for apps that you want to require client authentication:
```caddyfile
@blocked {
  vars {tls_client_subject} ""
}
abort @blocked
```

### ACME

VaulTLS can act as an ACME Certificate Authority, allowing clients like Traefik and acme.sh to automatically obtain certificates signed by your VaulTLS CA.

Enable it with `VAULTLS_ACME_ENABLED=true` and create an account in the ACME tab of the admin UI to get EAB credentials.

See the [ACME documentation](docs/acme.md) for full setup instructions including Traefik and acme.sh examples.

## FAQ
### I can not login
Make sure you are accessing VaulTLS using a secure connection i.e. HTTPS. If you want to access VaulTLS insecurely you 
need to add the following environmental variable: `VAULTLS_INSECURE=true`.

### I (or a user) forgot my password
To change any users password specify the corresponding user's email address with the `VAULTLS_ACCOUNT_EMAIL` env variable and the new
password with `VAULTLS_ACCOUNT_PASSWORD`. During start up VaulTLS will check for these and if set, adjust the password and exit. You can not use
these env variables during normal operation and they need to be removed after the password was changed.

This can also be required for users who have not logged in with their password since before v0.8.0 or since it was set, as their password hash may be
outdated. VaulTLS logs a warning for each affected user during start up.

### OIDC is not working
If VaulTLS claims that OIDC is not configured, the most likely cause is that it couldn't discover the OIDC provider based on the `VAULTLS_OIDC_AUTH_URL` given. Make sure the VaulTLS container can access the OIDC provider. In general the base url to the auth provider should be enough. For Authentik the required URL path is `/application/o/<application slug>/`. If that doesn't work, directly specify the .well_known url.

## Mail is not working
Please make sure that you are choosing the correct email encryption type. Usually port 587 is for STARTTLS and 465 for TLS.

## Roadmap
- Allow user details to be updated
- Improve testing
