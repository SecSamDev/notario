# Single sign-on (OIDC)

The web UI can log people in through an OpenID Connect provider (Authelia, Keycloak, …):
authorization code with PKCE, `state`, `nonce` and a browser-binding cookie. The REST API,
the CLI and ACME are not affected.

1. Register Notario at the provider as a **confidential** client: `client_secret_basic`, the
   authorization code grant only, scopes `openid profile email groups`, and the redirect URI
   `https://<hostname>/auth/callback`.
2. Put the client secret in a file only the server can read (or in
   `NOTARIO_OIDC_CLIENT_SECRET`) and configure it:

   ```toml
   [oidc]
   enabled = true
   issuer = "https://auth.example.lan"      # exactly as the provider publishes it
   client_id = "notario"
   client_secret_file = "/var/lib/notario/oidc-client-secret"
   admin_group = "notario-admins"            # these become administrators
   user_group = "notario-users"              # these may log in (admin_group may too)
   button_label = "Sign in with SSO"
   password_login = true                     # keep the break-glass password form
   # redirect_url = "https://ca.example.lan/auth/callback"   # default: https_url + /auth/callback
   # ca_file = "/etc/notario/idp-ca.pem"     # only if the provider's certificate is not from this CA
   ```
3. Restart the server. The login page shows the button.

How accounts work:

- **Matched by subject, never by name.** The first SSO login creates the account, keyed on the
  provider's `sub`, with the name from `preferred_username` and no usable password. Renaming the
  user at the provider changes nothing here.
- **A name that is already a local account is refused**, so nobody takes over `admin` by
  creating an `admin` at the provider. The error shows the subject. An administrator links the
  two on the server with `notario-server user link-oidc <name> <sub>`; the account keeps its
  password. `user unlink-oidc <name>` undoes it.
- **Roles:** membership of `admin_group` sets the administrator flag at every login (the last
  enabled administrator is never demoted). People in neither group are refused. Team
  memberships are managed in Notario as before. **Disabled** in Notario wins over the provider.
- **Break-glass:** keep at least one local administrator with a password (the one `init`
  created). The provider is contacted only when someone clicks the button, so Notario starts
  and keeps issuing certificates while it is down, including the provider's own certificate.
  `password_login = false` hides the form and refuses `POST /login`; turn it back on to recover.
- Logins are audited as `auth.login` with `method` `oidc` or `password`; accounts created by
  SSO as `user.create` with `source: oidc`.
