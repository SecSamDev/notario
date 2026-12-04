# Two-factor login (TOTP)

Local accounts (those that log in with a password) can add a second factor: a 6-digit code
from an authenticator app such as Aegis, FreeOTP, Google Authenticator or 1Password (RFC 6238,
SHA-1, 30 seconds). Single sign-on logins don't ask for it; MFA there is up to the identity
provider.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/settings-2fa-dark.png">
  <img alt="Two-factor setup in Settings: a QR code, the key to type by hand, and the field for the first code" src="images/settings-2fa-light.png">
</picture>

- **Turn it on:** Settings → Two-factor login. Enter your password, scan the QR code (or type
  the key), and enter the code the app shows. Notario then shows **10 recovery codes once**.
  Each one works once instead of a code, for when the phone is lost. New ones can be made in
  Settings with a current code; that voids the old ones.
- **Logging in:** after the password, Notario asks for the code. You have 5 minutes and 5 tries;
  then the password has to be entered again. Wrong codes count toward the same rate limit as
  wrong passwords. A code is accepted only once, with one step (30 s) of clock drift either way.
- **Turn it off:** Settings, with the password and a code or recovery code.
- **Locked out:** an administrator uses **Reset 2FA** on the Users page, or on the server
  `notario-server user reset-mfa NAME`. Either ends the user's sessions; they log in with the
  password alone until they set it up again.
- **Administrators:** with

  ```toml
  [auth]
  require_mfa_for_admins = true
  ```

  an administrator who logs in with a password alone gets no administrator rights (only their
  team roles), and every page says so until they set up two-factor login in Settings. Single
  sign-on logins and API tokens are not affected.
- **Storage:** the TOTP key is encrypted with `master.key` and bound to its user; recovery
  codes are stored as SHA-256 hashes.
- **Audit:** `mfa.enroll`, `mfa.disable`, `mfa.reset`, `mfa.recovery_regenerate` and
  `mfa.recovery_used` (with how many codes are left). `auth.login` records `mfa: totp` or
  `mfa: recovery`, and a wrong code is a failed `auth.login` with `reason: mfa`.
