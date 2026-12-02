# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-02

### Added

- Single sign-on (OpenID Connect) for the web UI (`[oidc]` in `config.toml`): authorization code
  with PKCE, state, nonce and a browser-binding cookie; RS256 id_tokens checked with ring.
  Accounts are created at first login and matched on the provider's `sub`; `admin_group`
  sets the administrator flag at every login; local passwords stay for break-glass, and
  `password_login = false` hides the form.
- `notario-server user link-oidc <name> <sub>` and `user unlink-oidc <name>`; `user list` and
  the Users page show linked accounts.
- `auth.login` audit events record the login `method` (`password` or `oidc`).

## [0.2.1]

Released before this changelog was started; see the git history.
