-- Single sign-on: a user can be linked to one OpenID Connect subject (the provider's stable
-- user ID). Users created by SSO have no usable password ("!oidc").
ALTER TABLE users ADD COLUMN oidc_sub TEXT;
CREATE UNIQUE INDEX users_oidc_sub ON users(oidc_sub) WHERE oidc_sub IS NOT NULL;
