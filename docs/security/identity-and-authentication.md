# Identity and authentication

Milestone 2 provides email and password registration, login, access tokens, rotating refresh sessions, logout, current-user lookup, and administrator role grants.

## Token and password handling

- Passwords must be 12 to 128 bytes and are stored as Argon2id PHC strings. Hashing and verification run on Tokio's blocking pool.
- Access tokens are HS256 JWTs with a 15 minute lifetime, fixed issuer and audience, and a user and session identifier. Every protected request checks the session in PostgreSQL, so logout and refresh replay revocation take effect immediately.
- Refresh tokens contain 256 random bits. Only a SHA-256 digest is stored in PostgreSQL. Refresh atomically rotates the token; reuse of a stale token revokes its session.
- Refresh tokens are returned only in an HttpOnly, SameSite=Strict cookie. The cookie is marked Secure when `APP_ENV=production`. Production must use HTTPS.
- `JWT_SECRET` must contain at least 32 bytes. Generate one with `openssl rand -hex 32`; do not commit it.

## Routes

- `POST /api/v1/auth/register` — creates a user with the `user` role.
- `POST /api/v1/auth/login` — returns an access token and sets the refresh cookie.
- `POST /api/v1/auth/refresh` — rotates the refresh cookie and returns a new access token.
- `POST /api/v1/auth/logout` — revokes the matching refresh session and clears the cookie.
- `GET /api/v1/auth/me` — requires `Authorization: Bearer <access-token>`.
- `POST /api/v1/admin/users/{user_id}/roles` — admin only; JSON body: `{ "role": "analyst" }` or `user`/`admin`.

## Initial administrator

Registration never accepts a role, so a new account cannot grant itself privileges. Create the first account through the registration route, then grant the first administrator role directly using a trusted local PostgreSQL connection:

```sql
INSERT INTO user_roles (user_id, role_id)
SELECT users.id, roles.id
FROM users CROSS JOIN roles
WHERE users.email = lower('admin@example.org') AND roles.name = 'admin'
ON CONFLICT DO NOTHING;
```

After that, administrators can grant roles through the protected API route. Review and audit administrator grants as part of deployment operations.

## Local development

Set `JWT_SECRET` in `.env`. For local HTTP development, `APP_ENV=development` leaves the cookie's Secure attribute off. Use TLS and set `APP_ENV=production` for deployed environments.
