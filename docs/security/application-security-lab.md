# Application security lab

The application security lab is a separate executable. It is excluded from the main API router, uses a fresh in-memory SQLite database, and binds only to `127.0.0.1:18081`. It refuses to start unless explicitly enabled and refuses to start when `APP_ENV=production`.

Start it from the repository root:

```sh
SECURE360_SECURITY_LAB=true cargo run -p secure360-security-lab
```

Its only records are synthetic Alice/Bob users and two synthetic documents. Restarting the process clears all data and sessions. The deliberately vulnerable examples live only in this lab executable.

## SQL injection

- `GET /lab/vulnerable/users/search?name=...` interpolates the search string into SQL.
- `GET /lab/secure/users/search?name=...` uses a bound query parameter.

Try the lab payload in both routes:

```sh
curl --get --data-urlencode "name=' OR 1=1 --" http://127.0.0.1:18081/lab/vulnerable/users/search
curl --get --data-urlencode "name=' OR 1=1 --" http://127.0.0.1:18081/lab/secure/users/search
```

The vulnerable route returns both synthetic users; the parameterized route treats the payload as a literal name.

## Insecure direct object reference

Both document routes require a lab session. The vulnerable route checks only that a session exists. The secure route also includes the authenticated user ID in the ownership query.

1. Log Alice in through `/lab/secure/login` with `alice@example.test` and `Alice-Example-42!`.
2. Use Alice's returned bearer token to request document `200` on both `/lab/vulnerable/documents/200` and `/lab/secure/documents/200`.
3. The vulnerable route returns Bob's synthetic document; the secure route returns 404.

## Weak authentication

- `POST /lab/vulnerable/login` uses SQL string interpolation and stores/checks a weak sample password in plaintext. Alice's sample password is `password123`; Bob's is `bob123`.
- `POST /lab/secure/login` uses a parameterized email lookup, Argon2id password verification, and a generic invalid-credentials response. Alice's secure sample password is `Alice-Example-42!`; Bob's is `Bob-Example-73!`.

Successful lab logins issue random, short-lived bearer tokens held only in the in-memory database. These are exercise fixtures, not production credentials or authentication components.

## Boundaries

Do not connect this service to production databases, real identities, or externally reachable networks. The main Secure360 API does not mount these routes. The lab has no persistent volume and cannot be enabled just by setting a production configuration.
