# Secure360

Secure360 is an open-source-first cybersecurity engineering and SOC platform. The initial foundation uses a Rust/Axum API gateway, PostgreSQL, and Valkey, with services and security integrations added in later milestones.

## Development foundation

- API: Rust, Axum, and Tokio (`services/api-gateway`)
- Data: PostgreSQL 17 and Valkey 8 via Docker Compose
- Local API: `127.0.0.1:18080`

Copy `.env.example` to `.env` and replace the development passwords before starting the containers. `.env` is ignored by Git.

```sh
docker compose up -d
cargo run -p secure360-api
```

The API exposes `/health/live`, `/health/ready`, `/api/v1/version`, authentication routes documented in [docs/security/identity-and-authentication.md](docs/security/identity-and-authentication.md), security event routes documented in [docs/architecture/security-event-management.md](docs/architecture/security-event-management.md), and threat indicator and incident routes documented in [docs/architecture/threat-intelligence-incident-response.md](docs/architecture/threat-intelligence-incident-response.md). The separately opt-in application security lab is documented in [application-security-lab.md](docs/security/application-security-lab.md).

## Dashboard

The React and TypeScript dashboard is in `frontend/`. With the API and local
PostgreSQL running, use Node.js 20.19+ or 22.12+ and start the dashboard:

```sh
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Sign in with an account that has the `analyst`
or `admin` role. Access tokens stay in memory; the browser uses the API's
HttpOnly refresh cookie to resume a session. Set `CORS_ALLOWED_ORIGIN` in the
API environment if the dashboard runs at a different origin. Set
`VITE_API_BASE_URL` when the API is not at `http://127.0.0.1:18080`.

The dashboard currently covers event triage, incident cases, threat indicators,
and administrator audit history. Vulnerability reporting requires a scanner
ingestion API, which is not part of the current backend.

Milestone 5 security checks run in GitHub Actions on pushes, pull requests, and a weekly schedule. Run `scripts/security-scan.sh` locally when Semgrep, Trivy, Gitleaks, and `cargo-audit` are installed.
