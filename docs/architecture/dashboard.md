# Secure360 dashboard

The Milestone 8 dashboard uses React, TypeScript, and Vite in `frontend/`.
It calls the existing Secure360 API and does not keep a separate copy of user
or security data in the browser.

## Local development

Use Node.js 20.19+ or 22.12+ for the current Vite toolchain. Start the API,
then run:

```bash
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. The API allows that origin by default for local
development. Configure `CORS_ALLOWED_ORIGIN` on the API if the frontend origin
changes. Set `VITE_API_BASE_URL` at build or dev time to point to another API.

## Authentication

The dashboard uses the login and refresh routes from Milestone 2. Access tokens
are held in React memory and sent in the `Authorization` header. The refresh
token remains in the API's HttpOnly, SameSite=Strict cookie. A failed protected
request attempts one refresh and retries once. Signing out calls the API logout
route and clears the in-memory token and loaded data.

Only `analyst` and `admin` roles can access event, incident, and indicator
records. Audit history is shown only to administrators. The API continues to
enforce every authorization check; the frontend role gate is only a navigation
and feedback aid.

## Current screens

- Overview counts are computed from the current API event, incident, and
  indicator records. The incident status bar reflects the returned case data.
- Security events can be searched and filtered by severity, and their status
  can be updated.
- Incident cases can be created, advanced through valid API transitions, and
  linked to existing security events.
- Threat indicators can be added and reviewed with their source and confidence.
- Administrators can review audit records.

Vulnerability dashboards and scanner reports need a vulnerability ingestion
contract and are deferred. Threat feed enrichment, external integrations, and
automated response are also not performed by the dashboard.
