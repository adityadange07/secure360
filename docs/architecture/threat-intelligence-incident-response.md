# Threat intelligence and incident response

Milestone 7 adds Secure360-owned threat indicator records and incident cases to
the API. Analysts and admins can curate indicators, open incidents, link events,
and move incidents through a constrained status lifecycle. Every create, link,
and status change is audited in the same PostgreSQL transaction.

## Threat indicators

- `POST /api/v1/threat-indicators` — add an indicator.
- `GET /api/v1/threat-indicators?limit=50&offset=0` — list newest indicators.

Request example:

```json
{
  "indicator_type": "domain",
  "value": "Example.COM.",
  "source": "manual-lab",
  "confidence": 70
}
```

Supported types are `ipv4`, `ipv6`, `domain`, and `sha256`. IP addresses are
parsed and canonicalized, domains are lowercased with a trailing dot removed,
and SHA-256 values are lowercased. Domains must be ASCII DNS labels. Values are
not resolved or fetched. Confidence is an integer from 0 to 100. A type, value,
and source tuple is unique; duplicates return HTTP 409. Indicator routes require
an analyst or admin role.

## Incident cases

- `POST /api/v1/incidents` — create a case with title, optional description,
  and severity (`low`, `medium`, `high`, or `critical`).
- `GET /api/v1/incidents?limit=50&offset=0` — list cases by last update.
- `GET /api/v1/incidents/{incident_id}` — retrieve a case.
- `POST /api/v1/incidents/{incident_id}/status` — move a case through its
  lifecycle.
- `POST /api/v1/incidents/{incident_id}/events/{event_id}` — link an existing
  security event to a case.
- `GET /api/v1/incidents/{incident_id}/events` — list linked events.

Valid status transitions are `open` to `investigating`, `contained`, or
`resolved`; `investigating` to `contained` or `resolved`; `contained` to
`investigating` or `resolved`; and `resolved` to `investigating` or `closed`.
Closed cases are terminal. Invalid transitions return HTTP 409. All routes
require an analyst or admin role.

## External integrations

MISP and OpenCTI can later provide curated threat intelligence, DFIR-IRIS can
provide case management, and Shuffle can coordinate response playbooks. They
are not deployed or connected by this milestone. Their credentials, event
mapping, deduplication behavior, and outbound actions need review before any
connector is enabled. The current API performs no enrichment network calls and
no automated containment actions.

On a 16 GB development host, run these integrations separately and only when
needed. Prefer importing explicitly reviewed indicators and events until a
connector has a defined trust boundary, rate limit, audit mapping, and failure
handling policy.
