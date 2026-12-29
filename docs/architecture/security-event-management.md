# Security event management

Milestone 3 adds a PostgreSQL backed event store to the API gateway. Event ingestion, listing, lookup, and status changes require the `analyst` or `admin` role. Audit log reads require `admin`.

## Event routes

- `POST /api/v1/events` — ingest one event.
- `GET /api/v1/events?limit=50&offset=0` — list newest events, with a maximum page size of 100.
- `GET /api/v1/events/{event_id}` — retrieve an event.
- `POST /api/v1/events/{event_id}/status` — update status using `open`, `investigating`, `resolved`, or `false_positive`.
- `GET /api/v1/audit?limit=50&offset=0` — administrator-only audit history.

Example ingestion request:

```json
{
  "source": "suricata",
  "source_event_id": "alert-00042",
  "event_type": "network.signature_match",
  "severity": "high",
  "title": "Suspicious outbound connection",
  "description": "Synthetic training event",
  "occurred_at": "2026-12-29T10:15:00Z"
}
```

Allowed severities are `info`, `low`, `medium`, `high`, and `critical`. An explicit `category` can be supplied from `authentication`, `endpoint`, `network`, `vulnerability`, `system`, or `other`. When omitted, the API classifies by the first event type prefix and stores whether the category was `provided` or selected by a `rule`.

An optional `(source, source_event_id)` pair is unique. Repeated submissions return HTTP 409 instead of storing duplicate events. Payloads are limited to 64 KiB; descriptions are limited to 10,000 bytes.

## Audit trail

Event creation, event status changes, user registration, and role grants write an audit row in the same database transaction as the change. Rows include actor, action, resource, timestamp, and limited structured details. The service also emits structured `tracing` fields. Audit reads are restricted to admins. The application does not expose audit update or delete operations.

Treat audit data as sensitive. Production deployments should restrict database access and establish retention, backup, and export policies before connecting external security products.
