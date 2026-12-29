use crate::{
    audit,
    auth::{self, AuthState, Identity},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::FromRow;
use time::OffsetDateTime;
use tracing::error;
use uuid::Uuid;

pub fn routes() -> Router<AuthState> {
    Router::new()
        .route(
            "/api/v1/incidents",
            post(create_incident).get(list_incidents),
        )
        .route("/api/v1/incidents/{incident_id}", get(get_incident))
        .route(
            "/api/v1/incidents/{incident_id}/status",
            post(update_status),
        )
        .route(
            "/api/v1/incidents/{incident_id}/events",
            get(list_incident_events),
        )
        .route(
            "/api/v1/incidents/{incident_id}/events/{event_id}",
            post(link_event),
        )
        .layer(DefaultBodyLimit::max(32 * 1024))
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum IncidentStatus {
    Open,
    Investigating,
    Contained,
    Resolved,
    Closed,
}

impl IncidentStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Investigating => "investigating",
            Self::Contained => "contained",
            Self::Resolved => "resolved",
            Self::Closed => "closed",
        }
    }
}

#[derive(Deserialize)]
struct CreateIncidentRequest {
    title: String,
    description: Option<String>,
    severity: Severity,
}

#[derive(Deserialize)]
struct UpdateStatusRequest {
    status: IncidentStatus,
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Serialize, FromRow)]
struct IncidentRecord {
    id: Uuid,
    title: String,
    description: Option<String>,
    severity: String,
    status: String,
    created_by: Option<Uuid>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

#[derive(Serialize, FromRow)]
struct IncidentEvent {
    id: Uuid,
    source: String,
    event_type: String,
    severity: String,
    title: String,
    status: String,
    occurred_at: OffsetDateTime,
    linked_at: OffsetDateTime,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
}

fn error_response(status: StatusCode, code: &'static str) -> Response<Body> {
    (status, Json(ErrorResponse { error: code })).into_response()
}

fn internal_error(context: &'static str, value: impl std::fmt::Display) -> Response<Body> {
    error!(error = %value, context);
    error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
}

async fn require_analyst(
    headers: &HeaderMap,
    state: &AuthState,
) -> Result<Identity, Response<Body>> {
    let identity = auth::authenticated(headers, state).await?;
    if identity
        .roles
        .iter()
        .any(|role| role == "analyst" || role == "admin")
    {
        Ok(identity)
    } else {
        Err(error_response(StatusCode::FORBIDDEN, "forbidden"))
    }
}

fn valid_text(value: &str, maximum: usize) -> bool {
    !value.trim().is_empty() && value.trim().len() <= maximum
}

async fn create_incident(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Json(input): Json<CreateIncidentRequest>,
) -> Response<Body> {
    let identity = match require_analyst(&headers, &state).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if !valid_text(&input.title, 255)
        || input
            .description
            .as_ref()
            .is_some_and(|value| value.len() > 10_000)
    {
        return error_response(StatusCode::BAD_REQUEST, "invalid_incident_fields");
    }
    let mut transaction = match state.pool.begin().await {
        Ok(value) => value,
        Err(error_value) => return internal_error("incident transaction failed", error_value),
    };
    let incident = match sqlx::query_as::<_, IncidentRecord>(
        "INSERT INTO incidents (title, description, severity, created_by) VALUES ($1, $2, $3, $4) \
         RETURNING id, title, description, severity, status, created_by, created_at, updated_at",
    )
    .bind(input.title.trim())
    .bind(input.description.as_deref().map(str::trim))
    .bind(input.severity.as_str())
    .bind(identity.user_id)
    .fetch_one(&mut *transaction)
    .await
    {
        Ok(value) => value,
        Err(error_value) => return internal_error("incident persistence failed", error_value),
    };
    if let Err(error_value) = audit::record(
        &mut transaction,
        Some(identity.user_id),
        "incident.created",
        "incident",
        Some(incident.id),
        json!({ "severity": incident.severity }),
    )
    .await
    {
        return internal_error("incident audit failed", error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return internal_error("incident transaction commit failed", error_value);
    }
    (StatusCode::CREATED, Json(incident)).into_response()
}

async fn list_incidents(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response<Body> {
    if let Err(response) = require_analyst(&headers, &state).await {
        return response;
    }
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);
    if !(1..=100).contains(&limit) || offset < 0 {
        return error_response(StatusCode::BAD_REQUEST, "invalid_pagination");
    }
    match sqlx::query_as::<_, IncidentRecord>(
        "SELECT id, title, description, severity, status, created_by, created_at, updated_at \
         FROM incidents ORDER BY updated_at DESC, id DESC LIMIT $1 OFFSET $2",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    {
        Ok(incidents) => Json(incidents).into_response(),
        Err(error_value) => internal_error("incident list query failed", error_value),
    }
}

async fn get_incident(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Path(incident_id): Path<String>,
) -> Response<Body> {
    if let Err(response) = require_analyst(&headers, &state).await {
        return response;
    }
    let Ok(incident_id) = Uuid::parse_str(&incident_id) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_incident_id");
    };
    match sqlx::query_as::<_, IncidentRecord>(
        "SELECT id, title, description, severity, status, created_by, created_at, updated_at \
         FROM incidents WHERE id = $1",
    )
    .bind(incident_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(incident)) => Json(incident).into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "incident_not_found"),
        Err(error_value) => internal_error("incident lookup failed", error_value),
    }
}

fn valid_transition(from: &str, to: IncidentStatus) -> bool {
    matches!(
        (from, to),
        (
            "open",
            IncidentStatus::Investigating | IncidentStatus::Contained | IncidentStatus::Resolved,
        ) | (
            "investigating",
            IncidentStatus::Contained | IncidentStatus::Resolved
        ) | (
            "contained",
            IncidentStatus::Investigating | IncidentStatus::Resolved
        ) | (
            "resolved",
            IncidentStatus::Investigating | IncidentStatus::Closed
        )
    )
}

async fn update_status(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Path(incident_id): Path<String>,
    Json(input): Json<UpdateStatusRequest>,
) -> Response<Body> {
    let identity = match require_analyst(&headers, &state).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Ok(incident_id) = Uuid::parse_str(&incident_id) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_incident_id");
    };
    let mut transaction = match state.pool.begin().await {
        Ok(value) => value,
        Err(error_value) => {
            return internal_error("incident status transaction failed", error_value);
        }
    };
    let current = match sqlx::query_scalar::<_, String>(
        "SELECT status FROM incidents WHERE id = $1 FOR UPDATE",
    )
    .bind(incident_id)
    .fetch_optional(&mut *transaction)
    .await
    {
        Ok(Some(value)) => value,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "incident_not_found"),
        Err(error_value) => return internal_error("incident status lookup failed", error_value),
    };
    if !valid_transition(&current, input.status) {
        return error_response(StatusCode::CONFLICT, "invalid_incident_status_transition");
    }
    if let Err(error_value) =
        sqlx::query("UPDATE incidents SET status = $2, updated_at = now() WHERE id = $1")
            .bind(incident_id)
            .bind(input.status.as_str())
            .execute(&mut *transaction)
            .await
    {
        return internal_error("incident status update failed", error_value);
    }
    if let Err(error_value) = audit::record(
        &mut transaction,
        Some(identity.user_id),
        "incident.status_changed",
        "incident",
        Some(incident_id),
        json!({ "from": current, "to": input.status.as_str() }),
    )
    .await
    {
        return internal_error("incident status audit failed", error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return internal_error("incident status transaction commit failed", error_value);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn link_event(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Path((incident_id, event_id)): Path<(String, String)>,
) -> Response<Body> {
    let identity = match require_analyst(&headers, &state).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let (Ok(incident_id), Ok(event_id)) =
        (Uuid::parse_str(&incident_id), Uuid::parse_str(&event_id))
    else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_incident_or_event_id");
    };
    let mut transaction = match state.pool.begin().await {
        Ok(value) => value,
        Err(error_value) => {
            return internal_error("incident event transaction failed", error_value);
        }
    };
    let result = sqlx::query(
        "INSERT INTO incident_events (incident_id, event_id, linked_by) \
         SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM incidents WHERE id = $1) \
         AND EXISTS (SELECT 1 FROM security_events WHERE id = $2)",
    )
    .bind(incident_id)
    .bind(event_id)
    .bind(identity.user_id)
    .execute(&mut *transaction)
    .await;
    match result {
        Ok(query_result) if query_result.rows_affected() == 0 => {
            return error_response(StatusCode::NOT_FOUND, "incident_or_event_not_found");
        }
        Ok(_) => {}
        Err(sqlx::Error::Database(database_error))
            if database_error.code().as_deref() == Some("23505") =>
        {
            return error_response(StatusCode::CONFLICT, "event_already_linked");
        }
        Err(error_value) => return internal_error("incident event link failed", error_value),
    }
    if let Err(error_value) = audit::record(
        &mut transaction,
        Some(identity.user_id),
        "incident.event_linked",
        "incident",
        Some(incident_id),
        json!({ "event_id": event_id }),
    )
    .await
    {
        return internal_error("incident event audit failed", error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return internal_error("incident event transaction commit failed", error_value);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn list_incident_events(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Path(incident_id): Path<String>,
) -> Response<Body> {
    if let Err(response) = require_analyst(&headers, &state).await {
        return response;
    }
    let Ok(incident_id) = Uuid::parse_str(&incident_id) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_incident_id");
    };
    let exists = match sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM incidents WHERE id = $1)",
    )
    .bind(incident_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(value) => value,
        Err(error_value) => return internal_error("incident event lookup failed", error_value),
    };
    if !exists {
        return error_response(StatusCode::NOT_FOUND, "incident_not_found");
    }
    match sqlx::query_as::<_, IncidentEvent>(
        "SELECT events.id, events.source, events.event_type, events.severity, events.title, \
                events.status, events.occurred_at, incident_events.linked_at \
         FROM incident_events JOIN security_events AS events ON events.id = incident_events.event_id \
         WHERE incident_events.incident_id = $1 ORDER BY incident_events.linked_at, events.id",
    )
    .bind(incident_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(events) => Json(events).into_response(),
        Err(error_value) => internal_error("incident event list failed", error_value),
    }
}

#[cfg(test)]
mod tests {
    use super::{IncidentStatus, valid_transition};

    #[test]
    fn incident_status_transitions_follow_response_lifecycle() {
        assert!(valid_transition("open", IncidentStatus::Investigating));
        assert!(valid_transition("investigating", IncidentStatus::Contained));
        assert!(valid_transition("contained", IncidentStatus::Resolved));
        assert!(valid_transition("resolved", IncidentStatus::Closed));
        assert!(valid_transition("resolved", IncidentStatus::Investigating));
        assert!(!valid_transition("open", IncidentStatus::Closed));
        assert!(!valid_transition("closed", IncidentStatus::Investigating));
    }
}
