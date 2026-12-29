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
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tracing::error;
use uuid::Uuid;

pub fn routes() -> Router<AuthState> {
    Router::new()
        .route("/api/v1/events", post(create_event).get(list_events))
        .route("/api/v1/events/{event_id}", get(get_event))
        .route("/api/v1/events/{event_id}/status", post(update_status))
        .layer(DefaultBodyLimit::max(64 * 1024))
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Category {
    Authentication,
    Endpoint,
    Network,
    Vulnerability,
    System,
    Other,
}

impl Category {
    fn as_str(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::Endpoint => "endpoint",
            Self::Network => "network",
            Self::Vulnerability => "vulnerability",
            Self::System => "system",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum EventStatus {
    Open,
    Investigating,
    Resolved,
    FalsePositive,
}

impl EventStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Investigating => "investigating",
            Self::Resolved => "resolved",
            Self::FalsePositive => "false_positive",
        }
    }
}

#[derive(Deserialize)]
struct CreateEventRequest {
    source: String,
    source_event_id: Option<String>,
    event_type: String,
    category: Option<Category>,
    severity: Severity,
    title: String,
    description: Option<String>,
    occurred_at: Option<String>,
}

#[derive(Deserialize)]
struct UpdateStatusRequest {
    status: EventStatus,
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Serialize, FromRow)]
struct EventRecord {
    id: Uuid,
    source: String,
    source_event_id: Option<String>,
    event_type: String,
    category: String,
    classification_method: String,
    severity: String,
    title: String,
    description: Option<String>,
    status: String,
    occurred_at: OffsetDateTime,
    received_at: OffsetDateTime,
    actor_user_id: Option<Uuid>,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
}

fn error_response(status: StatusCode, code: &'static str) -> Response<Body> {
    (status, Json(ErrorResponse { error: code })).into_response()
}

fn internal_error(context: &'static str, error_value: impl std::fmt::Display) -> Response<Body> {
    error!(error = %error_value, context);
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

fn infer_category(event_type: &str) -> Category {
    let kind = event_type.trim().to_ascii_lowercase();
    let prefix = kind.split(['.', ':', '/']).next().unwrap_or_default();
    match prefix {
        "auth" | "authentication" | "identity" | "login" => Category::Authentication,
        "endpoint" | "edr" | "falco" | "process" => Category::Endpoint,
        "network" | "dns" | "proxy" | "firewall" | "ids" | "suricata" | "zeek" => Category::Network,
        "vulnerability" | "vuln" | "cve" | "scanner" => Category::Vulnerability,
        "system" | "audit" | "kernel" => Category::System,
        _ => Category::Other,
    }
}

fn valid_text(value: &str, maximum: usize) -> bool {
    !value.trim().is_empty() && value.trim().len() <= maximum
}

async fn create_event(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Json(input): Json<CreateEventRequest>,
) -> Response<Body> {
    let identity = match require_analyst(&headers, &state).await {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    if !valid_text(&input.source, 100)
        || !valid_text(&input.event_type, 100)
        || !valid_text(&input.title, 255)
        || input
            .source_event_id
            .as_ref()
            .is_some_and(|value| !valid_text(value, 255))
        || input
            .description
            .as_ref()
            .is_some_and(|value| value.len() > 10_000)
    {
        return error_response(StatusCode::BAD_REQUEST, "invalid_event_fields");
    }
    let occurred_at = match input.occurred_at {
        Some(value) => match OffsetDateTime::parse(&value, &Rfc3339) {
            Ok(value) => value,
            Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid_occurred_at"),
        },
        None => OffsetDateTime::now_utc(),
    };
    let (category, classification_method) = match input.category {
        Some(category) => (category, "provided"),
        None => (infer_category(&input.event_type), "rule"),
    };

    let mut transaction = match state.pool.begin().await {
        Ok(transaction) => transaction,
        Err(error_value) => return internal_error("event transaction failed", error_value),
    };
    let event = match sqlx::query_as::<_, EventRecord>(
        "INSERT INTO security_events \
         (source, source_event_id, event_type, category, classification_method, severity, \
          title, description, occurred_at, actor_user_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         RETURNING id, source, source_event_id, event_type, category, classification_method, \
                   severity, title, description, status, occurred_at, received_at, actor_user_id",
    )
    .bind(input.source.trim())
    .bind(input.source_event_id.as_deref().map(str::trim))
    .bind(input.event_type.trim().to_ascii_lowercase())
    .bind(category.as_str())
    .bind(classification_method)
    .bind(input.severity.as_str())
    .bind(input.title.trim())
    .bind(input.description.as_deref().map(str::trim))
    .bind(occurred_at)
    .bind(identity.user_id)
    .fetch_one(&mut *transaction)
    .await
    {
        Ok(event) => event,
        Err(sqlx::Error::Database(database_error))
            if database_error.code().as_deref() == Some("23505") =>
        {
            return error_response(StatusCode::CONFLICT, "duplicate_source_event");
        }
        Err(error_value) => return internal_error("event persistence failed", error_value),
    };
    if let Err(error_value) = audit::record(
        &mut transaction,
        Some(identity.user_id),
        "event.created",
        "security_event",
        Some(event.id),
        json!({
            "source": event.source,
            "category": event.category,
            "severity": event.severity,
            "classification_method": event.classification_method
        }),
    )
    .await
    {
        return internal_error("event audit persistence failed", error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return internal_error("event transaction commit failed", error_value);
    }
    (StatusCode::CREATED, Json(event)).into_response()
}

async fn list_events(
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
    match sqlx::query_as::<_, EventRecord>(
        "SELECT id, source, source_event_id, event_type, category, classification_method, \
                severity, title, description, status, occurred_at, received_at, actor_user_id \
         FROM security_events ORDER BY occurred_at DESC, id DESC LIMIT $1 OFFSET $2",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    {
        Ok(events) => Json(events).into_response(),
        Err(error_value) => internal_error("event list query failed", error_value),
    }
}

async fn get_event(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Path(event_id): Path<String>,
) -> Response<Body> {
    if let Err(response) = require_analyst(&headers, &state).await {
        return response;
    }
    let Ok(event_id) = Uuid::parse_str(&event_id) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_event_id");
    };
    match sqlx::query_as::<_, EventRecord>(
        "SELECT id, source, source_event_id, event_type, category, classification_method, \
                severity, title, description, status, occurred_at, received_at, actor_user_id \
         FROM security_events WHERE id = $1",
    )
    .bind(event_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(event)) => Json(event).into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "event_not_found"),
        Err(error_value) => internal_error("event lookup failed", error_value),
    }
}

async fn update_status(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Path(event_id): Path<String>,
    Json(input): Json<UpdateStatusRequest>,
) -> Response<Body> {
    let identity = match require_analyst(&headers, &state).await {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    let Ok(event_id) = Uuid::parse_str(&event_id) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_event_id");
    };
    let mut transaction = match state.pool.begin().await {
        Ok(transaction) => transaction,
        Err(error_value) => return internal_error("status transaction failed", error_value),
    };
    let updated = match sqlx::query_as::<_, (Uuid, String)>(
        "UPDATE security_events SET status = $2, updated_at = now() WHERE id = $1 \
         RETURNING id, status",
    )
    .bind(event_id)
    .bind(input.status.as_str())
    .fetch_optional(&mut *transaction)
    .await
    {
        Ok(Some(value)) => value,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "event_not_found"),
        Err(error_value) => return internal_error("event status update failed", error_value),
    };
    if let Err(error_value) = audit::record(
        &mut transaction,
        Some(identity.user_id),
        "event.status_changed",
        "security_event",
        Some(updated.0),
        json!({ "status": updated.1 }),
    )
    .await
    {
        return internal_error("status audit persistence failed", error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return internal_error("status transaction commit failed", error_value);
    }
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::{Category, infer_category, valid_text};

    #[test]
    fn event_type_prefixes_classify_expected_categories() {
        assert!(matches!(
            infer_category("auth.login_failed"),
            Category::Authentication
        ));
        assert!(matches!(
            infer_category("suricata.alert"),
            Category::Network
        ));
        assert!(matches!(
            infer_category("edr.process_alert"),
            Category::Endpoint
        ));
        assert!(matches!(
            infer_category("cve.detected"),
            Category::Vulnerability
        ));
        assert!(matches!(infer_category("custom.alert"), Category::Other));
    }

    #[test]
    fn event_text_is_trimmed_and_bounded() {
        assert!(valid_text(" alert ", 10));
        assert!(!valid_text("   ", 10));
        assert!(!valid_text("long event", 5));
    }
}
