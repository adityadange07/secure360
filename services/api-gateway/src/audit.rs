use crate::auth::{self, AuthState};
use axum::{
    Json, Router,
    body::Body,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{FromRow, PgConnection};
use tracing::info;
use uuid::Uuid;

pub(crate) async fn record(
    connection: &mut PgConnection,
    actor_user_id: Option<Uuid>,
    action: &str,
    resource_type: &str,
    resource_id: Option<Uuid>,
    details: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_logs (actor_user_id, action, resource_type, resource_id, details) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(actor_user_id)
    .bind(action)
    .bind(resource_type)
    .bind(resource_id)
    .bind(details)
    .execute(connection)
    .await?;

    info!(
        actor_user_id = ?actor_user_id,
        action,
        resource_type,
        resource_id = ?resource_id,
        "security audit action"
    );
    Ok(())
}

pub fn routes() -> Router<AuthState> {
    Router::new().route("/api/v1/audit", get(list_audit))
}

#[derive(Deserialize)]
struct PageQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Serialize, FromRow)]
struct AuditEntry {
    id: Uuid,
    actor_user_id: Option<Uuid>,
    action: String,
    resource_type: String,
    resource_id: Option<Uuid>,
    details: Value,
    created_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
}

fn error(status: StatusCode, code: &'static str) -> Response<Body> {
    (status, Json(ErrorResponse { error: code })).into_response()
}

async fn list_audit(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response<Body> {
    let identity = match auth::authenticated(&headers, &state).await {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    if !identity.roles.iter().any(|role| role == "admin") {
        return error(StatusCode::FORBIDDEN, "forbidden");
    }
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);
    if !(1..=100).contains(&limit) || offset < 0 {
        return error(StatusCode::BAD_REQUEST, "invalid_pagination");
    }

    match sqlx::query_as::<_, AuditEntry>(
        "SELECT id, actor_user_id, action, resource_type, resource_id, details, created_at \
         FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    {
        Ok(entries) => Json(entries).into_response(),
        Err(error_value) => {
            tracing::error!(error = %error_value, "audit log query failed");
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}
