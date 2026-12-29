use crate::auth::AuthState;
use axum::{Json, extract::State, http::StatusCode};
use serde::Serialize;

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
}

pub async fn live() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "alive",
        service: "secure360-api",
    })
}

pub async fn ready(
    State(state): State<AuthState>,
) -> Result<Json<HealthResponse>, (StatusCode, Json<HealthResponse>)> {
    match sqlx::query("SELECT 1").execute(&state.pool).await {
        Ok(_) => Ok(Json(HealthResponse {
            status: "ready",
            service: "secure360-api",
        })),
        Err(error) => {
            tracing::error!(error = %error, "Database readiness check failed");
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(HealthResponse {
                    status: "unavailable",
                    service: "secure360-api",
                }),
            ))
        }
    }
}
