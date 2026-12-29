use crate::{
    audit,
    auth::{self, AuthState, Identity},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::FromRow;
use std::net::IpAddr;
use time::OffsetDateTime;
use tracing::error;
use uuid::Uuid;

pub fn routes() -> Router<AuthState> {
    Router::new()
        .route(
            "/api/v1/threat-indicators",
            post(create_indicator).get(list_indicators),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum IndicatorType {
    Ipv4,
    Ipv6,
    Domain,
    Sha256,
}

impl IndicatorType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Domain => "domain",
            Self::Sha256 => "sha256",
        }
    }
}

#[derive(Deserialize)]
struct CreateIndicatorRequest {
    indicator_type: IndicatorType,
    value: String,
    source: String,
    confidence: u8,
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Serialize, FromRow)]
struct IndicatorRecord {
    id: Uuid,
    indicator_type: String,
    indicator_value: String,
    source: String,
    confidence: i16,
    created_by: Option<Uuid>,
    created_at: OffsetDateTime,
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

fn normalize_indicator(kind: IndicatorType, value: &str) -> Option<String> {
    let value = value.trim();
    match kind {
        IndicatorType::Ipv4 => match value.parse::<IpAddr>().ok()? {
            IpAddr::V4(address) => Some(address.to_string()),
            IpAddr::V6(_) => None,
        },
        IndicatorType::Ipv6 => match value.parse::<IpAddr>().ok()? {
            IpAddr::V6(address) => Some(address.to_string()),
            IpAddr::V4(_) => None,
        },
        IndicatorType::Domain => {
            let domain = value.trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty() || domain.len() > 253 || !domain.is_ascii() {
                return None;
            }
            let valid = domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            });
            valid.then_some(domain)
        }
        IndicatorType::Sha256 => (value.len() == 64
            && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase()),
    }
}

async fn create_indicator(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Json(input): Json<CreateIndicatorRequest>,
) -> Response<Body> {
    let identity = match require_analyst(&headers, &state).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(value) = normalize_indicator(input.indicator_type, &input.value) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_indicator_value");
    };
    let source = input.source.trim();
    if source.is_empty() || source.len() > 100 {
        return error_response(StatusCode::BAD_REQUEST, "invalid_indicator_source");
    }
    if input.confidence > 100 {
        return error_response(StatusCode::BAD_REQUEST, "invalid_indicator_confidence");
    }
    let mut transaction = match state.pool.begin().await {
        Ok(value) => value,
        Err(error_value) => return internal_error("indicator transaction failed", error_value),
    };
    let indicator = match sqlx::query_as::<_, IndicatorRecord>(
        "INSERT INTO threat_indicators (indicator_type, indicator_value, source, confidence, created_by) \
         VALUES ($1, $2, $3, $4, $5) \
         RETURNING id, indicator_type, indicator_value, source, confidence, created_by, created_at",
    )
    .bind(input.indicator_type.as_str())
    .bind(&value)
    .bind(source)
    .bind(i16::from(input.confidence))
    .bind(identity.user_id)
    .fetch_one(&mut *transaction)
    .await
    {
        Ok(value) => value,
        Err(sqlx::Error::Database(database_error))
            if database_error.code().as_deref() == Some("23505") =>
        {
            return error_response(StatusCode::CONFLICT, "duplicate_threat_indicator");
        }
        Err(error_value) => return internal_error("indicator persistence failed", error_value),
    };
    if let Err(error_value) = audit::record(
        &mut transaction,
        Some(identity.user_id),
        "threat_indicator.created",
        "threat_indicator",
        Some(indicator.id),
        json!({ "indicator_type": indicator.indicator_type, "source": indicator.source, "confidence": indicator.confidence }),
    )
    .await
    {
        return internal_error("indicator audit failed", error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return internal_error("indicator transaction commit failed", error_value);
    }
    (StatusCode::CREATED, Json(indicator)).into_response()
}

async fn list_indicators(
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
    match sqlx::query_as::<_, IndicatorRecord>(
        "SELECT id, indicator_type, indicator_value, source, confidence, created_by, created_at \
         FROM threat_indicators ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    {
        Ok(indicators) => Json(indicators).into_response(),
        Err(error_value) => internal_error("indicator list query failed", error_value),
    }
}

#[cfg(test)]
mod tests {
    use super::{IndicatorType, normalize_indicator};

    #[test]
    fn indicator_normalization_validates_and_canonicalizes_values() {
        assert_eq!(
            normalize_indicator(IndicatorType::Ipv4, "192.0.2.1"),
            Some("192.0.2.1".to_string())
        );
        assert_eq!(
            normalize_indicator(IndicatorType::Ipv4, "2001:db8::1"),
            None
        );
        assert_eq!(
            normalize_indicator(IndicatorType::Ipv6, "2001:0db8:0:0:0:0:0:1"),
            Some("2001:db8::1".to_string())
        );
        assert_eq!(
            normalize_indicator(IndicatorType::Domain, "Example.COM."),
            Some("example.com".to_string())
        );
        assert_eq!(
            normalize_indicator(IndicatorType::Domain, "bad..example"),
            None
        );
        assert_eq!(
            normalize_indicator(IndicatorType::Sha256, &"A".repeat(64)),
            Some("a".repeat(64))
        );
        assert_eq!(normalize_indicator(IndicatorType::Sha256, "abcd"), None);
    }
}
