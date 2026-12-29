use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tracing::error;
use uuid::Uuid;

const ACCESS_TOKEN_SECONDS: u64 = 15 * 60;
const REFRESH_TOKEN_DAYS: u64 = 30;
const REFRESH_COOKIE: &str = "secure360_refresh";
const JWT_ISSUER: &str = "secure360";
const JWT_AUDIENCE: &str = "secure360-api";

#[derive(Clone)]
pub struct AuthState {
    pub pool: PgPool,
    encoding_key: Arc<EncodingKey>,
    decoding_key: Arc<DecodingKey>,
    secure_cookies: bool,
    dummy_password_hash: Arc<String>,
}

impl AuthState {
    pub fn new(pool: PgPool, jwt_secret: String, secure_cookies: bool) -> anyhow::Result<Self> {
        anyhow::ensure!(
            jwt_secret.as_bytes().len() >= 32,
            "JWT_SECRET must be at least 32 bytes"
        );
        let dummy_password_hash = hash_password_sync("secure360-invalid-login-timing-value")?;
        Ok(Self {
            pool,
            encoding_key: Arc::new(EncodingKey::from_secret(jwt_secret.as_bytes())),
            decoding_key: Arc::new(DecodingKey::from_secret(jwt_secret.as_bytes())),
            secure_cookies,
            dummy_password_hash: Arc::new(dummy_password_hash),
        })
    }
}

pub fn routes() -> Router<AuthState> {
    Router::new()
        .route("/api/v1/auth/register", post(register))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/refresh", post(refresh))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/me", get(me))
        .route("/api/v1/admin/users/{user_id}/roles", post(grant_role))
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: String,
}

#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
}

#[derive(Serialize)]
struct UserResponse {
    id: Uuid,
    email: String,
    roles: Vec<String>,
}

#[derive(Deserialize)]
struct GrantRoleRequest {
    role: String,
}

#[derive(Serialize, Deserialize)]
struct AccessClaims {
    sub: String,
    sid: String,
    iss: String,
    aud: String,
    iat: u64,
    exp: u64,
}

pub(crate) struct Identity {
    pub(crate) user_id: Uuid,
    pub(crate) roles: Vec<String>,
}

fn error_response(status: StatusCode, code: &'static str) -> Response<Body> {
    (status, Json(ErrorResponse { error: code })).into_response()
}

fn internal_error(context: &'static str, error_value: impl std::fmt::Display) -> Response<Body> {
    error!(error = %error_value, context);
    error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
}

fn normalize_email(email: &str) -> Option<String> {
    let email = email.trim().to_ascii_lowercase();
    let (local, domain) = email.split_once('@')?;
    if email.len() > 254
        || local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || email.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(email)
}

fn validate_password(password: &str) -> bool {
    (12..=128).contains(&password.len())
}

fn hash_password_sync(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|error_value| anyhow::anyhow!(error_value.to_string()))?
        .to_string())
}

async fn hash_password(password: String) -> anyhow::Result<String> {
    tokio::task::spawn_blocking(move || hash_password_sync(&password)).await?
}

async fn verify_password(password: String, encoded_hash: String) -> anyhow::Result<bool> {
    tokio::task::spawn_blocking(move || {
        let parsed_hash = PasswordHash::new(&encoded_hash)
            .map_err(|error_value| anyhow::anyhow!(error_value.to_string()))?;
        Ok::<bool, anyhow::Error>(
            Argon2::default()
                .verify_password(password.as_bytes(), &parsed_hash)
                .is_ok(),
        )
    })
    .await?
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn make_access_token(state: &AuthState, user_id: Uuid, session_id: Uuid) -> anyhow::Result<String> {
    let issued_at = now_epoch();
    let claims = AccessClaims {
        sub: user_id.to_string(),
        sid: session_id.to_string(),
        iss: JWT_ISSUER.to_string(),
        aud: JWT_AUDIENCE.to_string(),
        iat: issued_at,
        exp: issued_at + ACCESS_TOKEN_SECONDS,
    };
    Ok(encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &state.encoding_key,
    )?)
}

fn make_refresh_token(session_id: Uuid) -> String {
    let mut secret = [0_u8; 32];
    OsRng.fill_bytes(&mut secret);
    format!("{session_id}.{}", URL_SAFE_NO_PAD.encode(secret))
}

fn refresh_session_id(refresh_token: &str) -> Option<Uuid> {
    let (session_id, secret) = refresh_token.split_once('.')?;
    if URL_SAFE_NO_PAD.decode(secret).ok()?.len() != 32 {
        return None;
    }
    Uuid::parse_str(session_id).ok()
}

fn refresh_hash(refresh_token: &str) -> Vec<u8> {
    Sha256::digest(refresh_token.as_bytes()).to_vec()
}

fn set_refresh_cookie(response: &mut Response, refresh_token: &str, secure: bool) {
    let secure_attribute = if secure { "; Secure" } else { "" };
    let value = format!(
        "{REFRESH_COOKIE}={refresh_token}; Path=/api/v1/auth; Max-Age={}; HttpOnly; SameSite=Strict{secure_attribute}",
        REFRESH_TOKEN_DAYS * 24 * 60 * 60
    );
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&value).expect("refresh token is header-safe"),
    );
}

fn clear_refresh_cookie(response: &mut Response, secure: bool) {
    let secure_attribute = if secure { "; Secure" } else { "" };
    let value = format!(
        "{REFRESH_COOKIE}=; Path=/api/v1/auth; Max-Age=0; HttpOnly; SameSite=Strict{secure_attribute}"
    );
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&value).expect("static cookie is header-safe"),
    );
}

fn read_refresh_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == REFRESH_COOKIE).then(|| value.to_string()))
}

async fn issue_session(state: &AuthState, user_id: Uuid) -> anyhow::Result<(String, String)> {
    let session_id = Uuid::new_v4();
    let refresh_token = make_refresh_token(session_id);
    let token_hash = refresh_hash(&refresh_token);
    sqlx::query(
        "INSERT INTO user_sessions (id, user_id, refresh_token_hash, expires_at) \
         VALUES ($1, $2, $3, now() + ($4 * interval '1 day'))",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(token_hash)
    .bind(REFRESH_TOKEN_DAYS as i64)
    .execute(&state.pool)
    .await?;
    Ok((
        make_access_token(state, user_id, session_id)?,
        refresh_token,
    ))
}

pub(crate) async fn authenticated(
    headers: &HeaderMap,
    state: &AuthState,
) -> Result<Identity, Response<Body>> {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return Err(error_response(StatusCode::UNAUTHORIZED, "unauthorized"));
    };

    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&[JWT_ISSUER]);
    validation.set_audience(&[JWT_AUDIENCE]);
    let claims = match decode::<AccessClaims>(token, &state.decoding_key, &validation) {
        Ok(token_data) => token_data.claims,
        Err(_) => return Err(error_response(StatusCode::UNAUTHORIZED, "unauthorized")),
    };
    let (Ok(user_id), Ok(session_id)) =
        (Uuid::parse_str(&claims.sub), Uuid::parse_str(&claims.sid))
    else {
        return Err(error_response(StatusCode::UNAUTHORIZED, "unauthorized"));
    };

    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_sessions \
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now() \
         AND EXISTS (SELECT 1 FROM users WHERE id = $2 AND disabled_at IS NULL))",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|error_value| internal_error("session validation failed", error_value))?;
    if !active {
        return Err(error_response(StatusCode::UNAUTHORIZED, "unauthorized"));
    }

    let roles = sqlx::query_scalar::<_, String>(
        "SELECT roles.name FROM roles JOIN user_roles ON user_roles.role_id = roles.id \
         WHERE user_roles.user_id = $1 ORDER BY roles.name",
    )
    .bind(user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|error_value| internal_error("role lookup failed", error_value))?;
    Ok(Identity { user_id, roles })
}

async fn register(
    State(state): State<AuthState>,
    Json(input): Json<Credentials>,
) -> Response<Body> {
    let Some(email) = normalize_email(&input.email) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_email");
    };
    if !validate_password(&input.password) {
        return error_response(StatusCode::BAD_REQUEST, "password_must_be_12_to_128_bytes");
    }
    let password_hash = match hash_password(input.password).await {
        Ok(value) => value,
        Err(error_value) => return internal_error("password hashing failed", error_value),
    };

    let mut transaction = match state.pool.begin().await {
        Ok(value) => value,
        Err(error_value) => return internal_error("registration transaction failed", error_value),
    };
    let user_id: Uuid = match sqlx::query_scalar(
        "INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id",
    )
    .bind(&email)
    .bind(password_hash)
    .fetch_one(&mut *transaction)
    .await
    {
        Ok(value) => value,
        Err(sqlx::Error::Database(database_error))
            if database_error.code().as_deref() == Some("23505") =>
        {
            return error_response(StatusCode::CONFLICT, "account_unavailable");
        }
        Err(error_value) => return internal_error("user registration failed", error_value),
    };
    if let Err(error_value) = sqlx::query(
        "INSERT INTO user_roles (user_id, role_id) SELECT $1, id FROM roles WHERE name = 'user'",
    )
    .bind(user_id)
    .execute(&mut *transaction)
    .await
    {
        return internal_error("default role assignment failed", error_value);
    }
    if let Err(error_value) = audit::record(
        &mut *transaction,
        Some(user_id),
        "user.registered",
        "user",
        Some(user_id),
        json!({ "email": email }),
    )
    .await
    {
        return internal_error("registration audit failed", error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return internal_error("registration commit failed", error_value);
    }

    match issue_session(&state, user_id).await {
        Ok((access_token, refresh_token)) => {
            let mut response = (
                StatusCode::CREATED,
                Json(TokenResponse {
                    access_token,
                    token_type: "Bearer",
                    expires_in: ACCESS_TOKEN_SECONDS,
                }),
            )
                .into_response();
            set_refresh_cookie(&mut response, &refresh_token, state.secure_cookies);
            response
        }
        Err(error_value) => internal_error("session creation failed", error_value),
    }
}

async fn login(State(state): State<AuthState>, Json(input): Json<Credentials>) -> Response<Body> {
    let email = match normalize_email(&input.email) {
        Some(value) => value,
        None => return error_response(StatusCode::UNAUTHORIZED, "invalid_credentials"),
    };
    let row = match sqlx::query_as::<_, (Uuid, String, bool)>(
        "SELECT id, password_hash, disabled_at IS NOT NULL FROM users WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(value) => value,
        Err(error_value) => return internal_error("login lookup failed", error_value),
    };
    let hash = row
        .as_ref()
        .map(|(_, hash, _)| hash.clone())
        .unwrap_or_else(|| (*state.dummy_password_hash).clone());
    let password_matches = match verify_password(input.password, hash).await {
        Ok(value) => value,
        Err(error_value) => return internal_error("password verification failed", error_value),
    };
    let Some((user_id, _, disabled)) = row else {
        return error_response(StatusCode::UNAUTHORIZED, "invalid_credentials");
    };
    if !password_matches || disabled {
        return error_response(StatusCode::UNAUTHORIZED, "invalid_credentials");
    }

    match issue_session(&state, user_id).await {
        Ok((access_token, refresh_token)) => {
            let mut response = Json(TokenResponse {
                access_token,
                token_type: "Bearer",
                expires_in: ACCESS_TOKEN_SECONDS,
            })
            .into_response();
            set_refresh_cookie(&mut response, &refresh_token, state.secure_cookies);
            response
        }
        Err(error_value) => internal_error("session creation failed", error_value),
    }
}

async fn refresh(State(state): State<AuthState>, headers: HeaderMap) -> Response<Body> {
    let Some(old_token) = read_refresh_cookie(&headers) else {
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let Some(session_id) = refresh_session_id(&old_token) else {
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let mut transaction = match state.pool.begin().await {
        Ok(value) => value,
        Err(error_value) => return internal_error("refresh transaction failed", error_value),
    };
    let session = match sqlx::query_as::<_, (Uuid, Vec<u8>, bool, bool)>(
        "SELECT user_id, refresh_token_hash, revoked_at IS NOT NULL, expires_at > now() \
         FROM user_sessions WHERE id = $1 FOR UPDATE",
    )
    .bind(session_id)
    .fetch_optional(&mut *transaction)
    .await
    {
        Ok(value) => value,
        Err(error_value) => return internal_error("refresh session lookup failed", error_value),
    };
    let Some((user_id, stored_hash, revoked, unexpired)) = session else {
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let token_hash = refresh_hash(&old_token);
    if revoked || !unexpired || stored_hash.as_slice() != token_hash.as_slice() {
        if !revoked && unexpired {
            if let Err(error_value) =
                sqlx::query("UPDATE user_sessions SET revoked_at = now() WHERE id = $1")
                    .bind(session_id)
                    .execute(&mut *transaction)
                    .await
            {
                return internal_error("refresh replay revocation failed", error_value);
            }
            if let Err(error_value) = transaction.commit().await {
                return internal_error("refresh replay commit failed", error_value);
            }
        }
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    let new_token = make_refresh_token(session_id);
    let new_hash = refresh_hash(&new_token);
    if let Err(error_value) = sqlx::query(
        "UPDATE user_sessions SET refresh_token_hash = $2, last_used_at = now() WHERE id = $1",
    )
    .bind(session_id)
    .bind(new_hash)
    .execute(&mut *transaction)
    .await
    {
        return internal_error("refresh rotation failed", error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return internal_error("refresh commit failed", error_value);
    }

    match make_access_token(&state, user_id, session_id) {
        Ok(access_token) => {
            let mut response = Json(TokenResponse {
                access_token,
                token_type: "Bearer",
                expires_in: ACCESS_TOKEN_SECONDS,
            })
            .into_response();
            set_refresh_cookie(&mut response, &new_token, state.secure_cookies);
            response
        }
        Err(error_value) => internal_error("access token creation failed", error_value),
    }
}

async fn logout(State(state): State<AuthState>, headers: HeaderMap) -> Response<Body> {
    if let Some(token) = read_refresh_cookie(&headers) {
        if let Some(session_id) = refresh_session_id(&token) {
            if let Err(error_value) = sqlx::query(
                "UPDATE user_sessions SET revoked_at = now() WHERE id = $1 AND refresh_token_hash = $2 AND revoked_at IS NULL",
            )
            .bind(session_id)
            .bind(refresh_hash(&token))
            .execute(&state.pool)
            .await
            {
                return internal_error("logout revocation failed", error_value);
            }
        }
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    clear_refresh_cookie(&mut response, state.secure_cookies);
    response
}

async fn me(State(state): State<AuthState>, headers: HeaderMap) -> Response<Body> {
    let identity = match authenticated(&headers, &state).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let user = match sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, email FROM users WHERE id = $1 AND disabled_at IS NULL",
    )
    .bind(identity.user_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(value)) => value,
        Ok(None) => return error_response(StatusCode::UNAUTHORIZED, "unauthorized"),
        Err(error_value) => return internal_error("current user lookup failed", error_value),
    };
    Json(UserResponse {
        id: user.0,
        email: user.1,
        roles: identity.roles,
    })
    .into_response()
}

async fn grant_role(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(input): Json<GrantRoleRequest>,
) -> Response<Body> {
    let identity = match authenticated(&headers, &state).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if !identity.roles.iter().any(|role| role == "admin") {
        return error_response(StatusCode::FORBIDDEN, "forbidden");
    }
    let Ok(user_id) = Uuid::parse_str(&user_id) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_user_id");
    };
    if !matches!(input.role.as_str(), "user" | "analyst" | "admin") {
        return error_response(StatusCode::BAD_REQUEST, "invalid_role");
    }
    let mut transaction = match state.pool.begin().await {
        Ok(transaction) => transaction,
        Err(error_value) => return internal_error("role grant transaction failed", error_value),
    };
    let result = sqlx::query(
        "INSERT INTO user_roles (user_id, role_id) \
         SELECT $1, id FROM roles WHERE name = $2 \
         ON CONFLICT (user_id, role_id) DO NOTHING",
    )
    .bind(user_id)
    .bind(&input.role)
    .execute(&mut *transaction)
    .await;
    if let Err(error_value) = result {
        return internal_error("role grant failed", error_value);
    }
    if let Err(error_value) = audit::record(
        &mut *transaction,
        Some(identity.user_id),
        "user.role_granted",
        "user",
        Some(user_id),
        json!({ "role": input.role }),
    )
    .await
    {
        return internal_error("role grant audit failed", error_value);
    }
    match transaction.commit().await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error_value) => internal_error("role grant commit failed", error_value),
    }
}

#[cfg(test)]
mod tests {
    use super::{normalize_email, refresh_session_id, validate_password};
    use uuid::Uuid;

    #[test]
    fn email_is_trimmed_and_case_folded() {
        assert_eq!(
            normalize_email("  Analyst@Example.org "),
            Some("analyst@example.org".to_string())
        );
    }

    #[test]
    fn invalid_email_is_rejected() {
        assert!(normalize_email("not-an-email").is_none());
        assert!(normalize_email("a @example.org").is_none());
    }

    #[test]
    fn password_length_is_bounded() {
        assert!(!validate_password("short"));
        assert!(validate_password("a-longer-password"));
        assert!(!validate_password(&"x".repeat(129)));
    }

    #[test]
    fn refresh_token_has_a_valid_session_id_and_secret() {
        let session_id = Uuid::new_v4();
        let token = format!(
            "{session_id}.{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                [7_u8; 32]
            )
        );
        assert_eq!(refresh_session_id(&token), Some(session_id));
        assert!(refresh_session_id("invalid.token").is_none());
    }
}
use crate::audit;
