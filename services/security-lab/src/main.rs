use anyhow::{Context, Result, bail};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sqlx::{AssertSqlSafe, FromRow, SqlitePool, sqlite::SqlitePoolOptions};
use std::{env, sync::Arc};
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Clone)]
struct LabState {
    pool: SqlitePool,
    dummy_password_hash: Arc<String>,
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct SearchQuery {
    name: String,
}

#[derive(Serialize, FromRow)]
struct LabUser {
    id: i64,
    email: String,
    display_name: String,
}

#[derive(Serialize, FromRow)]
struct LabDocument {
    id: i64,
    owner_user_id: i64,
    title: String,
    content: String,
}

#[derive(Serialize)]
struct LoginResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
}

fn error_response(status: StatusCode, code: &'static str) -> Response<Body> {
    (status, Json(ErrorResponse { error: code })).into_response()
}

fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|error_value| anyhow::anyhow!(error_value.to_string()))?
        .to_string())
}

async fn verify_password(password: String, encoded_hash: String) -> Result<bool> {
    tokio::task::spawn_blocking(move || {
        let parsed = PasswordHash::new(&encoded_hash)
            .map_err(|error_value| anyhow::anyhow!(error_value.to_string()))?;
        Ok::<bool, anyhow::Error>(
            Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok(),
        )
    })
    .await?
}

async fn initialize_state() -> Result<LabState> {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await?;
    sqlx::query(
        "CREATE TABLE lab_users (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            vulnerable_password TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )",
    )
    .execute(&pool)
    .await?;
    sqlx::query(
        "CREATE TABLE lab_documents (
            id INTEGER PRIMARY KEY,
            owner_user_id INTEGER NOT NULL REFERENCES lab_users(id),
            title TEXT NOT NULL,
            content TEXT NOT NULL
        )",
    )
    .execute(&pool)
    .await?;
    sqlx::query(
        "CREATE TABLE lab_sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES lab_users(id),
            expires_at INTEGER NOT NULL
        )",
    )
    .execute(&pool)
    .await?;

    let alice_hash = hash_password("Alice-Example-42!")?;
    let bob_hash = hash_password("Bob-Example-73!")?;
    let dummy_password_hash = hash_password("secure360-lab-nonexistent-user")?;
    sqlx::query(
        "INSERT INTO lab_users (id, email, display_name, vulnerable_password, password_hash) \
         VALUES (1, 'alice@example.test', 'Alice Example', 'password123', $1), \
                (2, 'bob@example.test', 'Bob Example', 'bob123', $2)",
    )
    .bind(alice_hash)
    .bind(bob_hash)
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO lab_documents (id, owner_user_id, title, content) VALUES \
         (100, 1, 'Alice training notes', 'Synthetic document owned by Alice.'), \
         (200, 2, 'Bob incident notes', 'Synthetic document owned by Bob.')",
    )
    .execute(&pool)
    .await?;

    Ok(LabState {
        pool,
        dummy_password_hash: Arc::new(dummy_password_hash),
    })
}

fn routes() -> Router<LabState> {
    Router::new()
        .route("/health/live", get(|| async { "security lab ready" }))
        .route("/lab/vulnerable/users/search", get(search_vulnerable))
        .route("/lab/secure/users/search", get(search_secure))
        .route("/lab/vulnerable/login", post(login_vulnerable))
        .route("/lab/secure/login", post(login_secure))
        .route(
            "/lab/vulnerable/documents/{document_id}",
            get(document_vulnerable),
        )
        .route("/lab/secure/documents/{document_id}", get(document_secure))
        .layer(DefaultBodyLimit::max(8 * 1024))
}

async fn search_vulnerable(
    State(state): State<LabState>,
    Query(query): Query<SearchQuery>,
) -> Response<Body> {
    // Intentionally unsafe SQL concatenation; this route uses synthetic in-memory records only.
    match query_users_vulnerable(&state.pool, &query.name).await {
        Ok(users) => Json(users).into_response(),
        Err(error_value) => {
            error!(error = %error_value, "lab vulnerable search failed");
            error_response(StatusCode::BAD_REQUEST, "query_failed")
        }
    }
}

async fn search_secure(
    State(state): State<LabState>,
    Query(query): Query<SearchQuery>,
) -> Response<Body> {
    match query_users_secure(&state.pool, &query.name).await {
        Ok(users) => Json(users).into_response(),
        Err(error_value) => {
            error!(error = %error_value, "lab secure search failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}

async fn query_users_vulnerable(
    pool: &SqlitePool,
    name: &str,
) -> Result<Vec<LabUser>, sqlx::Error> {
    let statement =
        format!("SELECT id, email, display_name FROM lab_users WHERE display_name LIKE '%{name}%'");
    sqlx::query_as::<_, LabUser>(AssertSqlSafe(statement))
        .fetch_all(pool)
        .await
}

async fn query_users_secure(pool: &SqlitePool, name: &str) -> Result<Vec<LabUser>, sqlx::Error> {
    let pattern = format!("%{name}%");
    sqlx::query_as::<_, LabUser>(
        "SELECT id, email, display_name FROM lab_users WHERE display_name LIKE ?1",
    )
    .bind(pattern)
    .fetch_all(pool)
    .await
}

async fn login_vulnerable(
    State(state): State<LabState>,
    Json(input): Json<Credentials>,
) -> Response<Body> {
    if input.email.len() > 512 || input.password.len() > 512 {
        return error_response(StatusCode::BAD_REQUEST, "invalid_credentials");
    }
    // Intentionally unsafe query and plaintext password check for the isolated exercise.
    let statement = format!(
        "SELECT id FROM lab_users WHERE email = '{}' AND vulnerable_password = '{}'",
        input.email, input.password
    );
    let user_id = match sqlx::query_scalar::<_, i64>(AssertSqlSafe(statement))
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(user_id)) => user_id,
        Ok(None) => return error_response(StatusCode::UNAUTHORIZED, "invalid_credentials"),
        Err(_) => return error_response(StatusCode::UNAUTHORIZED, "invalid_credentials"),
    };
    issue_session(&state.pool, user_id).await
}

async fn login_secure(
    State(state): State<LabState>,
    Json(input): Json<Credentials>,
) -> Response<Body> {
    if input.email.len() > 254 || input.password.len() > 1024 {
        return error_response(StatusCode::UNAUTHORIZED, "invalid_credentials");
    }
    let row = match sqlx::query_as::<_, (i64, String)>(
        "SELECT id, password_hash FROM lab_users WHERE email = ?1",
    )
    .bind(input.email.trim().to_ascii_lowercase())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(row) => row,
        Err(error_value) => {
            error!(error = %error_value, "lab secure login lookup failed");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        }
    };
    let hash = row
        .as_ref()
        .map(|(_, hash)| hash.clone())
        .unwrap_or_else(|| (*state.dummy_password_hash).clone());
    let valid = match verify_password(input.password, hash).await {
        Ok(valid) => valid,
        Err(error_value) => {
            error!(error = %error_value, "lab secure password verification failed");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        }
    };
    let Some((user_id, _)) = row else {
        return error_response(StatusCode::UNAUTHORIZED, "invalid_credentials");
    };
    if !valid {
        return error_response(StatusCode::UNAUTHORIZED, "invalid_credentials");
    }
    issue_session(&state.pool, user_id).await
}

async fn issue_session(pool: &SqlitePool, user_id: i64) -> Response<Body> {
    let mut random = [0_u8; 32];
    OsRng.fill_bytes(&mut random);
    let access_token = URL_SAFE_NO_PAD.encode(random);
    match sqlx::query(
        "INSERT INTO lab_sessions (token, user_id, expires_at) VALUES (?1, ?2, unixepoch() + 900)",
    )
    .bind(&access_token)
    .bind(user_id)
    .execute(pool)
    .await
    {
        Ok(_) => Json(LoginResponse {
            access_token,
            token_type: "Bearer",
            expires_in: 900,
        })
        .into_response(),
        Err(error_value) => {
            error!(error = %error_value, "lab session creation failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}

async fn authenticated_user(headers: &HeaderMap, pool: &SqlitePool) -> Result<i64, Response<Body>> {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return Err(error_response(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    match sqlx::query_scalar::<_, i64>(
        "SELECT user_id FROM lab_sessions WHERE token = ?1 AND expires_at > unixepoch()",
    )
    .bind(token)
    .fetch_optional(pool)
    .await
    {
        Ok(Some(user_id)) => Ok(user_id),
        Ok(None) => Err(error_response(StatusCode::UNAUTHORIZED, "unauthorized")),
        Err(error_value) => {
            error!(error = %error_value, "lab session lookup failed");
            Err(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
            ))
        }
    }
}

async fn document_vulnerable(
    State(state): State<LabState>,
    headers: HeaderMap,
    Path(document_id): Path<i64>,
) -> Response<Body> {
    if let Err(response) = authenticated_user(&headers, &state.pool).await {
        return response;
    }
    // Intentionally checks only that the caller is logged in, not document ownership.
    match sqlx::query_as::<_, LabDocument>(
        "SELECT id, owner_user_id, title, content FROM lab_documents WHERE id = ?1",
    )
    .bind(document_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(document)) => Json(document).into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "document_not_found"),
        Err(error_value) => {
            error!(error = %error_value, "lab vulnerable document lookup failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}

async fn document_secure(
    State(state): State<LabState>,
    headers: HeaderMap,
    Path(document_id): Path<i64>,
) -> Response<Body> {
    let user_id = match authenticated_user(&headers, &state.pool).await {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    match sqlx::query_as::<_, LabDocument>(
        "SELECT id, owner_user_id, title, content FROM lab_documents \
         WHERE id = ?1 AND owner_user_id = ?2",
    )
    .bind(document_id)
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(document)) => Json(document).into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "document_not_found"),
        Err(error_value) => {
            error!(error = %error_value, "lab secure document lookup failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().ok();
    if env::var("SECURE360_SECURITY_LAB").as_deref() != Ok("true") {
        bail!("opt in with SECURE360_SECURITY_LAB=true to start the isolated security lab");
    }
    if env::var("APP_ENV").as_deref() == Ok("production") {
        bail!("the security lab refuses to start when APP_ENV=production");
    }
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let state = initialize_state()
        .await
        .context("failed to initialize synthetic in-memory lab data")?;
    let listener = TcpListener::bind("127.0.0.1:18081").await?;
    info!(
        address = "127.0.0.1:18081",
        "Isolated Secure360 security lab started"
    );
    axum::serve(listener, routes().with_state(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("Security lab shutdown requested");
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{initialize_state, query_users_secure, query_users_vulnerable};

    #[tokio::test]
    async fn vulnerable_search_accepts_injected_sql_but_secure_search_does_not() {
        let state = initialize_state().await.expect("lab database initializes");
        let injected = "' OR 1=1 --";
        let vulnerable = query_users_vulnerable(&state.pool, injected)
            .await
            .expect("vulnerable sample query runs");
        let secure = query_users_secure(&state.pool, injected)
            .await
            .expect("parameterized query runs");
        assert_eq!(vulnerable.len(), 2);
        assert!(secure.is_empty());
    }
}
