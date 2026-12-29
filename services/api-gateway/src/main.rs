mod audit;
mod auth;
mod events;
mod health;
mod incidents;
mod threat_intel;

use anyhow::Result;
use axum::{
    Json, Router,
    http::{HeaderValue, Method, header},
    routing::get,
};
use serde::Serialize;
use sqlx::postgres::PgPoolOptions;
use std::env;
use tokio::net::TcpListener;
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Serialize)]
struct VersionResponse {
    name: &'static str,
    version: &'static str,
}

async fn version() -> Json<VersionResponse> {
    Json(VersionResponse {
        name: "Secure360 API",
        version: env!("CARGO_PKG_VERSION"),
    })
}

fn create_router(state: auth::AuthState, cors_origin: HeaderValue) -> Router {
    Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .route("/api/v1/version", get(version))
        .merge(auth::routes())
        .merge(events::routes())
        .merge(audit::routes())
        .merge(threat_intel::routes())
        .merge(incidents::routes())
        .with_state(state)
        .layer(
            CorsLayer::new()
                .allow_origin(cors_origin)
                .allow_credentials(true)
                .allow_methods([Method::GET, Method::POST])
                .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]),
        )
        .layer(TraceLayer::new_for_http())
}

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let database_url = env::var("DATABASE_URL")?;
    let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let cors_origin =
        env::var("CORS_ALLOWED_ORIGIN").unwrap_or_else(|_| "http://127.0.0.1:5173".to_string());
    let cors_origin = HeaderValue::from_str(&cors_origin)?;
    tracing::info!("Connecting to PostgreSQL");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;

    let jwt_secret = env::var("JWT_SECRET")?;
    let app_env = env::var("APP_ENV").unwrap_or_else(|_| "development".to_string());
    let state = auth::AuthState::new(pool, jwt_secret, app_env == "production")?;

    let app = create_router(state, cors_origin);
    let listener = TcpListener::bind(&bind_addr).await?;
    tracing::info!(address = %bind_addr, "Secure360 API started");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("Shutdown signal received");
        })
        .await?;
    Ok(())
}
