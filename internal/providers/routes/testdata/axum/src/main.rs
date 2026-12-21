//! Sample service. Synthetic test data for the routes extractor.
mod auth;
mod routes;

use axum::{middleware, routing::get, Router};

const HEALTH: &str = "/health";

#[tokio::main]
async fn main() {
    let state = AppState::default();
    // .route("/commented-out", get(nothing)) must not count
    /* a block comment with /* nesting */ and .route("/also-commented", get(x)) */
    let api = Router::new()
        .nest("/v1", routes::v1())
        .layer(middleware::from_fn_with_state(state.clone(), auth::require_auth));
    let app = Router::new()
        .route(HEALTH, get(health))
        .route("/version", get(|| async { r#"{"v": ".route(\"/fake\", get(h))"}"# }))
        .merge(api)
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8090").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn health() -> &'static str {
    let _c = 'x';
    let _lifetime: &'static str = "ok";
    "ok"
}
