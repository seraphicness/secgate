use axum::{routing::{get, on, MethodFilter}, Router};
use crate::auth::AdminUser;

pub fn routes() -> Router<crate::AppState> {
    Router::new()
        .route("/stats", get(stats))
        .route("/reindex", on(MethodFilter::POST.or(MethodFilter::PUT), reindex))
}

async fn stats(AdminUser(name): AdminUser) -> String { name }
async fn reindex(AdminUser(_n): AdminUser) {}
