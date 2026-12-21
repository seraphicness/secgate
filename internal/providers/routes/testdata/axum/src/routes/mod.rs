pub mod admin;
pub mod users;

use axum::Router;
use crate::AppState;

pub fn v1() -> Router<AppState> {
    let users = users::routes();
    Router::new()
        .nest("/users", users)
        .nest("/admin", admin::routes())
        .route("/ping", axum::routing::any(ping))
}

async fn ping() {}
