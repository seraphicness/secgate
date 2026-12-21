use axum::{routing::{get, post}, Router};

pub fn routes() -> Router<crate::AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/:id", get(show).delete(remove))
}

async fn list() {}
async fn create() {}
async fn show() {}
async fn remove() {}
