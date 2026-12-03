use reqwest::Url;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::env;

pub fn integration_enabled() -> bool {
    env::var("RUN_INTEGRATION_TESTS")
        .map(|value| matches!(value.trim().to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

pub async fn connect_fixture() -> Result<(String, PgPool), Box<dyn std::error::Error>> {
    let base_url =
        env::var("INTEGRATION_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:5000".to_string());
    let database_url = env::var("INTEGRATION_DATABASE_URL")?;
    let api = Url::parse(&base_url).map_err(|_| "Invalid fixture API URL")?;
    let database = Url::parse(&database_url).map_err(|_| "Invalid fixture database URL")?;
    let loopback = ["localhost", "127.0.0.1", "[::1]"];
    let local_api = api
        .host_str()
        .is_some_and(|host| loopback.contains(&host) || host == "fixtures-api");
    let local_database = database
        .host_str()
        .is_some_and(|host| loopback.contains(&host) || host == "fixtures-db");

    if api.scheme() != "http"
        || !local_api
        || !matches!(database.scheme(), "postgres" | "postgresql")
        || !local_database
        || !database.path().ends_with("_fixture")
    {
        return Err("Use an isolated API and a local database ending in _fixture".into());
    }

    let db = PgPoolOptions::new()
        .max_connections(3)
        .connect(&database_url)
        .await?;
    Ok((base_url, db))
}
