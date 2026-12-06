use axum::http::{header, HeaderValue, Method};
use reqwest::Url;
use std::time::Duration;
use tower_http::cors::{AllowOrigin, CorsLayer};

const WRAPPER_ORIGINS: [&str; 4] = [
    "capacitor://localhost",
    "tauri://localhost",
    "http://localhost",
    "https://localhost",
];
const DEV_WEB_ORIGINS: [&str; 6] = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
];

fn parse_origin(value: &str) -> Option<HeaderValue> {
    if WRAPPER_ORIGINS.contains(&value) {
        return HeaderValue::from_str(value).ok();
    }
    let url = Url::parse(value).ok()?;
    let origin = url.origin().ascii_serialization();
    if !matches!(url.scheme(), "http" | "https") || origin != value {
        return None;
    }
    HeaderValue::from_str(value).ok()
}

fn allowed_origins(
    production: bool,
    multiple: Option<&str>,
    single: Option<&str>,
) -> Result<Vec<HeaderValue>, &'static str> {
    let selected = multiple.map(str::trim).filter(|value| !value.is_empty());
    let configured = selected.or_else(|| single.map(str::trim).filter(|value| !value.is_empty()));
    let mut origins = Vec::new();
    if let Some(configured) = configured {
        for entry in configured.split(',').map(str::trim) {
            if let Some(origin) = parse_origin(entry) {
                origins.push(origin);
            } else if production {
                return Err("Production CORS configuration contains an invalid origin");
            }
        }
    }
    if production && origins.is_empty() {
        return Err("Production CORS requires at least one valid explicit origin");
    }
    if !production {
        let defaults = if origins.is_empty() {
            &DEV_WEB_ORIGINS[..]
        } else {
            &DEV_WEB_ORIGINS[..2]
        };
        origins.extend(defaults.iter().copied().map(HeaderValue::from_static));
    }
    origins.extend(WRAPPER_ORIGINS.map(HeaderValue::from_static));
    Ok(origins)
}

pub fn from_env(app_env: &str) -> Result<CorsLayer, &'static str> {
    let multiple = std::env::var("CORS_ORIGINS").ok();
    let single = std::env::var("CORS_ORIGIN").ok();
    let origins = allowed_origins(
        matches!(app_env, "production" | "prod"),
        multiple.as_deref(),
        single.as_deref(),
    )?;
    Ok(CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            header::ORIGIN,
            header::UPGRADE,
            header::CONNECTION,
            header::SEC_WEBSOCKET_PROTOCOL,
        ])
        .max_age(Duration::from_secs(3600)))
}

#[cfg(test)]
mod tests {
    use super::allowed_origins;

    #[test]
    fn production_rejects_invalid_origins_and_preserves_wrapper_origins() {
        assert!(allowed_origins(true, Some("*"), None).is_err());
        assert!(allowed_origins(true, Some("https://example.test/path"), None).is_err());
        let origins = allowed_origins(
            true,
            Some("https://example.test, https://console.example.test"),
            Some("https://legacy.example.test"),
        )
        .unwrap();
        assert!(origins
            .iter()
            .any(|origin| origin == "https://example.test"));
        assert!(origins
            .iter()
            .any(|origin| origin == "capacitor://localhost"));
        assert!(!origins
            .iter()
            .any(|origin| origin == "https://legacy.example.test"));
        assert!(!origins
            .iter()
            .any(|origin| origin == "http://localhost:5173"));
    }
}
