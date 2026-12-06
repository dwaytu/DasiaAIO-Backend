use axum::{
    body::Body,
    extract::{MatchedPath, State},
    http::{HeaderMap, Method, Request},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone)]
pub struct RateLimiter {
    max_requests: usize,
    window: Duration,
    buckets: Arc<Mutex<Buckets>>,
}

#[cfg(test)]
mod tests {
    use super::{RateLimiter, MAX_BUCKETS};
    use std::time::Duration;

    #[tokio::test]
    async fn expires_inactive_keys_and_bounds_bucket_storage() {
        let limiter = RateLimiter::from_limits(1, 60);
        let mut buckets = limiter.buckets.lock().await;
        let now = buckets.last_sweep;

        for i in 0..MAX_BUCKETS {
            assert_eq!(
                limiter.check_bucket(&mut buckets, &i.to_string(), now),
                None
            );
        }
        assert_eq!(limiter.check_bucket(&mut buckets, "overflow", now), Some(1));
        assert_eq!(limiter.check_bucket(&mut buckets, "0", now), Some(60));
        assert_eq!(buckets.by_key.len(), MAX_BUCKETS);

        let later = now + Duration::from_secs(61);
        assert_eq!(limiter.check_bucket(&mut buckets, "new", later), None);
        assert_eq!(buckets.by_key.len(), 1);
    }
}

const MAX_BUCKETS: usize = 16_384;

#[derive(Debug)]
struct Buckets {
    by_key: HashMap<String, VecDeque<Instant>>,
    last_sweep: Instant,
}

impl RateLimiter {
    fn from_limits(max_requests: usize, window_secs: u64) -> Self {
        Self {
            max_requests,
            window: Duration::from_secs(window_secs),
            buckets: Arc::new(Mutex::new(Buckets {
                by_key: HashMap::new(),
                last_sweep: Instant::now(),
            })),
        }
    }

    pub fn from_env() -> Self {
        let max_requests = std::env::var("AUTH_RATE_LIMIT_MAX")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(10);

        let window_secs = std::env::var("AUTH_RATE_LIMIT_WINDOW_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(60);

        Self::from_limits(max_requests, window_secs)
    }

    pub fn api_from_env() -> Self {
        let max_requests = std::env::var("API_RATE_LIMIT_MAX")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(240);

        let window_secs = std::env::var("API_RATE_LIMIT_WINDOW_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(60);

        Self::from_limits(max_requests, window_secs)
    }

    pub fn expensive_from_env() -> Self {
        let max_requests = std::env::var("EXPENSIVE_RATE_LIMIT_MAX")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(30);

        let window_secs = std::env::var("EXPENSIVE_RATE_LIMIT_WINDOW_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(60);

        Self::from_limits(max_requests, window_secs)
    }

    async fn check_request(&self, key: &str) -> Option<u64> {
        let mut buckets = self.buckets.lock().await;
        self.check_bucket(&mut buckets, key, Instant::now())
    }

    fn check_bucket(&self, buckets: &mut Buckets, key: &str, now: Instant) -> Option<u64> {
        if now.duration_since(buckets.last_sweep) >= Duration::from_secs(1) {
            buckets.by_key.retain(|_, bucket| {
                bucket
                    .back()
                    .is_some_and(|last| now.duration_since(*last) <= self.window)
            });
            buckets.last_sweep = now;
        }

        if buckets.by_key.len() >= MAX_BUCKETS && !buckets.by_key.contains_key(key) {
            return Some(1);
        }
        let bucket = buckets.by_key.entry(key.to_owned()).or_default();

        while let Some(front) = bucket.front() {
            if now.duration_since(*front) > self.window {
                bucket.pop_front();
            } else {
                break;
            }
        }

        if bucket.len() >= self.max_requests {
            if let Some(oldest) = bucket.front() {
                let elapsed = now.duration_since(*oldest);
                let retry_after = self.window.saturating_sub(elapsed).as_secs().max(1);
                return Some(retry_after);
            }
            return Some(1);
        }

        bucket.push_back(now);
        None
    }
}

fn resolve_user_id(headers: &HeaderMap) -> Option<String> {
    if let Ok(token) = crate::utils::extract_bearer_token(headers) {
        if let Ok(claims) = crate::utils::verify_token(&token) {
            return Some(claims.sub);
        }
    }

    None
}

fn rate_limit_path(request: &Request<Body>) -> String {
    request
        .extensions()
        .get::<MatchedPath>()
        .map_or("<unmatched>", MatchedPath::as_str)
        .to_owned()
}

async fn enforce_bucket_limit(
    rate_limiter: &RateLimiter,
    key: &str,
    path: &str,
    scope: &str,
    message: &str,
) -> Option<Response> {
    if let Some(retry_after) = rate_limiter.check_request(key).await {
        tracing::warn!(
            path = %path,
            scope = %scope,
            retry_after,
            "rate limit exceeded"
        );

        return Some(
            AppError::RateLimited(format!("{message} Retry in {retry_after} second(s)."))
                .into_response(),
        );
    }

    None
}

pub async fn auth_rate_limit(
    State(rate_limiter): State<Arc<RateLimiter>>,
    request: Request<Body>,
    next: Next,
) -> AppResult<Response> {
    if request.method() == Method::OPTIONS {
        return Ok(next.run(request).await);
    }

    let path = rate_limit_path(&request);
    let source_ip = crate::utils::extract_requester(request.headers());

    if source_ip != "unknown-client" {
        let key = format!("auth:ip:{}:{}", path, source_ip);
        if let Some(response) = enforce_bucket_limit(
            rate_limiter.as_ref(),
            &key,
            &path,
            "ip",
            "Too many requests.",
        )
        .await
        {
            return Ok(response);
        }
    }

    if let Some(user_id) = resolve_user_id(request.headers()) {
        let key = format!("auth:user:{}:{}", path, user_id);
        if let Some(response) = enforce_bucket_limit(
            rate_limiter.as_ref(),
            &key,
            &path,
            "user",
            "Too many requests.",
        )
        .await
        {
            return Ok(response);
        }
    }

    if source_ip == "unknown-client" {
        let key = format!("auth:fallback:{}:{}", path, source_ip);
        if let Some(response) = enforce_bucket_limit(
            rate_limiter.as_ref(),
            &key,
            &path,
            "fallback",
            "Too many requests.",
        )
        .await
        {
            return Ok(response);
        }
    }

    Ok(next.run(request).await)
}

pub async fn api_rate_limit(
    State(rate_limiter): State<Arc<RateLimiter>>,
    request: Request<Body>,
    next: Next,
) -> AppResult<Response> {
    if request.method() == Method::OPTIONS {
        return Ok(next.run(request).await);
    }

    if request.uri().path().starts_with("/api/health") {
        return Ok(next.run(request).await);
    }

    let path = rate_limit_path(&request);
    let source_ip = crate::utils::extract_requester(request.headers());

    if source_ip != "unknown-client" {
        let key = format!("api:ip:{}:{}", source_ip, path);
        if let Some(response) = enforce_bucket_limit(
            rate_limiter.as_ref(),
            &key,
            &path,
            "ip",
            "Too many API requests.",
        )
        .await
        {
            return Ok(response);
        }
    }

    if let Some(user_id) = resolve_user_id(request.headers()) {
        let key = format!("api:user:{}:{}", user_id, path);
        if let Some(response) = enforce_bucket_limit(
            rate_limiter.as_ref(),
            &key,
            &path,
            "user",
            "Too many API requests.",
        )
        .await
        {
            return Ok(response);
        }
    }

    if source_ip == "unknown-client" {
        let key = format!("api:fallback:{}:{}", source_ip, path);
        if let Some(response) = enforce_bucket_limit(
            rate_limiter.as_ref(),
            &key,
            &path,
            "fallback",
            "Too many API requests.",
        )
        .await
        {
            return Ok(response);
        }
    }

    Ok(next.run(request).await)
}

pub async fn expensive_endpoint_rate_limit(
    State(rate_limiter): State<Arc<RateLimiter>>,
    request: Request<Body>,
    next: Next,
) -> AppResult<Response> {
    if request.method() == Method::OPTIONS {
        return Ok(next.run(request).await);
    }

    let path = rate_limit_path(&request);
    let source_ip = crate::utils::extract_requester(request.headers());

    if source_ip != "unknown-client" {
        let key = format!("expensive:ip:{}:{}", path, source_ip);
        if let Some(response) = enforce_bucket_limit(
            rate_limiter.as_ref(),
            &key,
            &path,
            "ip",
            "Too many requests to this endpoint.",
        )
        .await
        {
            return Ok(response);
        }
    }

    if let Some(user_id) = resolve_user_id(request.headers()) {
        let key = format!("expensive:user:{}:{}", path, user_id);
        if let Some(response) = enforce_bucket_limit(
            rate_limiter.as_ref(),
            &key,
            &path,
            "user",
            "Too many requests to this endpoint.",
        )
        .await
        {
            return Ok(response);
        }
    }

    if source_ip == "unknown-client" {
        let key = format!("expensive:fallback:{}:{}", path, source_ip);
        if let Some(response) = enforce_bucket_limit(
            rate_limiter.as_ref(),
            &key,
            &path,
            "fallback",
            "Too many requests to this endpoint.",
        )
        .await
        {
            return Ok(response);
        }
    }

    Ok(next.run(request).await)
}
