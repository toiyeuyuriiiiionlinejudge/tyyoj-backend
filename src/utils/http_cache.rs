//! HTTP response ETag and conditional `304 Not Modified` helpers for public JSON APIs.

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::Value;
use tyyoj_shared::safety::sha256_hex;

/// Checks whether any comma-separated tag in `If-None-Match` matches `current_etag`
/// (supporting strong and weak `W/` tags as downgraded by reverse proxies).
pub fn if_none_match_matches(headers: &HeaderMap, current_etag: &str) -> bool {
    let Some(raw) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let clean_current = current_etag.trim().trim_start_matches("W/");
    raw.split(',').any(|part| {
        let token = part.trim();
        !token.is_empty() && (token == "*" || token.trim_start_matches("W/") == clean_current)
    })
}

/// Serializes `body` as JSON, attaches a deterministic `ETag` and `Cache-Control`,
/// and returns `304 Not Modified` when `If-None-Match` matches.
pub fn json_with_etag(
    req_headers: &HeaderMap,
    cache_control: &'static str,
    body: &Value,
) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let hash = sha256_hex(&bytes);
    let etag_value = format!("\"{}\"", &hash[..32]);

    if if_none_match_matches(req_headers, &etag_value) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        let headers = resp.headers_mut();
        if let Ok(ev) = HeaderValue::from_str(&etag_value) {
            headers.insert(header::ETAG, ev);
        }
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(cache_control),
        );
        headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        return resp;
    }

    let mut resp = (StatusCode::OK, bytes).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    if let Ok(ev) = HeaderValue::from_str(&etag_value) {
        headers.insert(header::ETAG, ev);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    #[test]
    fn etag_returns_200_then_304_on_match_including_weak_etag() {
        let body = serde_json::json!({ "status": "success", "data": [1, 2, 3] });
        let req1 = Request::builder().uri("/").body(()).unwrap();
        let resp1 = json_with_etag(req1.headers(), "public, max-age=15", &body);
        assert_eq!(resp1.status(), StatusCode::OK);
        let etag = resp1
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let mut h2 = HeaderMap::new();
        h2.insert(header::IF_NONE_MATCH, HeaderValue::from_str(&etag).unwrap());
        let resp2 = json_with_etag(&h2, "public, max-age=15", &body);
        assert_eq!(resp2.status(), StatusCode::NOT_MODIFIED);

        let weak = format!("W/{etag}");
        let mut h3 = HeaderMap::new();
        h3.insert(header::IF_NONE_MATCH, HeaderValue::from_str(&weak).unwrap());
        let resp3 = json_with_etag(&h3, "public, max-age=15", &body);
        assert_eq!(resp3.status(), StatusCode::NOT_MODIFIED);
    }
}
