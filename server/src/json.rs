// SPDX-License-Identifier: AGPL-3.0-only
//! JSON body extractor whose rejections use the API's error shape.

use axum::extract::{FromRequest, Request, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;

use crate::error::ApiError;

pub struct Body<T>(pub T);

impl<S, T> FromRequest<S> for Body<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(rejection_error(&rejection).into_response()),
        }
    }
}

fn rejection_error(rejection: &JsonRejection) -> ApiError {
    match rejection.status() {
        StatusCode::PAYLOAD_TOO_LARGE => ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "The request body is too large.",
        ),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            ApiError::invalid("body", "Send Content-Type: application/json.")
        }
        _ => ApiError::invalid("body", "The request body is not valid JSON for this route."),
    }
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use axum::extract::{FromRequest, Request};
    use serde_json::Value;

    use super::*;

    async fn refusal(request: Request) -> (StatusCode, String) {
        let response = Body::<Value>::from_request(request, &())
            .await
            .err()
            .expect("the request is accepted");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, String::from_utf8(bytes.to_vec()).expect("utf-8"))
    }

    #[tokio::test]
    async fn a_missing_content_type_names_the_header() {
        let request = Request::post("/")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let (status, body) = refusal(request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            body.contains("Send Content-Type: application/json."),
            "{body}"
        );
    }

    #[tokio::test]
    async fn malformed_json_keeps_the_invalid_body_message() {
        let request = Request::post("/")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{"))
            .unwrap();
        let (_, body) = refusal(request).await;
        assert!(body.contains("not valid JSON for this route"), "{body}");
    }

    #[tokio::test]
    async fn a_body_at_the_limit_is_taken_and_one_byte_more_is_refused() {
        use axum::extract::DefaultBodyLimit;
        use tower::ServiceExt;
        async fn take(Body(_): Body<Value>) -> &'static str {
            "taken"
        }
        let app = axum::Router::new()
            .route("/", axum::routing::post(take))
            .layer(DefaultBodyLimit::max(64));
        let post = |body: Vec<u8>| {
            Request::post("/")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .unwrap()
        };
        let mut at_limit = b"{}".to_vec();
        at_limit.resize(64, b' ');
        let response = app.clone().oneshot(post(at_limit)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app.oneshot(post(vec![b' '; 65])).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn a_body_of_the_wrong_shape_is_refused_as_invalid() {
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct Named {
            name: String,
        }
        let request = Request::post("/")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{\"name\": 7}"))
            .unwrap();
        let response = Body::<Named>::from_request(request, &())
            .await
            .err()
            .expect("the wrong shape is accepted");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
