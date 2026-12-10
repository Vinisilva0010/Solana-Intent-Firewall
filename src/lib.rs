pub mod intent;
pub mod policy;
pub mod receipt;
pub mod signer;
pub mod simulate;

use crate::intent::Intent;
use crate::policy::{PolicyDecision, PolicyEngine};
use axum::{
    Json, Router,
    extract::{State, rejection::JsonRejection},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use serde::Serialize;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct AppState {
    pub policy: Arc<Mutex<PolicyEngine>>,
}

impl AppState {
    pub fn new(policy: PolicyEngine) -> Self {
        Self {
            policy: Arc::new(Mutex::new(policy)),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IntentResponse {
    PendingSimulation {
        amount_lamports: u64,
        intent: Intent,
    },
    Blocked {
        reason: String,
    },
    Invalid {
        error: String,
    },
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/intents", post(create_intent))
        .with_state(state)
}

async fn health() -> &'static str {
    "OK"
}

async fn create_intent(
    State(state): State<AppState>,
    payload: Result<Json<Intent>, JsonRejection>,
) -> impl IntoResponse {
    let Json(intent) = match payload {
        Ok(json) => json,
        Err(rejection) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(IntentResponse::Invalid {
                    error: rejection.body_text(),
                }),
            );
        }
    };

    if let Err(error) = intent.validate() {
        return (
            StatusCode::BAD_REQUEST,
            Json(IntentResponse::Invalid { error }),
        );
    }

    let decision = {
        let engine = state.policy.lock().expect("policy mutex poisoned");
        engine.evaluate(&intent)
    };

    match decision {
        PolicyDecision::Approved { amount_lamports } => (
            StatusCode::OK,
            Json(IntentResponse::PendingSimulation {
                amount_lamports,
                intent,
            }),
        ),
        PolicyDecision::Blocked { reason } => (
            StatusCode::FORBIDDEN,
            Json(IntentResponse::Blocked {
                reason: reason.to_string(),
            }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent::SYSTEM_PROGRAM_ID;
    use crate::policy::PolicyConfig;
    use axum::{
        body::Body,
        http::{Request, header},
    };
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    const ALLOWED_RECIPIENT: &str = "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3";

    fn test_app() -> Router {
        let config = PolicyConfig {
            network: "devnet".to_string(),
            max_tx_lamports: 10_000_000,
            max_daily_lamports: 50_000_000,
            allowed_programs: vec![SYSTEM_PROGRAM_ID.to_string()],
            allowed_recipients: vec![ALLOWED_RECIPIENT.to_string()],
        };
        build_router(AppState::new(PolicyEngine::new(config)))
    }

    async fn post_intent(app: Router, body: &str) -> (StatusCode, Value) {
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/intents")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .expect("valid request"),
            )
            .await
            .expect("router should handle request");

        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("readable body")
            .to_bytes();
        let json: Value = serde_json::from_slice(&bytes).expect("response should be valid json");
        (status, json)
    }

    #[tokio::test]
    async fn health_returns_ok() {
        let app = test_app();

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("router should handle request");

        assert_eq!(response.status(), StatusCode::OK);

        let body = response
            .into_body()
            .collect()
            .await
            .expect("readable body")
            .to_bytes();

        assert_eq!(&body[..], b"OK");
    }

    #[tokio::test]
    async fn post_intents_approves_valid_request_as_pending_simulation() {
        let body = format!(
            r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}"}}"#
        );
        let (status, json) = post_intent(test_app(), &body).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["status"], "pending_simulation");
        assert_eq!(json["amount_lamports"], 5_000_000);
        assert_eq!(json["intent"]["network"], "devnet");
    }

    #[tokio::test]
    async fn post_intents_blocks_amount_above_limit_with_reason() {
        let body = format!(
            r#"{{"kind":"transfer_sol","amount_sol":0.5,"recipient":"{ALLOWED_RECIPIENT}"}}"#
        );
        let (status, json) = post_intent(test_app(), &body).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(json["status"], "blocked");
        assert!(
            json["reason"]
                .as_str()
                .unwrap_or_default()
                .contains("limite por transacao")
        );
    }

    #[tokio::test]
    async fn post_intents_blocks_unlisted_recipient_with_reason() {
        let body = r#"{"kind":"transfer_sol","amount_sol":0.005,"recipient":"11111111111111111111111111111112"}"#;
        let (status, json) = post_intent(test_app(), body).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(json["status"], "blocked");
        assert!(
            json["reason"]
                .as_str()
                .unwrap_or_default()
                .contains("lista permitida")
        );
    }

    #[tokio::test]
    async fn post_intents_blocks_mainnet_network_with_reason() {
        let body = format!(
            r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}","network":"mainnet"}}"#
        );
        let (status, json) = post_intent(test_app(), &body).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(json["status"], "blocked");
        assert!(
            json["reason"]
                .as_str()
                .unwrap_or_default()
                .contains("devnet")
        );
    }

    #[tokio::test]
    async fn post_intents_rejects_unknown_fields() {
        let body = format!(
            r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}","bypass":true}}"#
        );
        let (status, json) = post_intent(test_app(), &body).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["status"], "invalid");
        assert!(
            json["error"]
                .as_str()
                .unwrap_or_default()
                .contains("unknown field")
        );
    }

    #[tokio::test]
    async fn post_intents_rejects_negative_and_zero_amounts() {
        for bad_amount in ["0", "-0.005"] {
            let body = format!(
                r#"{{"kind":"transfer_sol","amount_sol":{bad_amount},"recipient":"{ALLOWED_RECIPIENT}"}}"#
            );
            let (status, json) = post_intent(test_app(), &body).await;

            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(json["status"], "invalid");
        }
    }

    #[tokio::test]
    async fn post_intents_rejects_malformed_json() {
        let (status, json) = post_intent(test_app(), "{not valid json").await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["status"], "invalid");
    }
}
