pub mod intent;
pub mod policy;
pub mod receipt;
pub mod signer;
pub mod simulate;

use crate::intent::Intent;
use crate::policy::{PolicyDecision, PolicyEngine};
use crate::receipt::{ApprovalError, ApprovalRecord, Receipt, ReceiptStore};
use crate::simulate::{SolanaRpc, simulate_transfer};
use axum::{
    Json, Router,
    extract::{State, rejection::JsonRejection},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct AppState {
    pub policy: Arc<Mutex<PolicyEngine>>,
    pub rpc: Arc<dyn SolanaRpc>,
    pub sender_pubkey: String,
    pub receipts: Arc<Mutex<ReceiptStore>>,
}

impl AppState {
    pub fn new(policy: PolicyEngine, rpc: Arc<dyn SolanaRpc>, sender_pubkey: String) -> Self {
        Self {
            policy: Arc::new(Mutex::new(policy)),
            rpc,
            sender_pubkey,
            receipts: Arc::new(Mutex::new(ReceiptStore::new())),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IntentResponse {
    PendingApproval { receipt: Receipt },
    Blocked { reason: String },
    Invalid { error: String },
    SimulationFailed { error: String },
}

fn default_approver() -> String {
    "human".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveRequest {
    pub receipt_id: String,
    #[serde(default = "default_approver")]
    pub approved_by: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApproveResponse {
    Approved {
        approval: ApprovalRecord,
        receipt: Receipt,
    },
    Rejected {
        error: String,
    },
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/intents", post(create_intent))
        .route("/approve", post(approve_receipt))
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

    let amount_lamports = match decision {
        PolicyDecision::Approved { amount_lamports } => amount_lamports,
        PolicyDecision::Blocked { reason } => {
            return (
                StatusCode::FORBIDDEN,
                Json(IntentResponse::Blocked {
                    reason: reason.to_string(),
                }),
            );
        }
    };

    match simulate_transfer(
        state.rpc.as_ref(),
        &state.sender_pubkey,
        &intent,
        amount_lamports,
    )
    .await
    {
        Ok(receipt) => {
            let mut store = state.receipts.lock().expect("receipts mutex poisoned");
            if let Err(err) = store.insert_pending(receipt.clone()) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(IntentResponse::SimulationFailed {
                        error: err.to_string(),
                    }),
                );
            }
            (
                StatusCode::OK,
                Json(IntentResponse::PendingApproval { receipt }),
            )
        }
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(IntentResponse::SimulationFailed {
                error: err.to_string(),
            }),
        ),
    }
}

async fn approve_receipt(
    State(state): State<AppState>,
    payload: Result<Json<ApproveRequest>, JsonRejection>,
) -> impl IntoResponse {
    let Json(req) = match payload {
        Ok(json) => json,
        Err(rejection) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApproveResponse::Rejected {
                    error: rejection.body_text(),
                }),
            );
        }
    };

    let mut store = state.receipts.lock().expect("receipts mutex poisoned");
    match store.approve(&req.receipt_id, &req.approved_by) {
        Ok((approval, receipt)) => (
            StatusCode::OK,
            Json(ApproveResponse::Approved { approval, receipt }),
        ),
        Err(err) => {
            let status = match err {
                ApprovalError::InvalidApprover => StatusCode::BAD_REQUEST,
                ApprovalError::NotFound { .. } => StatusCode::NOT_FOUND,
                ApprovalError::Expired { .. } => StatusCode::GONE,
                ApprovalError::AlreadyUsed { .. }
                | ApprovalError::NotApproved { .. }
                | ApprovalError::TamperedReceipt { .. } => StatusCode::CONFLICT,
            };
            (
                status,
                Json(ApproveResponse::Rejected {
                    error: err.to_string(),
                }),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent::SYSTEM_PROGRAM_ID;
    use crate::policy::PolicyConfig;
    use crate::receipt::{ReceiptDraft, current_unix_timestamp};
    use crate::simulate::test_support::MockRpcClient;
    use axum::{
        body::Body,
        http::{Request, header},
    };
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    const SENDER_PUBKEY: &str = "BG4z7PWwVFuHb46DdvDW1raihiYJYQpoC3RixRGTB3FY";
    const ALLOWED_RECIPIENT: &str = "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3";

    fn test_state_with_rpc(rpc: Arc<dyn SolanaRpc>) -> AppState {
        let config = PolicyConfig {
            network: "devnet".to_string(),
            max_tx_lamports: 10_000_000,
            max_daily_lamports: 50_000_000,
            allowed_programs: vec![SYSTEM_PROGRAM_ID.to_string()],
            allowed_recipients: vec![ALLOWED_RECIPIENT.to_string()],
        };
        AppState::new(PolicyEngine::new(config), rpc, SENDER_PUBKEY.to_string())
    }

    fn test_app_with_rpc(rpc: Arc<dyn SolanaRpc>) -> Router {
        build_router(test_state_with_rpc(rpc))
    }

    fn test_app() -> Router {
        test_app_with_rpc(Arc::new(MockRpcClient::default()))
    }

    async fn post_json(app: &Router, uri: &str, body: &str) -> (StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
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
    async fn post_intents_simulates_and_returns_receipt() {
        let app = test_app();
        let body = format!(
            r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}"}}"#
        );
        let (status, json) = post_json(&app, "/intents", &body).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["status"], "pending_approval");
        assert_eq!(json["receipt"]["amount_lamports"], 5_000_000);
        assert_eq!(json["receipt"]["estimated_fee_lamports"], 5_000);
        assert_eq!(json["receipt"]["balance_after_lamports"], 994_995_000);
        assert_eq!(json["receipt"]["receipt_id"].as_str().unwrap().len(), 64);
    }

    #[tokio::test]
    async fn post_intents_returns_error_when_simulation_fails() {
        let rpc = Arc::new(MockRpcClient {
            sim_err: Some("InsufficientFundsForRent".to_string()),
            ..Default::default()
        });
        let app = test_app_with_rpc(rpc);
        let body = format!(
            r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}"}}"#
        );
        let (status, json) = post_json(&app, "/intents", &body).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json["status"], "simulation_failed");
        assert!(json.get("receipt").is_none());
    }

    #[tokio::test]
    async fn post_intents_blocks_amount_above_limit_with_reason() {
        let app = test_app();
        let body = format!(
            r#"{{"kind":"transfer_sol","amount_sol":0.5,"recipient":"{ALLOWED_RECIPIENT}"}}"#
        );
        let (status, json) = post_json(&app, "/intents", &body).await;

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
        let app = test_app();
        let body = r#"{"kind":"transfer_sol","amount_sol":0.005,"recipient":"11111111111111111111111111111112"}"#;
        let (status, json) = post_json(&app, "/intents", body).await;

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
        let app = test_app();
        let body = format!(
            r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}","network":"mainnet"}}"#
        );
        let (status, json) = post_json(&app, "/intents", &body).await;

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
        let app = test_app();
        let body = format!(
            r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}","bypass":true}}"#
        );
        let (status, json) = post_json(&app, "/intents", &body).await;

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
        let app = test_app();
        for bad_amount in ["0", "-0.005"] {
            let body = format!(
                r#"{{"kind":"transfer_sol","amount_sol":{bad_amount},"recipient":"{ALLOWED_RECIPIENT}"}}"#
            );
            let (status, json) = post_json(&app, "/intents", &body).await;

            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(json["status"], "invalid");
        }
    }

    #[tokio::test]
    async fn post_intents_rejects_malformed_json() {
        let app = test_app();
        let (status, json) = post_json(&app, "/intents", "{not valid json").await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["status"], "invalid");
    }

    #[tokio::test]
    async fn post_approve_succeeds_and_blocks_second_approval() {
        let app = test_app();
        let intent_body = format!(
            r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}"}}"#
        );
        let (intent_status, intent_json) = post_json(&app, "/intents", &intent_body).await;
        assert_eq!(intent_status, StatusCode::OK);
        let receipt_id = intent_json["receipt"]["receipt_id"].as_str().unwrap();

        let approve_body = format!(r#"{{"receipt_id":"{receipt_id}","approved_by":"vinicius"}}"#);
        let (approve_status, approve_json) = post_json(&app, "/approve", &approve_body).await;
        assert_eq!(approve_status, StatusCode::OK);
        assert_eq!(approve_json["status"], "approved");
        assert_eq!(approve_json["approval"]["approved_by"], "vinicius");
        assert_eq!(approve_json["approval"]["approved_receipt_id"], receipt_id);

        let (reuse_status, reuse_json) = post_json(&app, "/approve", &approve_body).await;
        assert_eq!(reuse_status, StatusCode::CONFLICT);
        assert_eq!(reuse_json["status"], "rejected");
    }

    #[tokio::test]
    async fn post_approve_rejects_expired_receipt() {
        let state = test_state_with_rpc(Arc::new(MockRpcClient::default()));
        let expired_receipt = Receipt::from_draft(ReceiptDraft {
            network: "devnet".to_string(),
            from: SENDER_PUBKEY.to_string(),
            to: ALLOWED_RECIPIENT.to_string(),
            amount_lamports: 5_000_000,
            estimated_fee_lamports: 5_000,
            balance_before_lamports: 1_000_000_000,
            balance_after_lamports: 994_995_000,
            recent_blockhash: "11111111111111111111111111111111".to_string(),
            unsigned_message_base64: "AAAA".to_string(),
            created_at_unix: current_unix_timestamp().saturating_sub(600),
        });
        let receipt_id = expired_receipt.receipt_id.clone();
        state
            .receipts
            .lock()
            .unwrap()
            .insert_pending(expired_receipt)
            .unwrap();

        let app = build_router(state);
        let body = format!(r#"{{"receipt_id":"{receipt_id}","approved_by":"vinicius"}}"#);
        let (status, json) = post_json(&app, "/approve", &body).await;

        assert_eq!(status, StatusCode::GONE);
        assert_eq!(json["status"], "rejected");
    }

    #[tokio::test]
    async fn post_approve_rejects_unknown_receipt_id() {
        let app = test_app();
        let (status, json) = post_json(
            &app,
            "/approve",
            r#"{"receipt_id":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        )
        .await;

        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["status"], "rejected");
    }
}
