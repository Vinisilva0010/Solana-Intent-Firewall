pub mod audit;
pub mod intent;
pub mod policy;
pub mod receipt;
pub mod signer;
pub mod signer_ipc;
pub mod simulate;

use crate::audit::AuditLogger;
use crate::intent::Intent;
use crate::policy::{PolicyDecision, PolicyEngine};
use crate::receipt::{
    ApprovalError, ApprovalRecord, Receipt, ReceiptStore, current_unix_timestamp,
};
use crate::signer_ipc::SignerBackend;
use crate::simulate::{SolanaRpc, simulate_transfer};
use axum::{
    Json, Router,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse},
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
    pub signer: Option<Arc<dyn SignerBackend>>,
    pub approve_token: Option<String>,
    pub audit: Arc<AuditLogger>,
}

impl AppState {
    pub fn new(
        policy: PolicyEngine,
        rpc: Arc<dyn SolanaRpc>,
        sender_pubkey: String,
        signer: Option<Arc<dyn SignerBackend>>,
        approve_token: Option<String>,
        audit: Arc<AuditLogger>,
    ) -> Self {
        Self {
            policy: Arc::new(Mutex::new(policy)),
            rpc,
            sender_pubkey,
            receipts: Arc::new(Mutex::new(ReceiptStore::new())),
            signer,
            approve_token,
            audit,
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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
    Executed {
        approval: ApprovalRecord,
        receipt: Receipt,
        signature: String,
        explorer_url: String,
    },
    Rejected {
        error: String,
    },
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_page))
        .route("/health", get(health))
        .route("/intents", post(create_intent))
        .route("/approve", post(approve_receipt))
        .with_state(state)
}

async fn index_page() -> Html<&'static str> {
    Html(include_str!("../static/index.html"))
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
            state.audit.record("intent_blocked", None, None, reason.to_string());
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
            state.audit.record(
                "intent_simulated",
                Some(&receipt.receipt_id),
                None,
                format!("{} lamports -> {}", receipt.amount_lamports, receipt.to),
            );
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
    headers: HeaderMap,
    payload: Result<Json<ApproveRequest>, JsonRejection>,
) -> impl IntoResponse {
    let Some(expected_token) = state.approve_token.as_deref().filter(|t| !t.is_empty()) else {
        state.audit.record("approve_unavailable", None, None, "APPROVE_API_TOKEN not set");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApproveResponse::Rejected {
                error: "APPROVE_API_TOKEN nao configurado no servidor".to_string(),
            }),
        );
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    if !matches!(provided, Some(tok) if constant_time_eq(tok.as_bytes(), expected_token.as_bytes())) {
        state.audit.record("approve_unauthorized", None, None, "missing or invalid bearer token");
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApproveResponse::Rejected {
                error: "token Bearer ausente ou invalido".to_string(),
            }),
        );
    }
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

    let (approval, receipt) = {
        let mut store = state.receipts.lock().expect("receipts mutex poisoned");
        match store.approve(&req.receipt_id, &req.approved_by) {
            Ok(pair) => pair,
            Err(err) => {
                let status = match err {
                    ApprovalError::InvalidApprover => StatusCode::BAD_REQUEST,
                    ApprovalError::NotFound { .. } => StatusCode::NOT_FOUND,
                    ApprovalError::Expired { .. } => StatusCode::GONE,
                    ApprovalError::AlreadyUsed { .. }
                    | ApprovalError::NotApproved { .. }
                    | ApprovalError::TamperedReceipt { .. } => StatusCode::CONFLICT,
                };
                return (
                    status,
                    Json(ApproveResponse::Rejected {
                        error: err.to_string(),
                    }),
                );
            }
        }
    };

    {
        let engine = state.policy.lock().expect("policy mutex poisoned");
        if let Err(reason) = engine.check_daily_capacity(receipt.amount_lamports) {
            return (
                StatusCode::FORBIDDEN,
                Json(ApproveResponse::Rejected {
                    error: reason.to_string(),
                }),
            );
        }
    }

    let Some(signer) = state.signer.as_ref() else {
        return (
            StatusCode::OK,
            Json(ApproveResponse::Approved { approval, receipt }),
        );
    };

    match signer
        .sign_and_send(state.rpc.as_ref(), &receipt, &approval)
        .await
    {
        Ok(sent) => {
            {
                let mut engine = state.policy.lock().expect("policy mutex poisoned");
                let _ = engine.record_spend(receipt.amount_lamports);
            }
            state.audit.record(
                "tx_executed",
                Some(&receipt.receipt_id),
                Some(&approval.approved_by),
                sent.signature.clone(),
            );
            let mut store = state.receipts.lock().expect("receipts mutex poisoned");
            if let Err(err) = store.mark_executed_at(
                &receipt.receipt_id,
                sent.signature.clone(),
                &approval.approved_by,
                current_unix_timestamp(),
            ) {
                return (
                    StatusCode::CONFLICT,
                    Json(ApproveResponse::Rejected {
                        error: err.to_string(),
                    }),
                );
            }
            (
                StatusCode::OK,
                Json(ApproveResponse::Executed {
                    approval,
                    receipt,
                    signature: sent.signature,
                    explorer_url: sent.explorer_url,
                }),
            )
        }
        Err(err) => {
            state.audit.record(
                "tx_broadcast_failed",
                Some(&receipt.receipt_id),
                Some(&approval.approved_by),
                err.to_string(),
            );
            (
                StatusCode::UNPROCESSABLE_ENTITY,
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
    use crate::receipt::ReceiptDraft;
    use crate::signer::DevnetSigner;
    use crate::simulate::test_support::MockRpcClient;
    use axum::{
        body::Body,
        http::{Request, header},
    };
    use ed25519_dalek::SigningKey;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    const ALLOWED_RECIPIENT: &str = "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3";

    fn test_signer() -> Arc<DevnetSigner> {
        let secret = [9u8; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        let mut keypair = [0u8; 64];
        keypair[0..32].copy_from_slice(&secret);
        keypair[32..64].copy_from_slice(&signing_key.verifying_key().to_bytes());
        Arc::new(DevnetSigner::from_keypair_bytes(&keypair).expect("valid test signer"))
    }

    fn test_state_with_rpc(rpc: Arc<dyn SolanaRpc>, with_signer: bool) -> AppState {
        let dev_signer = if with_signer { Some(test_signer()) } else { None };
        let sender_pubkey = dev_signer
            .as_ref()
            .map(|s| s.pubkey_base58().to_string())
            .unwrap_or_else(|| "BG4z7PWwVFuHb46DdvDW1raihiYJYQpoC3RixRGTB3FY".to_string());
        let config = PolicyConfig {
            network: "devnet".to_string(),
            max_tx_lamports: 10_000_000,
            max_daily_lamports: 50_000_000,
            allowed_programs: vec![SYSTEM_PROGRAM_ID.to_string()],
            allowed_recipients: vec![ALLOWED_RECIPIENT.to_string()],
        };
        let signer = dev_signer.map(|s| s as Arc<dyn SignerBackend>);
        AppState::new(PolicyEngine::new(config), rpc, sender_pubkey, signer, Some("test-approve-token".to_string()), Arc::new(AuditLogger::noop()))
    }

    fn test_app_with_rpc(rpc: Arc<dyn SolanaRpc>) -> Router {
        build_router(test_state_with_rpc(rpc, true))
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
                    .header(header::AUTHORIZATION, "Bearer test-approve-token")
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
    async fn post_approve_executes_and_blocks_reuse() {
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
        assert_eq!(approve_json["status"], "executed");
        assert_eq!(approve_json["approval"]["approved_by"], "vinicius");
        assert!(
            approve_json["explorer_url"]
                .as_str()
                .unwrap_or_default()
                .ends_with("?cluster=devnet")
        );

        let (reuse_status, reuse_json) = post_json(&app, "/approve", &approve_body).await;
        assert_eq!(reuse_status, StatusCode::CONFLICT);
        assert_eq!(reuse_json["status"], "rejected");
    }

    #[tokio::test]
    async fn post_approve_rejects_expired_receipt() {
        let state = test_state_with_rpc(Arc::new(MockRpcClient::default()), true);
        let expired_receipt = Receipt::from_draft(ReceiptDraft {
            network: "devnet".to_string(),
            from: state.sender_pubkey.clone(),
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

    #[tokio::test]
    async fn index_serves_html_ui() {
        let app = test_app();
        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).expect("valid request"))
            .await
            .expect("router should respond");
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("Solana Intent Firewall"));
    }

    #[tokio::test]
    async fn post_approve_does_not_consume_daily_budget_when_broadcast_fails() {
        let rpc = Arc::new(MockRpcClient {
            send_err: Some("RPC timeout".to_string()),
            ..Default::default()
        });
        let state = test_state_with_rpc(rpc, true);
        let app = build_router(state.clone());
        let body = format!(r#"{{"kind":"transfer_sol","amount_sol":0.01,"recipient":"{ALLOWED_RECIPIENT}"}}"#);
        let (st, j) = post_json(&app, "/intents", &body).await;
        assert_eq!(st, StatusCode::OK);
        let id = j["receipt"]["receipt_id"].as_str().unwrap();
        let (ast, aj) = post_json(&app, "/approve", &format!(r#"{{"receipt_id":"{id}","approved_by":"vinicius"}}"#)).await;
        assert_eq!(ast, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(aj["status"], "rejected");
        assert_eq!(state.policy.lock().unwrap().daily_spent_lamports(), 0);
    }

    #[tokio::test]
    async fn post_approve_rejects_missing_or_wrong_bearer_token() {
        let app = test_app();
        let req = Request::builder()
            .method("POST")
            .uri("/approve")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"receipt_id":"abc"}"#))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let req2 = Request::builder()
            .method("POST")
            .uri("/approve")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer wrong-token")
            .body(Body::from(r#"{"receipt_id":"abc"}"#))
            .unwrap();
        let res2 = app.oneshot(req2).await.unwrap();
        assert_eq!(res2.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn post_approve_persists_jsonl_audit_events() {
        let log_path = std::env::temp_dir().join(format!("sif-route-audit-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&log_path);
        let mut state = test_state_with_rpc(Arc::new(MockRpcClient::default()), true);
        state.audit = Arc::new(AuditLogger::to_file(&log_path));
        let app = build_router(state);

        let body = format!(r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}"}}"#);
        let (_, j) = post_json(&app, "/intents", &body).await;
        let id = j["receipt"]["receipt_id"].as_str().unwrap();
        let (st, _) = post_json(&app, "/approve", &format!(r#"{{"receipt_id":"{id}","approved_by":"vinicius"}}"#)).await;
        assert_eq!(st, StatusCode::OK);

        let content = std::fs::read_to_string(&log_path).unwrap();
        assert!(content.contains("intent_simulated"));
        assert!(content.contains("tx_executed"));
        let _ = std::fs::remove_file(&log_path);
    }
}
