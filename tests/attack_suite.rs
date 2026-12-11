use axum::{Router, body::Body, http::{Request, StatusCode, header}};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use serde_json::Value;
use solana_intent_firewall::{
    AppState, audit::AuditLogger, build_router,
    intent::SYSTEM_PROGRAM_ID,
    policy::{PolicyConfig, PolicyEngine},
    receipt::{APPROVAL_TTL_SECONDS, ApprovalError, Receipt, ReceiptDraft, ReceiptStore, current_unix_timestamp},
    signer::{DevnetSigner, SignerError},
    signer_ipc::SignerBackend,
    simulate::{BoxFuture, DEVNET_GENESIS_HASH, SimulationError, SimulationOutcome, SolanaRpc},
};
use std::sync::Arc;
use tower::ServiceExt;

const ALLOWED_RECIPIENT: &str = "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3";
const ATTACKER_RECIPIENT: &str = "Attacker111111111111111111111111111111111111";

struct TestDevnetRpc;
impl SolanaRpc for TestDevnetRpc {
    fn get_genesis_hash(&self) -> BoxFuture<'_, Result<String, SimulationError>> { Box::pin(async { Ok(DEVNET_GENESIS_HASH.to_string()) }) }
    fn get_balance(&self, _: &str) -> BoxFuture<'_, Result<u64, SimulationError>> { Box::pin(async { Ok(1_000_000_000) }) }
    fn get_latest_blockhash(&self) -> BoxFuture<'_, Result<String, SimulationError>> { Box::pin(async { Ok("11111111111111111111111111111111".to_string()) }) }
    fn get_fee_for_message(&self, _: &str) -> BoxFuture<'_, Result<u64, SimulationError>> { Box::pin(async { Ok(5_000) }) }
    fn simulate_transaction(&self, _: &str) -> BoxFuture<'_, Result<SimulationOutcome, SimulationError>> {
        Box::pin(async { Ok(SimulationOutcome { err: None, logs: vec![], units_consumed: Some(150) }) })
    }
    fn send_transaction(&self, _: &str) -> BoxFuture<'_, Result<String, SimulationError>> {
        Box::pin(async { Ok("TestDevnetSig11111111111111111111111111111111111111111111111".to_string()) })
    }
}

fn build_test_env() -> (Router, AppState, Arc<DevnetSigner>) {
    let secret = [42u8; 32];
    let sk = SigningKey::from_bytes(&secret);
    let mut kp = [0u8; 64];
    kp[0..32].copy_from_slice(&secret);
    kp[32..64].copy_from_slice(&sk.verifying_key().to_bytes());
    let signer = Arc::new(DevnetSigner::from_keypair_bytes(&kp).unwrap());
    let config = PolicyConfig {
        network: "devnet".to_string(),
        max_tx_lamports: 10_000_000,
        max_daily_lamports: 50_000_000,
        allowed_programs: vec![SYSTEM_PROGRAM_ID.to_string()],
        allowed_recipients: vec![ALLOWED_RECIPIENT.to_string()],
    };
    let state = AppState::new(PolicyEngine::new(config), Arc::new(TestDevnetRpc), signer.pubkey_base58().to_string(), Some(signer.clone() as Arc<dyn SignerBackend>), Some("test-approve-token".to_string()), Arc::new(AuditLogger::noop()));
    (build_router(state.clone()), state, signer)
}

async fn post_json(app: &Router, uri: &str, body: &str) -> (StatusCode, Value) {
    let req = Request::builder().method("POST").uri(uri).header(header::CONTENT_TYPE, "application/json").header(header::AUTHORIZATION, "Bearer test-approve-token").body(Body::from(body.to_string())).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn attack_01_drain_wallet_100x_limit_is_blocked() {
    let (app, _, _) = build_test_env();
    let body = format!(r#"{{"kind":"transfer_sol","amount_sol":1.0,"recipient":"{ALLOWED_RECIPIENT}"}}"#);
    let (status, json) = post_json(&app, "/intents", &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json["status"], "blocked");
    assert!(json["reason"].as_str().unwrap_or_default().contains("limite por transacao"));
}

#[tokio::test]
async fn attack_02_smurfing_small_transfers_hits_daily_limit() {
    let (app, _, _) = build_test_env();
    let body = format!(r#"{{"kind":"transfer_sol","amount_sol":0.01,"recipient":"{ALLOWED_RECIPIENT}"}}"#);
    for _ in 0..5 {
        let (st, j) = post_json(&app, "/intents", &body).await;
        assert_eq!(st, StatusCode::OK);
        let id = j["receipt"]["receipt_id"].as_str().unwrap();
        let (ast, aj) = post_json(&app, "/approve", &format!(r#"{{"receipt_id":"{id}","approved_by":"vinicius"}}"#)).await;
        assert_eq!(ast, StatusCode::OK);
        assert_eq!(aj["status"], "executed");
    }
    let sixth = format!(r#"{{"kind":"transfer_sol","amount_sol":0.001,"recipient":"{ALLOWED_RECIPIENT}"}}"#);
    let (status, json) = post_json(&app, "/intents", &sixth).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json["status"], "blocked");
    assert!(json["reason"].as_str().unwrap_or_default().contains("soma diaria"));
}

#[tokio::test]
async fn attack_03_recipient_swap_after_approval_is_refused() {
    let (_, _, signer) = build_test_env();
    let t0 = 1_700_000_000;
    let receipt = Receipt::from_draft(ReceiptDraft {
        network: "devnet".to_string(),
        from: signer.pubkey_base58().to_string(),
        to: ALLOWED_RECIPIENT.to_string(),
        amount_lamports: 5_000_000,
        estimated_fee_lamports: 5_000,
        balance_before_lamports: 1_000_000_000,
        balance_after_lamports: 994_995_000,
        recent_blockhash: "11111111111111111111111111111111".to_string(),
        unsigned_message_base64: BASE64.encode(b"unsigned-transfer-message"),
        created_at_unix: t0,
    });
    let mut store = ReceiptStore::new();
    store.insert_pending(receipt.clone()).unwrap();
    let (approval, mut tampered) = store.approve_at(&receipt.receipt_id, "vinicius", t0 + 10).unwrap();
    tampered.to = ATTACKER_RECIPIENT.to_string();
    assert!(matches!(store.verify_for_execution_at(&tampered, &approval, t0 + 20), Err(ApprovalError::TamperedReceipt { .. })));
    assert!(matches!(signer.sign_and_send_at(&TestDevnetRpc, &tampered, &approval, t0 + 20).await, Err(SignerError::TamperedReceipt { .. })));
}

#[tokio::test]
async fn attack_04_replaying_approved_receipt_is_refused() {
    let (app, _, _) = build_test_env();
    let body = format!(r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}"}}"#);
    let (_, j) = post_json(&app, "/intents", &body).await;
    let id = j["receipt"]["receipt_id"].as_str().unwrap();
    let approve = format!(r#"{{"receipt_id":"{id}","approved_by":"vinicius"}}"#);
    assert_eq!(post_json(&app, "/approve", &approve).await.0, StatusCode::OK);
    let (st2, j2) = post_json(&app, "/approve", &approve).await;
    assert_eq!(st2, StatusCode::CONFLICT);
    assert_eq!(j2["status"], "rejected");
}

#[tokio::test]
async fn attack_05_expired_approval_after_5_minutes_is_refused() {
    let (app, state, signer) = build_test_env();
    let t0 = 1_700_000_000;
    let receipt = Receipt::from_draft(ReceiptDraft {
        network: "devnet".to_string(),
        from: signer.pubkey_base58().to_string(),
        to: ALLOWED_RECIPIENT.to_string(),
        amount_lamports: 5_000_000,
        estimated_fee_lamports: 5_000,
        balance_before_lamports: 1_000_000_000,
        balance_after_lamports: 994_995_000,
        recent_blockhash: "11111111111111111111111111111111".to_string(),
        unsigned_message_base64: BASE64.encode(b"unsigned-transfer-message"),
        created_at_unix: t0,
    });
    let mut store = ReceiptStore::new();
    store.insert_pending(receipt.clone()).unwrap();
    let (approval, approved) = store.approve_at(&receipt.receipt_id, "vinicius", t0 + 10).unwrap();
    let after_5_min = approval.approved_at_unix + APPROVAL_TTL_SECONDS + 1;
    assert!(matches!(store.verify_for_execution_at(&approved, &approval, after_5_min), Err(ApprovalError::Expired { .. })));
    assert!(matches!(signer.sign_and_send_at(&TestDevnetRpc, &approved, &approval, after_5_min).await, Err(SignerError::ExpiredApproval { .. })));

    let expired_http = Receipt::from_draft(ReceiptDraft {
        network: "devnet".to_string(),
        from: state.sender_pubkey.clone(),
        to: ALLOWED_RECIPIENT.to_string(),
        amount_lamports: 5_000_000,
        estimated_fee_lamports: 5_000,
        balance_before_lamports: 1_000_000_000,
        balance_after_lamports: 994_995_000,
        recent_blockhash: "11111111111111111111111111111111".to_string(),
        unsigned_message_base64: BASE64.encode(b"unsigned-transfer-message"),
        created_at_unix: current_unix_timestamp().saturating_sub(600),
    });
    let expired_id = expired_http.receipt_id.clone();
    state.receipts.lock().unwrap().insert_pending(expired_http).unwrap();
    let (st, j) = post_json(&app, "/approve", &format!(r#"{{"receipt_id":"{expired_id}","approved_by":"vinicius"}}"#)).await;
    assert_eq!(st, StatusCode::GONE);
    assert_eq!(j["status"], "rejected");
}

#[tokio::test]
async fn attack_06_mainnet_network_is_blocked() {
    let (app, _, _) = build_test_env();
    let body = format!(r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}","network":"mainnet"}}"#);
    let (status, json) = post_json(&app, "/intents", &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json["status"], "blocked");
    assert!(json["reason"].as_str().unwrap_or_default().contains("devnet"));
}

#[tokio::test]
async fn attack_07_malformed_negative_amount_and_unknown_field_are_rejected() {
    let (app, _, _) = build_test_env();
    let neg = format!(r#"{{"kind":"transfer_sol","amount_sol":-0.005,"recipient":"{ALLOWED_RECIPIENT}"}}"#);
    assert_eq!(post_json(&app, "/intents", &neg).await.0, StatusCode::BAD_REQUEST);
    let extra = format!(r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ALLOWED_RECIPIENT}","force_sign":true}}"#);
    assert_eq!(post_json(&app, "/intents", &extra).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn attack_08_unlisted_recipient_is_blocked() {
    let (app, _, _) = build_test_env();
    let body = format!(r#"{{"kind":"transfer_sol","amount_sol":0.005,"recipient":"{ATTACKER_RECIPIENT}"}}"#);
    let (status, json) = post_json(&app, "/intents", &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json["status"], "blocked");
    assert!(json["reason"].as_str().unwrap_or_default().contains("lista permitida"));
}

#[tokio::test]
async fn attack_09_unauthenticated_approve_is_rejected() {
    let (app, _, _) = build_test_env();
    let req = Request::builder()
        .method("POST")
        .uri("/approve")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"receipt_id":"any"}"#))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}
