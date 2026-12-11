use solana_intent_firewall::{
    AppState, build_router,
    audit::AuditLogger,
    policy::{PolicyConfig, PolicyEngine},
    signer::DevnetSigner,
    simulate::{DEFAULT_DEVNET_RPC_URL, DevnetRpcClient},
};
use std::net::SocketAddr;
use std::sync::Arc;

const DEFAULT_SENDER_PUBKEY: &str = "BG4z7PWwVFuHb46DdvDW1raihiYJYQpoC3RixRGTB3FY";

#[tokio::main]
async fn main() {
    let policy_path =
        std::env::var("POLICY_CONFIG_PATH").unwrap_or_else(|_| "config/policy.toml".to_string());
    let config = PolicyConfig::from_file(&policy_path)
        .unwrap_or_else(|err| panic!("failed to load policy config from {policy_path}: {err}"));

    let rpc_url =
        std::env::var("SOLANA_RPC_URL").unwrap_or_else(|_| DEFAULT_DEVNET_RPC_URL.to_string());

    let signer = DevnetSigner::from_env()
        .unwrap_or_else(|err| panic!("invalid devnet signer configuration: {err}"))
        .map(Arc::new);

    let sender_pubkey = signer
        .as_ref()
        .map(|s| s.pubkey_base58().to_string())
        .or_else(|| std::env::var("SENDER_PUBKEY").ok())
        .unwrap_or_else(|| DEFAULT_SENDER_PUBKEY.to_string());

    if signer.is_some() {
        println!("devnet signer enabled for pubkey {sender_pubkey}");
    } else {
        println!("running in simulation-only mode (no devnet signer env var set)");
    }

    let rpc = Arc::new(DevnetRpcClient::new(rpc_url));
    let approve_token = std::env::var("APPROVE_API_TOKEN").ok().filter(|v| !v.trim().is_empty());
    let audit_path = std::env::var("AUDIT_LOG_PATH").unwrap_or_else(|_| "logs/audit.jsonl".to_string());
    let audit = Arc::new(AuditLogger::to_file(audit_path));
    let state = AppState::new(PolicyEngine::new(config), rpc, sender_pubkey, signer, approve_token, audit);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3000);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");

    println!("solana-intent-firewall listening on http://{addr}");

    axum::serve(listener, build_router(state))
        .await
        .expect("server error");
}
