use solana_intent_firewall::{
    AppState, build_router,
    audit::AuditLogger,
    policy::{PolicyConfig, PolicyEngine},
    signer_ipc::{SignerBackend, UnixSocketSignerClient},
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
    let sender_pubkey =
        std::env::var("SENDER_PUBKEY").unwrap_or_else(|_| DEFAULT_SENDER_PUBKEY.to_string());

    let signer: Option<Arc<dyn SignerBackend>> = std::env::var("SIGNER_SOCKET_PATH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|path| {
            println!("isolated signer_daemon client configured on unix://{path}");
            Arc::new(UnixSocketSignerClient::new(path)) as Arc<dyn SignerBackend>
        });

    if signer.is_none() {
        println!("running in simulation-only mode (SIGNER_SOCKET_PATH not set)");
    }

    let approve_token = std::env::var("APPROVE_API_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let audit_path =
        std::env::var("AUDIT_LOG_PATH").unwrap_or_else(|_| "logs/audit.jsonl".to_string());
    let audit = Arc::new(AuditLogger::to_file(audit_path));

    let rpc = Arc::new(DevnetRpcClient::new(rpc_url));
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
