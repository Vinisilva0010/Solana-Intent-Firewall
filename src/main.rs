use solana_intent_firewall::{
    AppState, build_router,
    policy::{PolicyConfig, PolicyEngine},
};
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    let policy_path =
        std::env::var("POLICY_CONFIG_PATH").unwrap_or_else(|_| "config/policy.toml".to_string());
    let config = PolicyConfig::from_file(&policy_path)
        .unwrap_or_else(|err| panic!("failed to load policy config from {policy_path}: {err}"));

    let state = AppState::new(PolicyEngine::new(config));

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
