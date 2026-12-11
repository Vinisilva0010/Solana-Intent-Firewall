use solana_intent_firewall::{
    signer::DevnetSigner,
    signer_ipc::{DEFAULT_SIGNER_SOCKET_PATH, serve_unix_socket},
    simulate::{DEFAULT_DEVNET_RPC_URL, DevnetRpcClient},
};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let signer = DevnetSigner::from_env()
        .unwrap_or_else(|err| panic!("invalid devnet signer config: {err}"))
        .expect("signer_daemon requires SOLANA_DEVNET_KEYPAIR_PATH or SOLANA_DEVNET_KEYPAIR_JSON");

    let rpc_url =
        std::env::var("SOLANA_RPC_URL").unwrap_or_else(|_| DEFAULT_DEVNET_RPC_URL.to_string());
    let socket_path = std::env::var("SIGNER_SOCKET_PATH")
        .unwrap_or_else(|_| DEFAULT_SIGNER_SOCKET_PATH.to_string());

    let rpc = Arc::new(DevnetRpcClient::new(rpc_url));
    serve_unix_socket(&socket_path, Arc::new(signer), rpc)
        .await
        .expect("signer_daemon failed");
}
