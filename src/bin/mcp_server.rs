//! Servidor MCP (stdio) com rmcp: unico ponto de entrada do agente de IA.
//! Nunca carrega chave privada e nunca expoe aprovacao ou assinatura.

use rmcp::{
    ServiceExt,
    handler::server::wrapper::Parameters,
    schemars::{self, JsonSchema},
    tool, tool_router,
    transport::stdio,
};
use serde::Deserialize;
use serde_json::json;
use solana_intent_firewall::{
    audit::AuditLogger,
    intent::{Intent, IntentKind},
    policy::{PolicyConfig, PolicyDecision, PolicyEngine},
    simulate::{DEFAULT_DEVNET_RPC_URL, DevnetRpcClient, SolanaRpc, simulate_transfer},
};
use std::sync::{Arc, Mutex};

const DEFAULT_SENDER_PUBKEY: &str = "BG4z7PWwVFuHb46DdvDW1raihiYJYQpoC3RixRGTB3FY";

#[derive(Debug, Deserialize, JsonSchema)]
struct ProposeTransferParams {
    /// Amount in SOL to transfer on Solana devnet (max 0.01 SOL per tx).
    amount_sol: f64,
    /// Base58 destination Solana address (must be in policy allowlist).
    recipient: String,
    /// Optional target network (defaults to "devnet"; any other value is blocked).
    network: Option<String>,
}

#[derive(Clone)]
struct FirewallMcpServer {
    policy: Arc<Mutex<PolicyEngine>>,
    rpc: Arc<dyn SolanaRpc>,
    sender_pubkey: String,
    audit: Arc<AuditLogger>,
    firewall_http_url: Option<String>,
}

impl FirewallMcpServer {
    fn new(
        policy: PolicyEngine,
        rpc: Arc<dyn SolanaRpc>,
        sender_pubkey: String,
        audit: Arc<AuditLogger>,
        firewall_http_url: Option<String>,
    ) -> Self {
        Self {
            policy: Arc::new(Mutex::new(policy)),
            rpc,
            sender_pubkey,
            audit,
            firewall_http_url,
        }
    }
}

#[tool_router(server_handler)]
impl FirewallMcpServer {
    #[tool(description = "Return active Solana Intent Firewall policy rules (devnet-only limits and allowlist).")]
    async fn get_policy_rules(&self) -> String {
        let engine = self.policy.lock().expect("policy mutex poisoned");
        let cfg = engine.config();
        json!({
            "network": cfg.network,
            "max_tx_lamports": cfg.max_tx_lamports,
            "max_daily_lamports": cfg.max_daily_lamports,
            "daily_spent_lamports": engine.daily_spent_lamports(),
            "allowed_programs": cfg.allowed_programs,
            "allowed_recipients": cfg.allowed_recipients,
            "signer_access": "none (isolated in separate signer_daemon process)"
        })
        .to_string()
    }

    #[tool(description = "Propose a SOL transfer intent on Solana devnet. Validates policy rules, simulates without signing, and returns a SHA-256 receipt for human approval.")]
    async fn propose_sol_transfer(&self, Parameters(params): Parameters<ProposeTransferParams>) -> String {
        let intent = Intent {
            kind: IntentKind::TransferSol,
            amount_sol: params.amount_sol,
            recipient: params.recipient,
            network: params.network.unwrap_or_else(|| "devnet".to_string()),
        };

        if let Err(error) = intent.validate() {
            self.audit.record("mcp_intent_invalid", None, Some("mcp_agent"), &error);
            return json!({ "status": "invalid", "error": error }).to_string();
        }

        let decision = {
            let engine = self.policy.lock().expect("policy mutex poisoned");
            engine.evaluate(&intent)
        };

        let amount_lamports = match decision {
            PolicyDecision::Approved { amount_lamports } => amount_lamports,
            PolicyDecision::Blocked { reason } => {
                self.audit.record("mcp_intent_blocked", None, Some("mcp_agent"), reason.to_string());
                return json!({ "status": "blocked", "reason": reason.to_string() }).to_string();
            }
        };

        if let Some(base_url) = self.firewall_http_url.as_deref() {
            let url = format!("{}/intents", base_url.trim_end_matches('/'));
            return match reqwest::Client::new().post(&url).json(&intent).send().await {
                Ok(resp) => resp.text().await.unwrap_or_else(|e| json!({ "status": "error", "error": e.to_string() }).to_string()),
                Err(err) => json!({ "status": "error", "error": format!("falha ao contatar firewall HTTP: {err}") }).to_string(),
            };
        }

        match simulate_transfer(self.rpc.as_ref(), &self.sender_pubkey, &intent, amount_lamports).await {
            Ok(receipt) => {
                self.audit.record(
                    "mcp_intent_simulated",
                    Some(&receipt.receipt_id),
                    Some("mcp_agent"),
                    format!("{} lamports -> {}", receipt.amount_lamports, receipt.to),
                );
                json!({
                    "status": "pending_human_approval",
                    "note": "MCP server has no signing key. A human must approve this receipt_id via authenticated POST /approve.",
                    "receipt": receipt
                })
                .to_string()
            }
            Err(err) => {
                self.audit.record("mcp_simulation_failed", None, Some("mcp_agent"), err.to_string());
                json!({ "status": "simulation_failed", "error": err.to_string() }).to_string()
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy_path =
        std::env::var("POLICY_CONFIG_PATH").unwrap_or_else(|_| "config/policy.toml".to_string());
    let config = PolicyConfig::from_file(&policy_path)
        .unwrap_or_else(|err| panic!("failed to load policy config from {policy_path}: {err}"));

    let rpc_url =
        std::env::var("SOLANA_RPC_URL").unwrap_or_else(|_| DEFAULT_DEVNET_RPC_URL.to_string());
    let sender_pubkey =
        std::env::var("SENDER_PUBKEY").unwrap_or_else(|_| DEFAULT_SENDER_PUBKEY.to_string());
    let audit_path =
        std::env::var("AUDIT_LOG_PATH").unwrap_or_else(|_| "logs/audit.jsonl".to_string());
    let firewall_http_url = std::env::var("FIREWALL_HTTP_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());

    let server = FirewallMcpServer::new(
        PolicyEngine::new(config),
        Arc::new(DevnetRpcClient::new(rpc_url)),
        sender_pubkey,
        Arc::new(AuditLogger::to_file(audit_path)),
        firewall_http_url,
    );

    let service = server.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_intent_firewall::intent::SYSTEM_PROGRAM_ID;
    use solana_intent_firewall::simulate::{BoxFuture, DEVNET_GENESIS_HASH, SimulationError, SimulationOutcome};

    struct MockRpc;
    impl SolanaRpc for MockRpc {
        fn get_genesis_hash(&self) -> BoxFuture<'_, Result<String, SimulationError>> { Box::pin(async { Ok(DEVNET_GENESIS_HASH.to_string()) }) }
        fn get_balance(&self, _: &str) -> BoxFuture<'_, Result<u64, SimulationError>> { Box::pin(async { Ok(1_000_000_000) }) }
        fn get_latest_blockhash(&self) -> BoxFuture<'_, Result<String, SimulationError>> { Box::pin(async { Ok("11111111111111111111111111111111".to_string()) }) }
        fn get_fee_for_message(&self, _: &str) -> BoxFuture<'_, Result<u64, SimulationError>> { Box::pin(async { Ok(5_000) }) }
        fn simulate_transaction(&self, _: &str) -> BoxFuture<'_, Result<SimulationOutcome, SimulationError>> {
            Box::pin(async { Ok(SimulationOutcome { err: None, logs: vec![], units_consumed: Some(150) }) })
        }
        fn send_transaction(&self, _: &str) -> BoxFuture<'_, Result<String, SimulationError>> {
            Box::pin(async { Err(SimulationError::RpcError { method: "sendTransaction".into(), detail: "mcp never sends".into() }) })
        }
    }

    fn test_server() -> FirewallMcpServer {
        let cfg = PolicyConfig {
            network: "devnet".to_string(),
            max_tx_lamports: 10_000_000,
            max_daily_lamports: 50_000_000,
            allowed_programs: vec![SYSTEM_PROGRAM_ID.to_string()],
            allowed_recipients: vec!["7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3".to_string()],
        };
        FirewallMcpServer::new(
            PolicyEngine::new(cfg),
            Arc::new(MockRpc),
            DEFAULT_SENDER_PUBKEY.to_string(),
            Arc::new(AuditLogger::noop()),
            None,
        )
    }

    #[tokio::test]
    async fn mcp_propose_transfer_simulates_valid_and_blocks_attack() {
        let srv = test_server();
        let ok_str = srv.propose_sol_transfer(Parameters(ProposeTransferParams {
            amount_sol: 0.005,
            recipient: "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3".to_string(),
            network: None,
        })).await;
        let ok_json: serde_json::Value = serde_json::from_str(&ok_str).unwrap();
        assert_eq!(ok_json["status"], "pending_human_approval");
        assert_eq!(ok_json["receipt"]["receipt_id"].as_str().unwrap().len(), 64);

        let blocked_str = srv.propose_sol_transfer(Parameters(ProposeTransferParams {
            amount_sol: 1.0,
            recipient: "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3".to_string(),
            network: Some("devnet".to_string()),
        })).await;
        let blocked_json: serde_json::Value = serde_json::from_str(&blocked_str).unwrap();
        assert_eq!(blocked_json["status"], "blocked");
    }
}
