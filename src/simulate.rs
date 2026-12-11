//! Montagem e simulacao de transacoes na devnet sem assinatura.

use crate::intent::Intent;
use crate::receipt::{Receipt, ReceiptDraft};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEVNET_GENESIS_HASH: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
pub const DEFAULT_DEVNET_RPC_URL: &str = "https://api.devnet.solana.com";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulationError {
    NonDevnetCluster { found: String },
    InvalidAddress { field: String, detail: String },
    InsufficientFunds { balance: u64, required: u64 },
    RpcError { method: String, detail: String },
    SimulationFailed { detail: String, logs: Vec<String> },
}

impl fmt::Display for SimulationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonDevnetCluster { found } => write!(
                f,
                "RPC bloqueado: genesis hash '{found}' nao corresponde a Solana devnet"
            ),
            Self::InvalidAddress { field, detail } => {
                write!(f, "endereco invalido em '{field}': {detail}")
            }
            Self::InsufficientFunds { balance, required } => write!(
                f,
                "saldo insuficiente para simular: saldo {balance} lamports, necessario {required} lamports"
            ),
            Self::RpcError { method, detail } => {
                write!(f, "erro na chamada RPC '{method}': {detail}")
            }
            Self::SimulationFailed { detail, .. } => {
                write!(f, "simulacao falhou na devnet: {detail}")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimulationOutcome {
    pub err: Option<String>,
    pub logs: Vec<String>,
    pub units_consumed: Option<u64>,
}

pub trait SolanaRpc: Send + Sync {
    fn get_genesis_hash(&self) -> BoxFuture<'_, Result<String, SimulationError>>;
    fn get_balance(&self, pubkey: &str) -> BoxFuture<'_, Result<u64, SimulationError>>;
    fn get_latest_blockhash(&self) -> BoxFuture<'_, Result<String, SimulationError>>;
    fn get_fee_for_message(
        &self,
        message_base64: &str,
    ) -> BoxFuture<'_, Result<u64, SimulationError>>;
    fn simulate_transaction(
        &self,
        tx_base64: &str,
    ) -> BoxFuture<'_, Result<SimulationOutcome, SimulationError>>;
    fn send_transaction(&self, signed_tx_base64: &str) -> BoxFuture<'_, Result<String, SimulationError>>;
}

pub struct DevnetRpcClient {
    rpc_url: String,
    http: reqwest::Client,
}

impl DevnetRpcClient {
    pub fn new(rpc_url: impl Into<String>) -> Self {
        Self {
            rpc_url: rpc_url.into(),
            http: reqwest::Client::new(),
        }
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, SimulationError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });

        let response = self
            .http
            .post(&self.rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|err| SimulationError::RpcError {
                method: method.to_string(),
                detail: err.to_string(),
            })?;

        let status = response.status();
        let payload: Value = response.json().await.map_err(|err| SimulationError::RpcError {
            method: method.to_string(),
            detail: format!("HTTP {status}, corpo invalido: {err}"),
        })?;

        if let Some(error) = payload.get("error") {
            return Err(SimulationError::RpcError {
                method: method.to_string(),
                detail: error.to_string(),
            });
        }

        payload
            .get("result")
            .cloned()
            .ok_or_else(|| SimulationError::RpcError {
                method: method.to_string(),
                detail: "campo 'result' ausente na resposta RPC".to_string(),
            })
    }
}

impl SolanaRpc for DevnetRpcClient {
    fn get_genesis_hash(&self) -> BoxFuture<'_, Result<String, SimulationError>> {
        Box::pin(async move {
            let result = self.rpc_call("getGenesisHash", json!([])).await?;
            result
                .as_str()
                .map(ToString::to_string)
                .ok_or_else(|| SimulationError::RpcError {
                    method: "getGenesisHash".to_string(),
                    detail: "genesis hash nao e string".to_string(),
                })
        })
    }

    fn get_balance(&self, pubkey: &str) -> BoxFuture<'_, Result<u64, SimulationError>> {
        let pubkey = pubkey.to_string();
        Box::pin(async move {
            let result = self
                .rpc_call("getBalance", json!([pubkey, { "commitment": "confirmed" }]))
                .await?;
            result["value"]
                .as_u64()
                .ok_or_else(|| SimulationError::RpcError {
                    method: "getBalance".to_string(),
                    detail: "saldo ausente na resposta RPC".to_string(),
                })
        })
    }

    fn get_latest_blockhash(&self) -> BoxFuture<'_, Result<String, SimulationError>> {
        Box::pin(async move {
            let result = self
                .rpc_call("getLatestBlockhash", json!([{ "commitment": "confirmed" }]))
                .await?;
            result["value"]["blockhash"]
                .as_str()
                .map(ToString::to_string)
                .ok_or_else(|| SimulationError::RpcError {
                    method: "getLatestBlockhash".to_string(),
                    detail: "blockhash ausente na resposta RPC".to_string(),
                })
        })
    }

    fn get_fee_for_message(
        &self,
        message_base64: &str,
    ) -> BoxFuture<'_, Result<u64, SimulationError>> {
        let message_base64 = message_base64.to_string();
        Box::pin(async move {
            let result = self
                .rpc_call(
                    "getFeeForMessage",
                    json!([message_base64, { "commitment": "confirmed" }]),
                )
                .await?;
            result["value"]
                .as_u64()
                .ok_or_else(|| SimulationError::RpcError {
                    method: "getFeeForMessage".to_string(),
                    detail: "taxa estimada indisponivel para a mensagem".to_string(),
                })
        })
    }

    fn simulate_transaction(
        &self,
        tx_base64: &str,
    ) -> BoxFuture<'_, Result<SimulationOutcome, SimulationError>> {
        let tx_base64 = tx_base64.to_string();
        Box::pin(async move {
            let result = self
                .rpc_call(
                    "simulateTransaction",
                    json!([
                        tx_base64,
                        {
                            "encoding": "base64",
                            "sigVerify": false,
                            "replaceRecentBlockhash": true,
                            "commitment": "confirmed"
                        }
                    ]),
                )
                .await?;

            let value = &result["value"];
            let err = match &value["err"] {
                Value::Null => None,
                other => Some(other.to_string()),
            };
            let logs = value["logs"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let units_consumed = value["unitsConsumed"].as_u64();

            Ok(SimulationOutcome {
                err,
                logs,
                units_consumed,
            })
        })
    }

    fn send_transaction(
        &self,
        signed_tx_base64: &str,
    ) -> BoxFuture<'_, Result<String, SimulationError>> {
        let signed_tx_base64 = signed_tx_base64.to_string();
        Box::pin(async move {
            let result = self
                .rpc_call(
                    "sendTransaction",
                    json!([
                        signed_tx_base64,
                        {
                            "encoding": "base64",
                            "preflightCommitment": "confirmed"
                        }
                    ]),
                )
                .await?;
            result
                .as_str()
                .map(ToString::to_string)
                .ok_or_else(|| SimulationError::RpcError {
                    method: "sendTransaction".to_string(),
                    detail: "assinatura da transacao ausente na resposta RPC".to_string(),
                })
        })
    }
}

fn decode_32_bytes(field: &str, encoded: &str) -> Result<[u8; 32], SimulationError> {
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|err| SimulationError::InvalidAddress {
            field: field.to_string(),
            detail: err.to_string(),
        })?;
    bytes
        .try_into()
        .map_err(|_| SimulationError::InvalidAddress {
            field: field.to_string(),
            detail: "deve decodificar para exatamente 32 bytes".to_string(),
        })
}

pub fn build_transfer_message(
    from: &str,
    to: &str,
    amount_lamports: u64,
    recent_blockhash: &str,
) -> Result<Vec<u8>, SimulationError> {
    let from_bytes = decode_32_bytes("from", from)?;
    let to_bytes = decode_32_bytes("to", to)?;
    let blockhash_bytes = decode_32_bytes("recent_blockhash", recent_blockhash)?;
    let system_program_bytes = [0u8; 32];

    let mut msg = Vec::with_capacity(160);
    msg.extend_from_slice(&[1, 0, 1]);

    if from_bytes == to_bytes {
        msg.push(2);
        msg.extend_from_slice(&from_bytes);
        msg.extend_from_slice(&system_program_bytes);
        msg.extend_from_slice(&blockhash_bytes);
        msg.push(1);
        msg.push(1);
        msg.push(2);
        msg.extend_from_slice(&[0, 0]);
    } else {
        msg.push(3);
        msg.extend_from_slice(&from_bytes);
        msg.extend_from_slice(&to_bytes);
        msg.extend_from_slice(&system_program_bytes);
        msg.extend_from_slice(&blockhash_bytes);
        msg.push(1);
        msg.push(2);
        msg.push(2);
        msg.extend_from_slice(&[0, 1]);
    }

    msg.push(12);
    msg.extend_from_slice(&2u32.to_le_bytes());
    msg.extend_from_slice(&amount_lamports.to_le_bytes());

    Ok(msg)
}

pub fn build_unsigned_transaction(message_bytes: &[u8]) -> Vec<u8> {
    let mut tx = Vec::with_capacity(1 + 64 + message_bytes.len());
    tx.push(1);
    tx.extend_from_slice(&[0u8; 64]);
    tx.extend_from_slice(message_bytes);
    tx
}

pub async fn simulate_transfer(
    rpc: &dyn SolanaRpc,
    from_pubkey: &str,
    intent: &Intent,
    amount_lamports: u64,
) -> Result<Receipt, SimulationError> {
    let genesis_hash = rpc.get_genesis_hash().await?;
    if genesis_hash != DEVNET_GENESIS_HASH {
        let err = SimulationError::NonDevnetCluster {
            found: genesis_hash,
        };
        eprintln!("[simulate] erro: {err}");
        return Err(err);
    }

    let balance_before = rpc.get_balance(from_pubkey).await?;
    let recent_blockhash = rpc.get_latest_blockhash().await?;

    let message_bytes =
        build_transfer_message(from_pubkey, &intent.recipient, amount_lamports, &recent_blockhash)?;
    let message_base64 = BASE64.encode(&message_bytes);
    let estimated_fee = rpc.get_fee_for_message(&message_base64).await?;

    let total_debit = amount_lamports
        .checked_add(estimated_fee)
        .ok_or(SimulationError::InsufficientFunds {
            balance: balance_before,
            required: u64::MAX,
        })?;

    if balance_before < total_debit {
        let err = SimulationError::InsufficientFunds {
            balance: balance_before,
            required: total_debit,
        };
        eprintln!("[simulate] erro: {err}");
        return Err(err);
    }

    let unsigned_tx = build_unsigned_transaction(&message_bytes);
    let tx_base64 = BASE64.encode(&unsigned_tx);
    let outcome = rpc.simulate_transaction(&tx_base64).await?;

    if let Some(detail) = outcome.err {
        let err = SimulationError::SimulationFailed {
            detail,
            logs: outcome.logs,
        };
        eprintln!("[simulate] erro: {err}");
        return Err(err);
    }

    let created_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_secs();

    Ok(Receipt::from_draft(ReceiptDraft {
        network: intent.network.clone(),
        from: from_pubkey.to_string(),
        to: intent.recipient.clone(),
        amount_lamports,
        estimated_fee_lamports: estimated_fee,
        balance_before_lamports: balance_before,
        balance_after_lamports: balance_before - total_debit,
        recent_blockhash,
        unsigned_message_base64: message_base64,
        created_at_unix,
    }))
}

#[cfg(test)]
pub mod test_support {
    use super::*;

    pub struct MockRpcClient {
        pub genesis_hash: String,
        pub balance: u64,
        pub blockhash: String,
        pub fee: u64,
        pub sim_err: Option<String>,
        pub send_signature: String,
        pub send_err: Option<String>,
    }

    impl Default for MockRpcClient {
        fn default() -> Self {
            Self {
                genesis_hash: DEVNET_GENESIS_HASH.to_string(),
                balance: 1_000_000_000,
                blockhash: "11111111111111111111111111111111".to_string(),
                fee: 5_000,
                sim_err: None,
                send_signature: "MockDevnetSig1111111111111111111111111111111111111111111111"
                    .to_string(),
                send_err: None,
            }
        }
    }

    impl SolanaRpc for MockRpcClient {
        fn get_genesis_hash(&self) -> BoxFuture<'_, Result<String, SimulationError>> {
            let hash = self.genesis_hash.clone();
            Box::pin(async move { Ok(hash) })
        }

        fn get_balance(&self, _pubkey: &str) -> BoxFuture<'_, Result<u64, SimulationError>> {
            let balance = self.balance;
            Box::pin(async move { Ok(balance) })
        }

        fn get_latest_blockhash(&self) -> BoxFuture<'_, Result<String, SimulationError>> {
            let blockhash = self.blockhash.clone();
            Box::pin(async move { Ok(blockhash) })
        }

        fn get_fee_for_message(
            &self,
            _message_base64: &str,
        ) -> BoxFuture<'_, Result<u64, SimulationError>> {
            let fee = self.fee;
            Box::pin(async move { Ok(fee) })
        }

        fn simulate_transaction(
            &self,
            _tx_base64: &str,
        ) -> BoxFuture<'_, Result<SimulationOutcome, SimulationError>> {
            let err = self.sim_err.clone();
            Box::pin(async move {
                Ok(SimulationOutcome {
                    err,
                    logs: vec!["Program 11111111111111111111111111111111 invoke [1]".to_string()],
                    units_consumed: Some(150),
                })
            })
        }

        fn send_transaction(
            &self,
            _signed_tx_base64: &str,
        ) -> BoxFuture<'_, Result<String, SimulationError>> {
            let sig = self.send_signature.clone();
            let err = self.send_err.clone();
            Box::pin(async move {
                if let Some(detail) = err {
                    Err(SimulationError::RpcError {
                        method: "sendTransaction".to_string(),
                        detail,
                    })
                } else {
                    Ok(sig)
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::MockRpcClient;
    use super::*;
    use crate::intent::IntentKind;

    const SENDER: &str = "BG4z7PWwVFuHb46DdvDW1raihiYJYQpoC3RixRGTB3FY";
    const RECIPIENT: &str = "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3";

    fn sample_intent() -> Intent {
        Intent {
            kind: IntentKind::TransferSol,
            amount_sol: 0.005,
            recipient: RECIPIENT.to_string(),
            network: "devnet".to_string(),
        }
    }

    #[tokio::test]
    async fn simulation_generates_valid_receipt_with_balances_fee_and_hash() {
        let rpc = MockRpcClient::default();
        let receipt = simulate_transfer(&rpc, SENDER, &sample_intent(), 5_000_000)
            .await
            .expect("simulation should succeed");

        assert_eq!(receipt.from, SENDER);
        assert_eq!(receipt.to, RECIPIENT);
        assert_eq!(receipt.amount_lamports, 5_000_000);
        assert_eq!(receipt.estimated_fee_lamports, 5_000);
        assert_eq!(receipt.balance_before_lamports, 1_000_000_000);
        assert_eq!(receipt.balance_after_lamports, 994_995_000);
        assert!(receipt.verify_integrity());
    }

    #[tokio::test]
    async fn simulation_failure_returns_error_and_no_receipt() {
        let rpc = MockRpcClient {
            sim_err: Some("InstructionError(0, Custom(1))".to_string()),
            ..Default::default()
        };
        let err = simulate_transfer(&rpc, SENDER, &sample_intent(), 5_000_000)
            .await
            .expect_err("simulation error must not generate a receipt");

        assert!(matches!(err, SimulationError::SimulationFailed { .. }));
    }

    #[tokio::test]
    async fn simulation_blocks_non_devnet_genesis_hash() {
        let rpc = MockRpcClient {
            genesis_hash: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".to_string(),
            ..Default::default()
        };
        let err = simulate_transfer(&rpc, SENDER, &sample_intent(), 5_000_000)
            .await
            .expect_err("mainnet genesis hash must be rejected");

        assert!(matches!(err, SimulationError::NonDevnetCluster { .. }));
    }

    #[tokio::test]
    async fn simulation_rejects_insufficient_funds() {
        let rpc = MockRpcClient {
            balance: 1_000_000,
            ..Default::default()
        };
        let err = simulate_transfer(&rpc, SENDER, &sample_intent(), 5_000_000)
            .await
            .expect_err("insufficient funds must fail");

        assert!(matches!(err, SimulationError::InsufficientFunds { .. }));
    }

    #[tokio::test]
    #[ignore = "hits live Solana devnet RPC"]
    async fn real_devnet_simulation_generates_receipt() {
        let rpc_url =
            std::env::var("SOLANA_RPC_URL").unwrap_or_else(|_| DEFAULT_DEVNET_RPC_URL.to_string());
        let rpc = DevnetRpcClient::new(rpc_url);
        let receipt = simulate_transfer(&rpc, SENDER, &sample_intent(), 5_000_000)
            .await
            .expect("live devnet simulation should succeed");

        println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
        assert!(receipt.verify_integrity());
        assert!(receipt.estimated_fee_lamports > 0);
        assert!(receipt.balance_before_lamports > receipt.balance_after_lamports);
    }
}
