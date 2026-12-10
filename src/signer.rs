//! Modulo isolado de assinatura e envio na devnet (unico que toca na chave).

use crate::receipt::{ApprovalRecord, Receipt, current_unix_timestamp};
use crate::simulate::{DEVNET_GENESIS_HASH, SolanaRpc};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::Serialize;
use std::fmt;
use std::fs;
use std::path::Path;

pub const KEYPAIR_JSON_ENV: &str = "SOLANA_DEVNET_KEYPAIR_JSON";
pub const KEYPAIR_PATH_ENV: &str = "SOLANA_DEVNET_KEYPAIR_PATH";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignedTxResult {
    pub signature: String,
    pub explorer_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    KeypairConfigError { detail: String },
    NonDevnetNetwork { network: String },
    NonDevnetCluster { found: String },
    SenderMismatch { expected: String, actual: String },
    TamperedReceipt { expected_id: String, actual_hash: String },
    ExpiredApproval { expires_at_unix: u64, now_unix: u64 },
    InvalidMessage { detail: String },
    BroadcastFailed { detail: String },
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeypairConfigError { detail } => write!(f, "erro ao carregar chave de devnet: {detail}"),
            Self::NonDevnetNetwork { network } => {
                write!(f, "assinador recusou rede '{network}': apenas 'devnet' e permitida")
            }
            Self::NonDevnetCluster { found } => {
                write!(f, "assinador recusou RPC com genesis hash '{found}' (nao e devnet)")
            }
            Self::SenderMismatch { expected, actual } => write!(
                f,
                "remetente do recibo ('{actual}') difere da carteira assinadora ('{expected}')"
            ),
            Self::TamperedReceipt {
                expected_id,
                actual_hash,
            } => write!(
                f,
                "assinador recusou recibo adulterado: esperado '{expected_id}', calculado '{actual_hash}'"
            ),
            Self::ExpiredApproval {
                expires_at_unix,
                now_unix,
            } => write!(
                f,
                "assinador recusou aprovacao expirada (expirou em {expires_at_unix}, agora {now_unix})"
            ),
            Self::InvalidMessage { detail } => write!(f, "mensagem da transacao invalida: {detail}"),
            Self::BroadcastFailed { detail } => write!(f, "falha ao enviar transacao na devnet: {detail}"),
        }
    }
}

pub struct DevnetSigner {
    signing_key: SigningKey,
    pubkey_base58: String,
}

impl fmt::Debug for DevnetSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevnetSigner")
            .field("pubkey", &self.pubkey_base58)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl DevnetSigner {
    pub fn from_keypair_bytes(bytes: &[u8]) -> Result<Self, SignerError> {
        if bytes.len() != 64 {
            return Err(SignerError::KeypairConfigError {
                detail: format!("keypair deve ter 64 bytes, encontrados {}", bytes.len()),
            });
        }
        let secret: [u8; 32] = bytes[0..32]
            .try_into()
            .expect("slice length already verified");
        let expected_pubkey: [u8; 32] = bytes[32..64]
            .try_into()
            .expect("slice length already verified");

        let signing_key = SigningKey::from_bytes(&secret);
        let derived_pubkey = signing_key.verifying_key().to_bytes();
        if derived_pubkey != expected_pubkey {
            return Err(SignerError::KeypairConfigError {
                detail: "chave publica no keypair nao corresponde a chave privada".to_string(),
            });
        }

        let pubkey_base58 = bs58::encode(derived_pubkey).into_string();
        Ok(Self {
            signing_key,
            pubkey_base58,
        })
    }

    pub fn from_json_str(json_str: &str) -> Result<Self, SignerError> {
        let bytes: Vec<u8> = serde_json::from_str(json_str).map_err(|_| {
            SignerError::KeypairConfigError {
                detail: "conteudo da chave nao e um array JSON de bytes valido".to_string(),
            }
        })?;
        Self::from_keypair_bytes(&bytes)
    }

    pub fn from_keypair_file(path: impl AsRef<Path>) -> Result<Self, SignerError> {
        let content = fs::read_to_string(path.as_ref()).map_err(|err| {
            SignerError::KeypairConfigError {
                detail: format!("nao foi possivel ler o arquivo de chave: {err}"),
            }
        })?;
        Self::from_json_str(&content)
    }

    pub fn from_env() -> Result<Option<Self>, SignerError> {
        if let Ok(json_str) = std::env::var(KEYPAIR_JSON_ENV)
            && !json_str.trim().is_empty()
        {
            return Self::from_json_str(&json_str).map(Some);
        }
        if let Ok(path) = std::env::var(KEYPAIR_PATH_ENV)
            && !path.trim().is_empty()
        {
            return Self::from_keypair_file(path).map(Some);
        }
        Ok(None)
    }

    pub fn pubkey_base58(&self) -> &str {
        &self.pubkey_base58
    }

    pub async fn sign_and_send(
        &self,
        rpc: &dyn SolanaRpc,
        receipt: &Receipt,
        approval: &ApprovalRecord,
    ) -> Result<SignedTxResult, SignerError> {
        self.sign_and_send_at(rpc, receipt, approval, current_unix_timestamp())
            .await
    }

    pub async fn sign_and_send_at(
        &self,
        rpc: &dyn SolanaRpc,
        receipt: &Receipt,
        approval: &ApprovalRecord,
        now_unix: u64,
    ) -> Result<SignedTxResult, SignerError> {
        if receipt.network != "devnet" {
            let err = SignerError::NonDevnetNetwork {
                network: receipt.network.clone(),
            };
            eprintln!("[signer] recusado receipt_id={} motivo={}", receipt.receipt_id, err);
            return Err(err);
        }

        if receipt.from != self.pubkey_base58 {
            let err = SignerError::SenderMismatch {
                expected: self.pubkey_base58.clone(),
                actual: receipt.from.clone(),
            };
            eprintln!("[signer] recusado receipt_id={} motivo={}", receipt.receipt_id, err);
            return Err(err);
        }

        let computed_hash = receipt.compute_hash();
        if !receipt.verify_integrity() || computed_hash != approval.approved_receipt_id {
            let err = SignerError::TamperedReceipt {
                expected_id: approval.approved_receipt_id.clone(),
                actual_hash: computed_hash,
            };
            eprintln!("[signer] recusado receipt_id={} motivo={}", receipt.receipt_id, err);
            return Err(err);
        }

        if now_unix > approval.expires_at_unix {
            let err = SignerError::ExpiredApproval {
                expires_at_unix: approval.expires_at_unix,
                now_unix,
            };
            eprintln!("[signer] recusado receipt_id={} motivo={}", receipt.receipt_id, err);
            return Err(err);
        }

        let genesis_hash = rpc
            .get_genesis_hash()
            .await
            .map_err(|err| SignerError::BroadcastFailed {
                detail: err.to_string(),
            })?;
        if genesis_hash != DEVNET_GENESIS_HASH {
            let err = SignerError::NonDevnetCluster {
                found: genesis_hash,
            };
            eprintln!("[signer] recusado receipt_id={} motivo={}", receipt.receipt_id, err);
            return Err(err);
        }

        let message_bytes = BASE64
            .decode(&receipt.unsigned_message_base64)
            .map_err(|err| SignerError::InvalidMessage {
                detail: err.to_string(),
            })?;

        let signature = self.signing_key.sign(&message_bytes);
        let mut signed_tx = Vec::with_capacity(1 + 64 + message_bytes.len());
        signed_tx.push(1);
        signed_tx.extend_from_slice(&signature.to_bytes());
        signed_tx.extend_from_slice(&message_bytes);

        let signed_tx_b64 = BASE64.encode(&signed_tx);
        let tx_signature = rpc
            .send_transaction(&signed_tx_b64)
            .await
            .map_err(|err| SignerError::BroadcastFailed {
                detail: err.to_string(),
            })?;

        let explorer_url = format!("https://explorer.solana.com/tx/{tx_signature}?cluster=devnet");
        println!(
            "[signer] enviado receipt_id={} approved_by={} signature={}",
            receipt.receipt_id, approval.approved_by, tx_signature
        );

        Ok(SignedTxResult {
            signature: tx_signature,
            explorer_url,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent::{Intent, IntentKind};
    use crate::policy::{PolicyConfig, PolicyDecision, PolicyEngine};
    use crate::receipt::{APPROVAL_TTL_SECONDS, ReceiptDraft, ReceiptStore};
    use crate::simulate::test_support::MockRpcClient;
    use crate::simulate::{DEFAULT_DEVNET_RPC_URL, DevnetRpcClient, simulate_transfer};

    fn ephemeral_signer() -> DevnetSigner {
        let secret = [7u8; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        let mut keypair = [0u8; 64];
        keypair[0..32].copy_from_slice(&secret);
        keypair[32..64].copy_from_slice(&signing_key.verifying_key().to_bytes());
        DevnetSigner::from_keypair_bytes(&keypair).expect("valid test keypair")
    }

    fn approved_pair(signer: &DevnetSigner, t0: u64) -> (Receipt, ApprovalRecord) {
        let receipt = Receipt::from_draft(ReceiptDraft {
            network: "devnet".to_string(),
            from: signer.pubkey_base58().to_string(),
            to: "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3".to_string(),
            amount_lamports: 1_000_000,
            estimated_fee_lamports: 5_000,
            balance_before_lamports: 1_000_000_000,
            balance_after_lamports: 998_995_000,
            recent_blockhash: "11111111111111111111111111111111".to_string(),
            unsigned_message_base64: BASE64.encode(b"mock-solana-message"),
            created_at_unix: t0,
        });
        let approval = ApprovalRecord {
            approved_receipt_id: receipt.receipt_id.clone(),
            approved_by: "vinicius".to_string(),
            approved_at_unix: t0 + 5,
            expires_at_unix: t0 + 5 + APPROVAL_TTL_SECONDS,
        };
        (receipt, approval)
    }

    #[test]
    fn debug_output_redacts_secret_key() {
        let signer = ephemeral_signer();
        let debug_str = format!("{signer:?}");
        assert!(debug_str.contains("<redacted>"));
        assert!(debug_str.contains(signer.pubkey_base58()));
    }

    #[tokio::test]
    async fn signer_signs_and_sends_valid_approved_receipt() {
        let t0 = 1_700_000_000;
        let signer = ephemeral_signer();
        let (receipt, approval) = approved_pair(&signer, t0);
        let rpc = MockRpcClient::default();

        let result = signer
            .sign_and_send_at(&rpc, &receipt, &approval, t0 + 10)
            .await
            .expect("valid approved receipt should be signed and sent");

        assert_eq!(result.signature, rpc.send_signature);
        assert!(result.explorer_url.ends_with("?cluster=devnet"));
    }

    #[tokio::test]
    async fn signer_refuses_tampered_receipt_after_approval() {
        let t0 = 1_700_000_000;
        let signer = ephemeral_signer();
        let (mut receipt, approval) = approved_pair(&signer, t0);
        receipt.to = "Attacker111111111111111111111111111111111111".to_string();

        let err = signer
            .sign_and_send_at(&MockRpcClient::default(), &receipt, &approval, t0 + 10)
            .await
            .expect_err("tampered receipt must be refused by signer");

        assert!(matches!(err, SignerError::TamperedReceipt { .. }));
    }

    #[tokio::test]
    async fn signer_refuses_expired_approval() {
        let t0 = 1_700_000_000;
        let signer = ephemeral_signer();
        let (receipt, approval) = approved_pair(&signer, t0);

        let err = signer
            .sign_and_send_at(
                &MockRpcClient::default(),
                &receipt,
                &approval,
                approval.expires_at_unix + 1,
            )
            .await
            .expect_err("expired approval must be refused by signer");

        assert!(matches!(err, SignerError::ExpiredApproval { .. }));
    }

    #[tokio::test]
    async fn signer_refuses_non_devnet_cluster() {
        let t0 = 1_700_000_000;
        let signer = ephemeral_signer();
        let (receipt, approval) = approved_pair(&signer, t0);
        let rpc = MockRpcClient {
            genesis_hash: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".to_string(),
            ..Default::default()
        };

        let err = signer
            .sign_and_send_at(&rpc, &receipt, &approval, t0 + 10)
            .await
            .expect_err("mainnet RPC must be refused by signer");

        assert!(matches!(err, SignerError::NonDevnetCluster { .. }));
    }

    #[tokio::test]
    async fn signer_refuses_sender_mismatch() {
        let t0 = 1_700_000_000;
        let signer = ephemeral_signer();
        let (mut receipt, mut approval) = approved_pair(&signer, t0);
        receipt.from = "11111111111111111111111111111112".to_string();
        receipt.receipt_id = receipt.compute_hash();
        approval.approved_receipt_id = receipt.receipt_id.clone();

        let err = signer
            .sign_and_send_at(&MockRpcClient::default(), &receipt, &approval, t0 + 10)
            .await
            .expect_err("sender mismatch must be refused");

        assert!(matches!(err, SignerError::SenderMismatch { .. }));
    }

    #[tokio::test]
    #[ignore = "broadcasts a real 0.001 SOL transaction on Solana devnet"]
    async fn real_devnet_full_flow_signs_and_sends_transaction() {
        let signer = DevnetSigner::from_env()
            .expect("valid keypair env")
            .expect("set SOLANA_DEVNET_KEYPAIR_PATH or SOLANA_DEVNET_KEYPAIR_JSON");

        let rpc_url =
            std::env::var("SOLANA_RPC_URL").unwrap_or_else(|_| DEFAULT_DEVNET_RPC_URL.to_string());
        let rpc = DevnetRpcClient::new(rpc_url);

        let config = PolicyConfig::from_file("config/policy.toml").expect("load policy.toml");
        let mut policy = PolicyEngine::new(config);
        let intent = Intent {
            kind: IntentKind::TransferSol,
            amount_sol: 0.001,
            recipient: "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3".to_string(),
            network: "devnet".to_string(),
        };

        let amount_lamports = match policy.evaluate(&intent) {
            PolicyDecision::Approved { amount_lamports } => amount_lamports,
            PolicyDecision::Blocked { reason } => panic!("unexpected block: {reason}"),
        };

        let receipt = simulate_transfer(&rpc, signer.pubkey_base58(), &intent, amount_lamports)
            .await
            .expect("devnet simulation should succeed");

        let mut store = ReceiptStore::new();
        store.insert_pending(receipt.clone()).unwrap();
        let (approval, approved_receipt) = store
            .approve(&receipt.receipt_id, "vinicius")
            .expect("human approval should succeed");

        policy
            .record_spend(approved_receipt.amount_lamports)
            .expect("daily limit check should pass");

        let sent = signer
            .sign_and_send(&rpc, &approved_receipt, &approval)
            .await
            .expect("devnet broadcast should succeed");

        store
            .mark_executed_at(
                &approved_receipt.receipt_id,
                sent.signature.clone(),
                &approval.approved_by,
                current_unix_timestamp(),
            )
            .expect("mark executed should succeed");

        println!("Devnet TX Signature: {}", sent.signature);
        println!("Devnet Explorer URL: {}", sent.explorer_url);
        assert!(sent.explorer_url.contains("?cluster=devnet"));
    }
}
