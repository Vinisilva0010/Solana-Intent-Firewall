//! Comunicacao isolada entre o servidor web e o processo signer_daemon via Unix Domain Socket.

use crate::receipt::{ApprovalRecord, Receipt};
use crate::signer::{DevnetSigner, SignedTxResult, SignerError};
use crate::simulate::{BoxFuture, SolanaRpc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

pub const DEFAULT_SIGNER_SOCKET_PATH: &str = "/tmp/solana-intent-firewall-signer.sock";

#[derive(Debug, Serialize, Deserialize)]
pub struct SignRequest {
    pub receipt: Receipt,
    pub approval: ApprovalRecord,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignResponse {
    Ok {
        signature: String,
        explorer_url: String,
    },
    Err {
        error: String,
    },
}

pub trait SignerBackend: Send + Sync {
    fn sign_and_send<'a>(
        &'a self,
        rpc: &'a dyn SolanaRpc,
        receipt: &'a Receipt,
        approval: &'a ApprovalRecord,
    ) -> BoxFuture<'a, Result<SignedTxResult, SignerError>>;
}

impl SignerBackend for DevnetSigner {
    fn sign_and_send<'a>(
        &'a self,
        rpc: &'a dyn SolanaRpc,
        receipt: &'a Receipt,
        approval: &'a ApprovalRecord,
    ) -> BoxFuture<'a, Result<SignedTxResult, SignerError>> {
        Box::pin(async move { DevnetSigner::sign_and_send(self, rpc, receipt, approval).await })
    }
}

pub struct UnixSocketSignerClient {
    socket_path: PathBuf,
}

impl UnixSocketSignerClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl SignerBackend for UnixSocketSignerClient {
    fn sign_and_send<'a>(
        &'a self,
        _rpc: &'a dyn SolanaRpc,
        receipt: &'a Receipt,
        approval: &'a ApprovalRecord,
    ) -> BoxFuture<'a, Result<SignedTxResult, SignerError>> {
        let socket_path = self.socket_path.clone();
        let req = SignRequest {
            receipt: receipt.clone(),
            approval: approval.clone(),
        };
        Box::pin(async move {
            let stream = UnixStream::connect(&socket_path).await.map_err(|err| {
                SignerError::BroadcastFailed {
                    detail: format!("falha ao conectar ao signer_daemon em {}: {err}", socket_path.display()),
                }
            })?;

            let (reader, mut writer) = stream.into_split();
            let mut line = serde_json::to_string(&req).map_err(|err| {
                SignerError::BroadcastFailed {
                    detail: format!("falha ao serializar pedido ao signer_daemon: {err}"),
                }
            })?;
            line.push('\n');

            writer
                .write_all(line.as_bytes())
                .await
                .map_err(|err| SignerError::BroadcastFailed {
                    detail: format!("falha ao escrever no socket do signer_daemon: {err}"),
                })?;
            writer.shutdown().await.ok();

            let mut buf_reader = BufReader::new(reader);
            let mut resp_line = String::new();
            buf_reader
                .read_line(&mut resp_line)
                .await
                .map_err(|err| SignerError::BroadcastFailed {
                    detail: format!("falha ao ler resposta do signer_daemon: {err}"),
                })?;

            let resp: SignResponse =
                serde_json::from_str(resp_line.trim()).map_err(|err| {
                    SignerError::BroadcastFailed {
                        detail: format!("resposta invalida do signer_daemon: {err}"),
                    }
                })?;

            match resp {
                SignResponse::Ok {
                    signature,
                    explorer_url,
                } => Ok(SignedTxResult {
                    signature,
                    explorer_url,
                }),
                SignResponse::Err { error } => Err(SignerError::BroadcastFailed { detail: error }),
            }
        })
    }
}

pub async fn serve_unix_socket(
    socket_path: impl AsRef<Path>,
    signer: Arc<DevnetSigner>,
    rpc: Arc<dyn SolanaRpc>,
) -> std::io::Result<()> {
    let path = socket_path.as_ref();
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    println!(
        "signer_daemon listening on unix://{} for pubkey {}",
        path.display(),
        signer.pubkey_base58()
    );

    loop {
        let (stream, _) = listener.accept().await?;
        let signer = signer.clone();
        let rpc = rpc.clone();
        tokio::spawn(async move {
            let (reader, mut writer) = stream.into_split();
            let mut buf_reader = BufReader::new(reader);
            let mut line = String::new();
            let resp = match buf_reader.read_line(&mut line).await {
                Ok(0) => return,
                Ok(_) => match serde_json::from_str::<SignRequest>(line.trim()) {
                    Ok(req) => match signer
                        .sign_and_send(rpc.as_ref(), &req.receipt, &req.approval)
                        .await
                    {
                        Ok(res) => SignResponse::Ok {
                            signature: res.signature,
                            explorer_url: res.explorer_url,
                        },
                        Err(err) => SignResponse::Err {
                            error: err.to_string(),
                        },
                    },
                    Err(err) => SignResponse::Err {
                        error: format!("pedido JSON invalido: {err}"),
                    },
                },
                Err(err) => SignResponse::Err {
                    error: format!("erro de leitura no socket: {err}"),
                },
            };

            if let Ok(mut out) = serde_json::to_string(&resp) {
                out.push('\n');
                let _ = writer.write_all(out.as_bytes()).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::{APPROVAL_TTL_SECONDS, ReceiptDraft, current_unix_timestamp};
    use crate::simulate::test_support::MockRpcClient;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use ed25519_dalek::SigningKey;

    #[tokio::test]
    async fn unix_socket_ipc_signs_valid_and_refuses_tampered() {
        let secret = [11u8; 32];
        let sk = SigningKey::from_bytes(&secret);
        let mut kp = [0u8; 64];
        kp[0..32].copy_from_slice(&secret);
        kp[32..64].copy_from_slice(&sk.verifying_key().to_bytes());
        let signer = Arc::new(DevnetSigner::from_keypair_bytes(&kp).unwrap());
        let rpc = Arc::new(MockRpcClient::default());

        let sock_path = std::env::temp_dir().join(format!("sif-ipc-test-{}.sock", std::process::id()));
        let server_path = sock_path.clone();
        let server_signer = signer.clone();
        let server_rpc = rpc.clone();
        let handle = tokio::spawn(async move {
            let _ = serve_unix_socket(&server_path, server_signer, server_rpc).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let client = UnixSocketSignerClient::new(&sock_path);

        let now = current_unix_timestamp();
        let receipt = Receipt::from_draft(ReceiptDraft {
            network: "devnet".to_string(),
            from: signer.pubkey_base58().to_string(),
            to: "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3".to_string(),
            amount_lamports: 1_000_000,
            estimated_fee_lamports: 5_000,
            balance_before_lamports: 1_000_000_000,
            balance_after_lamports: 998_995_000,
            recent_blockhash: "11111111111111111111111111111111".to_string(),
            unsigned_message_base64: BASE64.encode(b"mock-msg"),
            created_at_unix: now,
        });
        let approval = ApprovalRecord {
            approved_receipt_id: receipt.receipt_id.clone(),
            approved_by: "vinicius".to_string(),
            approved_at_unix: now,
            expires_at_unix: now + APPROVAL_TTL_SECONDS,
        };

        let ok = client.sign_and_send(rpc.as_ref(), &receipt, &approval).await.expect("ipc sign should succeed");
        assert!(ok.explorer_url.ends_with("?cluster=devnet"));

        let mut tampered = receipt.clone();
        tampered.to = "Attacker111111111111111111111111111111111111".to_string();
        assert!(client.sign_and_send(rpc.as_ref(), &tampered, &approval).await.is_err());

        handle.abort();
        let _ = fs::remove_file(&sock_path);
    }
}
