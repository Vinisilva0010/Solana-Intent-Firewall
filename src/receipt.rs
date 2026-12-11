//! Geracao do recibo legivel, hash SHA-256 unico e controle de aprovacao humana.

use crate::policy::LAMPORTS_PER_SOL;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const RECEIPT_TTL_SECONDS: u64 = 60;
pub const APPROVAL_TTL_SECONDS: u64 = 60;

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn generate_nonce() -> String {
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_nanos();
    format!("{nanos}-{seq}")
}

pub fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_secs()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub receipt_id: String,
    pub nonce: String,
    pub network: String,
    pub from: String,
    pub to: String,
    pub amount_lamports: u64,
    pub amount_sol: f64,
    pub estimated_fee_lamports: u64,
    pub estimated_fee_sol: f64,
    pub balance_before_lamports: u64,
    pub balance_before_sol: f64,
    pub balance_after_lamports: u64,
    pub balance_after_sol: f64,
    pub recent_blockhash: String,
    pub unsigned_message_base64: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub summary: String,
}

pub struct ReceiptDraft {
    pub network: String,
    pub from: String,
    pub to: String,
    pub amount_lamports: u64,
    pub estimated_fee_lamports: u64,
    pub balance_before_lamports: u64,
    pub balance_after_lamports: u64,
    pub recent_blockhash: String,
    pub unsigned_message_base64: String,
    pub created_at_unix: u64,
}

impl Receipt {
    pub fn from_draft(draft: ReceiptDraft) -> Self {
        let amount_sol = lamports_to_sol(draft.amount_lamports);
        let estimated_fee_sol = lamports_to_sol(draft.estimated_fee_lamports);
        let balance_before_sol = lamports_to_sol(draft.balance_before_lamports);
        let balance_after_sol = lamports_to_sol(draft.balance_after_lamports);
        let expires_at_unix = draft.created_at_unix.saturating_add(RECEIPT_TTL_SECONDS);

        let summary = format!(
            "Transferir {:.6} SOL para {} na {} | Taxa estimada: {:.6} SOL | Saldo apos: {:.6} SOL",
            amount_sol, draft.to, draft.network, estimated_fee_sol, balance_after_sol
        );

        let mut receipt = Self {
            receipt_id: String::new(),
            nonce: generate_nonce(),
            network: draft.network,
            from: draft.from,
            to: draft.to,
            amount_lamports: draft.amount_lamports,
            amount_sol,
            estimated_fee_lamports: draft.estimated_fee_lamports,
            estimated_fee_sol,
            balance_before_lamports: draft.balance_before_lamports,
            balance_before_sol,
            balance_after_lamports: draft.balance_after_lamports,
            balance_after_sol,
            recent_blockhash: draft.recent_blockhash,
            unsigned_message_base64: draft.unsigned_message_base64,
            created_at_unix: draft.created_at_unix,
            expires_at_unix,
            summary,
        };
        receipt.receipt_id = receipt.compute_hash();
        receipt
    }

    pub fn compute_hash(&self) -> String {
        let canonical = format!(
            "v2|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.nonce,
            self.network,
            self.from,
            self.to,
            self.amount_lamports,
            self.estimated_fee_lamports,
            self.balance_before_lamports,
            self.balance_after_lamports,
            self.recent_blockhash,
            self.unsigned_message_base64,
            self.created_at_unix,
            self.expires_at_unix,
        );
        let digest = Sha256::digest(canonical.as_bytes());
        hex::encode(digest)
    }

    pub fn verify_integrity(&self) -> bool {
        !self.receipt_id.is_empty() && self.receipt_id == self.compute_hash()
    }
}

pub fn lamports_to_sol(lamports: u64) -> f64 {
    lamports as f64 / LAMPORTS_PER_SOL as f64
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub approved_receipt_id: String,
    pub approved_by: String,
    pub approved_at_unix: u64,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalLogEntry {
    pub receipt_id: String,
    pub action: String,
    pub actor: String,
    pub timestamp_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptStatus {
    Pending,
    Approved(ApprovalRecord),
    Executed {
        tx_signature: String,
        executed_at_unix: u64,
    },
}

#[derive(Debug, Clone)]
pub struct StoredReceipt {
    pub receipt: Receipt,
    pub status: ReceiptStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalError {
    InvalidApprover,
    NotFound { receipt_id: String },
    Expired { expires_at_unix: u64, now_unix: u64 },
    AlreadyUsed { receipt_id: String },
    NotApproved { receipt_id: String },
    TamperedReceipt { expected_id: String, actual_hash: String },
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidApprover => write!(f, "nome do aprovador nao pode ser vazio"),
            Self::NotFound { receipt_id } => write!(f, "recibo '{receipt_id}' nao encontrado"),
            Self::Expired {
                expires_at_unix,
                now_unix,
            } => write!(
                f,
                "recibo ou aprovacao expirada (expirou em {expires_at_unix}, agora {now_unix})"
            ),
            Self::AlreadyUsed { receipt_id } => {
                write!(f, "recibo '{receipt_id}' ja foi aprovado ou executado e nao pode ser reutilizado")
            }
            Self::NotApproved { receipt_id } => {
                write!(f, "recibo '{receipt_id}' ainda nao possui aprovacao humana")
            }
            Self::TamperedReceipt {
                expected_id,
                actual_hash,
            } => write!(
                f,
                "recibo alterado apos a geracao/aprovacao: esperado '{expected_id}', calculado '{actual_hash}'"
            ),
        }
    }
}

#[derive(Default)]
pub struct ReceiptStore {
    records: HashMap<String, StoredReceipt>,
    audit_log: Vec<ApprovalLogEntry>,
}

impl ReceiptStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_pending(&mut self, receipt: Receipt) -> Result<(), ApprovalError> {
        let computed = receipt.compute_hash();
        if !receipt.verify_integrity() {
            return Err(ApprovalError::TamperedReceipt {
                expected_id: receipt.receipt_id,
                actual_hash: computed,
            });
        }
        self.records.insert(
            receipt.receipt_id.clone(),
            StoredReceipt {
                receipt,
                status: ReceiptStatus::Pending,
            },
        );
        Ok(())
    }

    pub fn audit_log(&self) -> &[ApprovalLogEntry] {
        &self.audit_log
    }

    pub fn get(&self, receipt_id: &str) -> Option<&StoredReceipt> {
        self.records.get(receipt_id)
    }

    pub fn approve(
        &mut self,
        receipt_id: &str,
        approved_by: &str,
    ) -> Result<(ApprovalRecord, Receipt), ApprovalError> {
        self.approve_at(receipt_id, approved_by, current_unix_timestamp())
    }

    pub fn approve_at(
        &mut self,
        receipt_id: &str,
        approved_by: &str,
        now_unix: u64,
    ) -> Result<(ApprovalRecord, Receipt), ApprovalError> {
        let actor = approved_by.trim();
        if actor.is_empty() {
            return Err(ApprovalError::InvalidApprover);
        }

        let stored = self
            .records
            .get_mut(receipt_id)
            .ok_or_else(|| ApprovalError::NotFound {
                receipt_id: receipt_id.to_string(),
            })?;

        let computed = stored.receipt.compute_hash();
        if !stored.receipt.verify_integrity() || stored.receipt.receipt_id != receipt_id {
            return Err(ApprovalError::TamperedReceipt {
                expected_id: receipt_id.to_string(),
                actual_hash: computed,
            });
        }

        match &stored.status {
            ReceiptStatus::Pending => {}
            ReceiptStatus::Approved(_) | ReceiptStatus::Executed { .. } => {
                return Err(ApprovalError::AlreadyUsed {
                    receipt_id: receipt_id.to_string(),
                });
            }
        }

        if now_unix > stored.receipt.expires_at_unix {
            return Err(ApprovalError::Expired {
                expires_at_unix: stored.receipt.expires_at_unix,
                now_unix,
            });
        }

        let approval = ApprovalRecord {
            approved_receipt_id: stored.receipt.receipt_id.clone(),
            approved_by: actor.to_string(),
            approved_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(APPROVAL_TTL_SECONDS),
        };

        stored.status = ReceiptStatus::Approved(approval.clone());
        let receipt_clone = stored.receipt.clone();

        self.audit_log.push(ApprovalLogEntry {
            receipt_id: receipt_clone.receipt_id.clone(),
            action: "approved".to_string(),
            actor: actor.to_string(),
            timestamp_unix: now_unix,
        });

        println!(
            "[audit] action=approved receipt_id={} actor={} at={}",
            receipt_clone.receipt_id, actor, now_unix
        );

        Ok((approval, receipt_clone))
    }

    pub fn verify_for_execution_at(
        &self,
        candidate_receipt: &Receipt,
        approval: &ApprovalRecord,
        now_unix: u64,
    ) -> Result<(), ApprovalError> {
        let computed = candidate_receipt.compute_hash();
        if !candidate_receipt.verify_integrity() || computed != approval.approved_receipt_id {
            return Err(ApprovalError::TamperedReceipt {
                expected_id: approval.approved_receipt_id.clone(),
                actual_hash: computed,
            });
        }

        if now_unix > approval.expires_at_unix {
            return Err(ApprovalError::Expired {
                expires_at_unix: approval.expires_at_unix,
                now_unix,
            });
        }

        let stored = self
            .records
            .get(&approval.approved_receipt_id)
            .ok_or_else(|| ApprovalError::NotFound {
                receipt_id: approval.approved_receipt_id.clone(),
            })?;

        if stored.receipt.compute_hash() != computed {
            return Err(ApprovalError::TamperedReceipt {
                expected_id: stored.receipt.receipt_id.clone(),
                actual_hash: computed,
            });
        }

        match &stored.status {
            ReceiptStatus::Approved(stored_approval) => {
                if stored_approval != approval {
                    return Err(ApprovalError::TamperedReceipt {
                        expected_id: stored_approval.approved_receipt_id.clone(),
                        actual_hash: computed,
                    });
                }
                Ok(())
            }
            ReceiptStatus::Pending => Err(ApprovalError::NotApproved {
                receipt_id: approval.approved_receipt_id.clone(),
            }),
            ReceiptStatus::Executed { .. } => Err(ApprovalError::AlreadyUsed {
                receipt_id: approval.approved_receipt_id.clone(),
            }),
        }
    }

    pub fn mark_executed_at(
        &mut self,
        receipt_id: &str,
        tx_signature: String,
        actor: &str,
        now_unix: u64,
    ) -> Result<(), ApprovalError> {
        let stored = self
            .records
            .get_mut(receipt_id)
            .ok_or_else(|| ApprovalError::NotFound {
                receipt_id: receipt_id.to_string(),
            })?;

        match &stored.status {
            ReceiptStatus::Approved(_) => {
                stored.status = ReceiptStatus::Executed {
                    tx_signature,
                    executed_at_unix: now_unix,
                };
                self.audit_log.push(ApprovalLogEntry {
                    receipt_id: receipt_id.to_string(),
                    action: "executed".to_string(),
                    actor: actor.to_string(),
                    timestamp_unix: now_unix,
                });
                Ok(())
            }
            ReceiptStatus::Pending => Err(ApprovalError::NotApproved {
                receipt_id: receipt_id.to_string(),
            }),
            ReceiptStatus::Executed { .. } => Err(ApprovalError::AlreadyUsed {
                receipt_id: receipt_id.to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_receipt_at(created_at_unix: u64) -> Receipt {
        Receipt::from_draft(ReceiptDraft {
            network: "devnet".to_string(),
            from: "BG4z7PWwVFuHb46DdvDW1raihiYJYQpoC3RixRGTB3FY".to_string(),
            to: "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3".to_string(),
            amount_lamports: 5_000_000,
            estimated_fee_lamports: 5_000,
            balance_before_lamports: 1_000_000_000,
            balance_after_lamports: 994_995_000,
            recent_blockhash: "11111111111111111111111111111111".to_string(),
            unsigned_message_base64: "AAAA".to_string(),
            created_at_unix,
        })
    }

    #[test]
    fn receipt_integrity_holds_when_unmodified() {
        let receipt = sample_receipt_at(1_700_000_000);
        assert_eq!(receipt.receipt_id.len(), 64);
        assert!(receipt.verify_integrity());
    }

    #[test]
    fn receipt_integrity_fails_if_recipient_amount_or_fee_changes() {
        let mut tampered_recipient = sample_receipt_at(1_700_000_000);
        tampered_recipient.to = "11111111111111111111111111111112".to_string();
        assert!(!tampered_recipient.verify_integrity());

        let mut tampered_amount = sample_receipt_at(1_700_000_000);
        tampered_amount.amount_lamports = 9_000_000;
        assert!(!tampered_amount.verify_integrity());

        let mut tampered_fee = sample_receipt_at(1_700_000_000);
        tampered_fee.estimated_fee_lamports = 10_000;
        assert!(!tampered_fee.verify_integrity());
    }

    #[test]
    fn approves_valid_receipt_and_records_audit_log() {
        let t0 = 1_700_000_000;
        let receipt = sample_receipt_at(t0);
        let mut store = ReceiptStore::new();
        store.insert_pending(receipt.clone()).unwrap();

        let (approval, approved_receipt) = store
            .approve_at(&receipt.receipt_id, "vinicius", t0 + 30)
            .expect("valid receipt should be approved");

        assert_eq!(approval.approved_receipt_id, receipt.receipt_id);
        assert_eq!(approval.approved_by, "vinicius");
        assert_eq!(approval.approved_at_unix, t0 + 30);
        assert_eq!(approval.expires_at_unix, t0 + 30 + APPROVAL_TTL_SECONDS);
        assert_eq!(store.audit_log().len(), 1);
        assert_eq!(store.audit_log()[0].actor, "vinicius");
        assert!(
            store
                .verify_for_execution_at(&approved_receipt, &approval, t0 + 60)
                .is_ok()
        );
    }

    #[test]
    fn rejects_expired_receipt_and_expired_approval() {
        let t0 = 1_700_000_000;
        let receipt = sample_receipt_at(t0);
        let mut store = ReceiptStore::new();
        store.insert_pending(receipt.clone()).unwrap();

        let err = store
            .approve_at(&receipt.receipt_id, "vinicius", t0 + RECEIPT_TTL_SECONDS + 1)
            .expect_err("expired receipt must not be approved");
        assert!(matches!(err, ApprovalError::Expired { .. }));

        let (approval, approved_receipt) = store
            .approve_at(&receipt.receipt_id, "vinicius", t0 + 10)
            .expect("receipt within ttl should be approved");

        let exec_err = store
            .verify_for_execution_at(
                &approved_receipt,
                &approval,
                approval.expires_at_unix + 1,
            )
            .expect_err("expired approval must fail execution check");
        assert!(matches!(exec_err, ApprovalError::Expired { .. }));
    }

    #[test]
    fn rejects_recipient_swap_after_approval() {
        let t0 = 1_700_000_000;
        let receipt = sample_receipt_at(t0);
        let mut store = ReceiptStore::new();
        store.insert_pending(receipt.clone()).unwrap();

        let (approval, mut tampered) = store
            .approve_at(&receipt.receipt_id, "vinicius", t0 + 10)
            .expect("initial approval should succeed");

        tampered.to = "AttackerAddress11111111111111111111111111111".to_string();

        let err = store
            .verify_for_execution_at(&tampered, &approval, t0 + 20)
            .expect_err("swapping recipient after approval must be refused");
        assert!(matches!(err, ApprovalError::TamperedReceipt { .. }));
    }

    #[test]
    fn rejects_reusing_already_approved_or_executed_receipt() {
        let t0 = 1_700_000_000;
        let receipt = sample_receipt_at(t0);
        let mut store = ReceiptStore::new();
        store.insert_pending(receipt.clone()).unwrap();

        let (approval, approved_receipt) = store
            .approve_at(&receipt.receipt_id, "vinicius", t0 + 10)
            .expect("first approval should succeed");

        let second_approval = store
            .approve_at(&receipt.receipt_id, "vinicius", t0 + 15)
            .expect_err("second approval of same receipt must fail");
        assert!(matches!(second_approval, ApprovalError::AlreadyUsed { .. }));

        store
            .mark_executed_at(&receipt.receipt_id, "sig123".to_string(), "vinicius", t0 + 20)
            .expect("first execution should succeed");

        let reuse_exec = store
            .verify_for_execution_at(&approved_receipt, &approval, t0 + 25)
            .expect_err("executing same receipt twice must fail");
        assert!(matches!(reuse_exec, ApprovalError::AlreadyUsed { .. }));
    }

    #[test]
    fn identical_receipts_same_second_have_distinct_ids() {
        let t0 = 1_700_000_000;
        let r1 = sample_receipt_at(t0);
        let r2 = sample_receipt_at(t0);
        assert_ne!(r1.nonce, r2.nonce);
        assert_ne!(r1.receipt_id, r2.receipt_id);
        let mut store = ReceiptStore::new();
        store.insert_pending(r1.clone()).unwrap();
        store.insert_pending(r2.clone()).unwrap();
        assert!(store.get(&r1.receipt_id).is_some());
        assert!(store.get(&r2.receipt_id).is_some());
        assert_eq!(RECEIPT_TTL_SECONDS, 60);
        assert_eq!(APPROVAL_TTL_SECONDS, 60);
    }
}
