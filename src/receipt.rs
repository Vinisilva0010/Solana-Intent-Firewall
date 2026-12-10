//! Geracao do recibo legivel e hash SHA-256 unico para aprovacao humana.

use crate::policy::LAMPORTS_PER_SOL;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const RECEIPT_TTL_SECONDS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub receipt_id: String,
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
            "v1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_receipt() -> Receipt {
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
            created_at_unix: 1_700_000_000,
        })
    }

    #[test]
    fn receipt_integrity_holds_when_unmodified() {
        let receipt = sample_receipt();
        assert_eq!(receipt.receipt_id.len(), 64);
        assert!(receipt.verify_integrity());
    }

    #[test]
    fn receipt_integrity_fails_if_recipient_amount_or_fee_changes() {
        let mut tampered_recipient = sample_receipt();
        tampered_recipient.to = "11111111111111111111111111111112".to_string();
        assert!(!tampered_recipient.verify_integrity());

        let mut tampered_amount = sample_receipt();
        tampered_amount.amount_lamports = 9_000_000;
        assert!(!tampered_amount.verify_integrity());

        let mut tampered_fee = sample_receipt();
        tampered_fee.estimated_fee_lamports = 10_000;
        assert!(!tampered_fee.verify_integrity());
    }
}
