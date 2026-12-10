//! Intencao estruturada enviada pela IA (sem acesso a chave).

use serde::{Deserialize, Serialize};

pub const SYSTEM_PROGRAM_ID: &str = "11111111111111111111111111111111";

fn default_network() -> String {
    "devnet".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentKind {
    TransferSol,
}

impl IntentKind {
    pub fn program_id(&self) -> &'static str {
        match self {
            IntentKind::TransferSol => SYSTEM_PROGRAM_ID,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub kind: IntentKind,
    pub amount_sol: f64,
    pub recipient: String,
    #[serde(default = "default_network")]
    pub network: String,
}

impl Intent {
    pub fn validate(&self) -> Result<(), String> {
        if !self.amount_sol.is_finite() || self.amount_sol <= 0.0 {
            return Err("amount_sol deve ser um numero finito maior que zero".to_string());
        }
        let trimmed = self.recipient.trim();
        if trimmed.is_empty()
            || trimmed.len() != self.recipient.len()
            || trimmed.contains(char::is_whitespace)
        {
            return Err("recipient deve ser um endereco Solana valido sem espacos".to_string());
        }
        if self.network.trim().is_empty() {
            return Err("network nao pode ser vazio".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_sol_maps_to_system_program() {
        assert_eq!(IntentKind::TransferSol.program_id(), SYSTEM_PROGRAM_ID);
    }
}
