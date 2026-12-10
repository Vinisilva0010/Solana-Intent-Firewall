//! Intencao estruturada enviada pela IA (sem acesso a chave).

use serde::{Deserialize, Serialize};

pub const SYSTEM_PROGRAM_ID: &str = "11111111111111111111111111111111";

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
    pub network: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_sol_maps_to_system_program() {
        assert_eq!(IntentKind::TransferSol.program_id(), SYSTEM_PROGRAM_ID);
    }
}
