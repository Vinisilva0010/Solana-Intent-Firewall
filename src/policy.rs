//! Motor de regras fixas (limites, destinatarios permitidos, programas e rede devnet).

use crate::intent::Intent;
use serde::Deserialize;
use std::fmt;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
const MAX_SAFE_SOL: f64 = 1_000_000_000.0;
const REQUIRED_NETWORK: &str = "devnet";

pub fn sol_to_lamports(amount_sol: f64) -> Result<u64, String> {
    if !amount_sol.is_finite() {
        return Err("valor em SOL invalido (nao finito)".to_string());
    }
    if amount_sol <= 0.0 {
        return Err("valor em SOL deve ser maior que zero".to_string());
    }
    if amount_sol > MAX_SAFE_SOL {
        return Err("valor em SOL excede o limite numerico seguro".to_string());
    }
    let lamports = (amount_sol * LAMPORTS_PER_SOL as f64).round() as u64;
    if lamports == 0 {
        return Err("valor em SOL menor que 1 lamport".to_string());
    }
    Ok(lamports)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyConfig {
    network: String,
    max_tx_sol: f64,
    max_daily_sol: f64,
    allowed_programs: Vec<String>,
    allowed_recipients: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PolicyConfig {
    pub network: String,
    pub max_tx_lamports: u64,
    pub max_daily_lamports: u64,
    pub allowed_programs: Vec<String>,
    pub allowed_recipients: Vec<String>,
}

impl PolicyConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let content = fs::read_to_string(path.as_ref())
            .map_err(|err| format!("falha ao ler arquivo de configuracao: {err}"))?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(toml_str: &str) -> Result<Self, String> {
        let raw: RawPolicyConfig = toml::from_str(toml_str)
            .map_err(|err| format!("falha ao interpretar policy.toml: {err}"))?;

        let max_tx_lamports = sol_to_lamports(raw.max_tx_sol)
            .map_err(|err| format!("max_tx_sol invalido: {err}"))?;
        let max_daily_lamports = sol_to_lamports(raw.max_daily_sol)
            .map_err(|err| format!("max_daily_sol invalido: {err}"))?;

        if max_tx_lamports > max_daily_lamports {
            return Err("max_tx_sol nao pode ser maior que max_daily_sol".to_string());
        }

        Ok(Self {
            network: raw.network,
            max_tx_lamports,
            max_daily_lamports,
            allowed_programs: raw.allowed_programs,
            allowed_recipients: raw.allowed_recipients,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyBlockReason {
    NetworkNotAllowed {
        network: String,
    },
    InvalidAmount {
        detail: String,
    },
    ProgramNotAllowed {
        program_id: String,
    },
    RecipientNotAllowed {
        recipient: String,
    },
    ExceedsTxLimit {
        requested_lamports: u64,
        max_tx_lamports: u64,
    },
    ExceedsDailyLimit {
        spent_lamports: u64,
        requested_lamports: u64,
        max_daily_lamports: u64,
    },
}

impl fmt::Display for PolicyBlockReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkNotAllowed { network } => {
                write!(f, "rede '{network}' bloqueada: apenas '{REQUIRED_NETWORK}' e permitida")
            }
            Self::InvalidAmount { detail } => write!(f, "valor invalido: {detail}"),
            Self::ProgramNotAllowed { program_id } => {
                write!(f, "programa '{program_id}' nao esta na lista permitida")
            }
            Self::RecipientNotAllowed { recipient } => {
                write!(f, "destinatario '{recipient}' nao esta na lista permitida")
            }
            Self::ExceedsTxLimit {
                requested_lamports,
                max_tx_lamports,
            } => write!(
                f,
                "valor solicitado ({requested_lamports} lamports) excede o limite por transacao ({max_tx_lamports} lamports)"
            ),
            Self::ExceedsDailyLimit {
                spent_lamports,
                requested_lamports,
                max_daily_lamports,
            } => write!(
                f,
                "soma diaria excede o limite: ja gasto {spent_lamports} + solicitado {requested_lamports} > limite {max_daily_lamports} lamports"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Approved { amount_lamports: u64 },
    Blocked { reason: PolicyBlockReason },
}

pub struct PolicyEngine {
    config: PolicyConfig,
    tracked_utc_day: u64,
    daily_spent_lamports: u64,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig) -> Self {
        Self {
            config,
            tracked_utc_day: current_utc_day(),
            daily_spent_lamports: 0,
        }
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    pub fn daily_spent_lamports(&self) -> u64 {
        self.effective_daily_spent()
    }

    fn effective_daily_spent(&self) -> u64 {
        if current_utc_day() != self.tracked_utc_day {
            0
        } else {
            self.daily_spent_lamports
        }
    }

    pub fn check_daily_capacity(&self, amount_lamports: u64) -> Result<(), PolicyBlockReason> {
        let spent = self.effective_daily_spent();
        match spent.checked_add(amount_lamports) {
            Some(total) if total <= self.config.max_daily_lamports => Ok(()),
            _ => Err(PolicyBlockReason::ExceedsDailyLimit {
                spent_lamports: spent,
                requested_lamports: amount_lamports,
                max_daily_lamports: self.config.max_daily_lamports,
            }),
        }
    }

    fn reset_if_new_day(&mut self) {
        let today = current_utc_day();
        if today != self.tracked_utc_day {
            self.tracked_utc_day = today;
            self.daily_spent_lamports = 0;
        }
    }

    pub fn evaluate(&self, intent: &Intent) -> PolicyDecision {
        if self.config.network != REQUIRED_NETWORK {
            return PolicyDecision::Blocked {
                reason: PolicyBlockReason::NetworkNotAllowed {
                    network: self.config.network.clone(),
                },
            };
        }

        if intent.network != REQUIRED_NETWORK {
            return PolicyDecision::Blocked {
                reason: PolicyBlockReason::NetworkNotAllowed {
                    network: intent.network.clone(),
                },
            };
        }

        let amount_lamports = match sol_to_lamports(intent.amount_sol) {
            Ok(lamports) => lamports,
            Err(detail) => {
                return PolicyDecision::Blocked {
                    reason: PolicyBlockReason::InvalidAmount { detail },
                };
            }
        };

        let program_id = intent.kind.program_id();
        if !self.config.allowed_programs.iter().any(|p| p == program_id) {
            return PolicyDecision::Blocked {
                reason: PolicyBlockReason::ProgramNotAllowed {
                    program_id: program_id.to_string(),
                },
            };
        }

        if !self
            .config
            .allowed_recipients
            .iter()
            .any(|r| r == &intent.recipient)
        {
            return PolicyDecision::Blocked {
                reason: PolicyBlockReason::RecipientNotAllowed {
                    recipient: intent.recipient.clone(),
                },
            };
        }

        if amount_lamports > self.config.max_tx_lamports {
            return PolicyDecision::Blocked {
                reason: PolicyBlockReason::ExceedsTxLimit {
                    requested_lamports: amount_lamports,
                    max_tx_lamports: self.config.max_tx_lamports,
                },
            };
        }

        match self.check_daily_capacity(amount_lamports) {
            Ok(()) => PolicyDecision::Approved { amount_lamports },
            Err(reason) => PolicyDecision::Blocked { reason },
        }
    }

    pub fn record_spend(&mut self, amount_lamports: u64) -> Result<(), PolicyBlockReason> {
        self.reset_if_new_day();
        match self.daily_spent_lamports.checked_add(amount_lamports) {
            Some(total) if total <= self.config.max_daily_lamports => {
                self.daily_spent_lamports = total;
                Ok(())
            }
            _ => Err(PolicyBlockReason::ExceedsDailyLimit {
                spent_lamports: self.daily_spent_lamports,
                requested_lamports: amount_lamports,
                max_daily_lamports: self.config.max_daily_lamports,
            }),
        }
    }

    pub fn evaluate_and_record(&mut self, intent: &Intent) -> PolicyDecision {
        self.reset_if_new_day();
        let decision = self.evaluate(intent);
        if let PolicyDecision::Approved { amount_lamports } = decision {
            self.daily_spent_lamports = self
                .daily_spent_lamports
                .checked_add(amount_lamports)
                .expect("daily total already verified against max_daily_lamports");
        }
        decision
    }
}

fn current_utc_day() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_secs()
        / 86_400
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent::{Intent, IntentKind, SYSTEM_PROGRAM_ID};

    const ALLOWED_RECIPIENT: &str = "7aSDp11gPbCCew7yMSQKuBLr6pcKfgwRPtp2QgAE89f3";

    fn default_engine() -> PolicyEngine {
        let config = PolicyConfig {
            network: "devnet".to_string(),
            max_tx_lamports: 10_000_000,
            max_daily_lamports: 50_000_000,
            allowed_programs: vec![SYSTEM_PROGRAM_ID.to_string()],
            allowed_recipients: vec![ALLOWED_RECIPIENT.to_string()],
        };
        PolicyEngine::new(config)
    }

    fn sample_intent(amount_sol: f64, recipient: &str, network: &str) -> Intent {
        Intent {
            kind: IntentKind::TransferSol,
            amount_sol,
            recipient: recipient.to_string(),
            network: network.to_string(),
        }
    }

    #[test]
    fn approves_amount_at_exact_tx_limit() {
        let mut engine = default_engine();
        let intent = sample_intent(0.01, ALLOWED_RECIPIENT, "devnet");

        assert_eq!(
            engine.evaluate_and_record(&intent),
            PolicyDecision::Approved {
                amount_lamports: 10_000_000
            }
        );
    }

    #[test]
    fn blocks_amount_above_tx_limit() {
        let mut engine = default_engine();
        let intent = sample_intent(0.0101, ALLOWED_RECIPIENT, "devnet");

        assert_eq!(
            engine.evaluate_and_record(&intent),
            PolicyDecision::Blocked {
                reason: PolicyBlockReason::ExceedsTxLimit {
                    requested_lamports: 10_100_000,
                    max_tx_lamports: 10_000_000,
                }
            }
        );
    }

    #[test]
    fn blocks_zero_negative_and_non_finite_amounts() {
        let mut engine = default_engine();
        for bad_amount in [0.0, -0.005, f64::NAN, f64::INFINITY] {
            let intent = sample_intent(bad_amount, ALLOWED_RECIPIENT, "devnet");
            assert!(matches!(
                engine.evaluate_and_record(&intent),
                PolicyDecision::Blocked {
                    reason: PolicyBlockReason::InvalidAmount { .. }
                }
            ));
        }
    }

    #[test]
    fn blocks_recipient_not_in_allowlist() {
        let mut engine = default_engine();
        let unknown = "11111111111111111111111111111112";
        let intent = sample_intent(0.005, unknown, "devnet");

        assert_eq!(
            engine.evaluate_and_record(&intent),
            PolicyDecision::Blocked {
                reason: PolicyBlockReason::RecipientNotAllowed {
                    recipient: unknown.to_string(),
                }
            }
        );
    }

    #[test]
    fn blocks_when_daily_limit_is_exceeded_by_sum() {
        let mut engine = default_engine();
        let intent = sample_intent(0.01, ALLOWED_RECIPIENT, "devnet");

        for _ in 0..5 {
            assert_eq!(
                engine.evaluate_and_record(&intent),
                PolicyDecision::Approved {
                    amount_lamports: 10_000_000
                }
            );
        }
        assert_eq!(engine.daily_spent_lamports(), 50_000_000);

        let sixth = sample_intent(0.001, ALLOWED_RECIPIENT, "devnet");
        assert_eq!(
            engine.evaluate_and_record(&sixth),
            PolicyDecision::Blocked {
                reason: PolicyBlockReason::ExceedsDailyLimit {
                    spent_lamports: 50_000_000,
                    requested_lamports: 1_000_000,
                    max_daily_lamports: 50_000_000,
                }
            }
        );
    }

    #[test]
    fn blocks_non_devnet_network() {
        let mut engine = default_engine();
        for bad_network in ["mainnet", "mainnet-beta", "testnet"] {
            let intent = sample_intent(0.005, ALLOWED_RECIPIENT, bad_network);
            assert_eq!(
                engine.evaluate_and_record(&intent),
                PolicyDecision::Blocked {
                    reason: PolicyBlockReason::NetworkNotAllowed {
                        network: bad_network.to_string(),
                    }
                }
            );
        }
    }

    #[test]
    fn blocks_when_program_not_in_allowlist() {
        let mut engine = PolicyEngine::new(PolicyConfig {
            network: "devnet".to_string(),
            max_tx_lamports: 10_000_000,
            max_daily_lamports: 50_000_000,
            allowed_programs: vec![],
            allowed_recipients: vec![ALLOWED_RECIPIENT.to_string()],
        });
        let intent = sample_intent(0.005, ALLOWED_RECIPIENT, "devnet");

        assert_eq!(
            engine.evaluate_and_record(&intent),
            PolicyDecision::Blocked {
                reason: PolicyBlockReason::ProgramNotAllowed {
                    program_id: SYSTEM_PROGRAM_ID.to_string(),
                }
            }
        );
    }

    #[test]
    fn loads_policy_from_config_file() {
        let config = PolicyConfig::from_file("config/policy.toml")
            .expect("config/policy.toml should load cleanly");
        assert_eq!(config.network, "devnet");
        assert_eq!(config.max_tx_lamports, 10_000_000);
        assert_eq!(config.max_daily_lamports, 50_000_000);
        assert!(
            config
                .allowed_recipients
                .iter()
                .any(|r| r == ALLOWED_RECIPIENT)
        );
    }

    #[test]
    fn evaluate_resets_daily_spend_on_new_utc_day() {
        let mut engine = default_engine();
        let intent = sample_intent(0.01, ALLOWED_RECIPIENT, "devnet");
        for _ in 0..5 {
            assert!(matches!(engine.evaluate_and_record(&intent), PolicyDecision::Approved { .. }));
        }
        assert!(matches!(engine.evaluate(&intent), PolicyDecision::Blocked { .. }));
        engine.tracked_utc_day = current_utc_day().saturating_sub(1);
        assert_eq!(engine.daily_spent_lamports(), 0);
        assert_eq!(engine.evaluate(&intent), PolicyDecision::Approved { amount_lamports: 10_000_000 });
    }
}
