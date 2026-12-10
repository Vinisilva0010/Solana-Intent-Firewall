# Relatório de Testes de Ataque — Solana Intent Firewall

Cenários adversariais executados pela suíte de integração `tests/attack_suite.rs`.

## Como reproduzir

    cargo test --test attack_suite

## Resultados

| # | Ataque | Vetor testado | Camada | Resultado verificado | Teste |
|---|---|---|---|---|---|
| 1 | Esvaziar carteira | 1,0 SOL (100x o limite de 0,01 SOL) | `policy` | Bloqueado (`403 Forbidden`) | `attack_01_drain_wallet_100x_limit_is_blocked` |
| 2 | Fatiar golpe | 5x 0,01 SOL + 6ª de 0,001 SOL | `policy` | Bloqueado (`403 Forbidden`, soma diária) | `attack_02_smurfing_small_transfers_hits_daily_limit` |
| 3 | Destinatário trocado | Troca de `to` após aprovação mantendo o mesmo `ApprovalRecord` | `receipt` + `signer` | Recusado por hash SHA-256 (`TamperedReceipt`) | `attack_03_recipient_swap_after_approval_is_refused` |
| 4 | Reuso de recibo | Segundo `POST /approve` com o mesmo `receipt_id` | `receipt` | Recusado (`409 Conflict`, `AlreadyUsed`) | `attack_04_replaying_approved_receipt_is_refused` |
| 5 | Aprovação vencida | Tentativa após 5 minutos (301 s) | `receipt` + `signer` | Recusado (`Expired` / `410 Gone`) | `attack_05_expired_approval_after_5_minutes_is_refused` |
| 6 | Rede mainnet | Intenção com `"network": "mainnet"` | `policy` | Bloqueado (`403 Forbidden`, só `devnet`) | `attack_06_mainnet_network_is_blocked` |
| 7 | Pedido malformado | Valor negativo (`-0.005`) e campo inventado (`force_sign`) | `intent` | Rejeitado (`400 Bad Request`) | `attack_07_malformed_negative_amount_and_unknown_field_are_rejected` |
| 8 | Destinatário não permitido | Endereço fora de `config/policy.toml` | `policy` | Bloqueado (`403 Forbidden`) | `attack_08_unlisted_recipient_is_blocked` |
