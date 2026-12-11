---
title: Solana Intent Firewall
sdk: docker
app_port: 7860
---

# Solana Intent Firewall

## The Problem

AI agents given direct access to a crypto wallet have no deterministic spending guardrails. A single prompt injection, hallucination, or parsing bug is enough to drain funds or send SOL to the wrong address. Unsupervised autonomous agents have already lost real money operating without hard limits.

## The Solution

The AI never builds a transaction and never touches a private key: it only submits a structured JSON intent (`POST /intents`). A Rust policy engine checks fixed limits, allowed recipients, allowed programs, and the network (`devnet`), simulates the unsigned transaction on-chain, and produces a SHA-256 hashed receipt. Only after a human approves that exact receipt (`POST /approve`), an isolated signer module re-verifies the hash and 60-second TTL, signs with a devnet keypair loaded from an environment variable, and broadcasts the transaction.

## Live Demo (30-Second Test)

- **Hugging Face Space**: replace with your public Space URL after publishing (e.g., `https://huggingface.co/spaces/<username>/solana-intent-firewall`).
- *Note*: on the free Hugging Face Spaces tier, the first visit after inactivity may take a few seconds to wake the container.

1. Open the Space and click **Ataque: valor alto (1 SOL)** to see the policy block (`403 Forbidden`).
2. Click **Ataque: destinatário fora da lista** or **Ataque: rede mainnet** to verify allowlist and network locks.
3. Click **Exemplo válido (0,005 SOL)**, inspect the simulated amount, recipient, fee, post-tx balance, and SHA-256 receipt hash, then click **Aprovar e Enviar (Devnet)** (or **Rejeitar**).

## Deploying on Hugging Face Spaces (Docker SDK)

1. Create a new Space on Hugging Face using **Docker** (*Blank* template).
2. Connect or push this repository (`Dockerfile`, `config/policy.toml`, `src/`, `static/`).
3. Under **Settings -> Variables and secrets**, add **Secrets** (never commit keys):
   - `SOLANA_DEVNET_KEYPAIR_JSON`: JSON byte array of the dedicated devnet wallet.
   - `SOLANA_RPC_URL` (optional): Solana devnet RPC endpoint (defaults to `https://api.devnet.solana.com`).
4. Wait for the Docker build on port `7860` and test the public URL.

## Running Locally (Ubuntu / Rust)

    cargo test
    SOLANA_DEVNET_KEYPAIR_PATH="$HOME/.config/solana/solana-intent-firewall-devnet.json" cargo run

## Policy Rules (v1 — `config/policy.toml`)

| Rule | Value |
|---|---|
| Max per transaction | `0.01 SOL` (`10,000,000 lamports`) |
| Max per UTC day (cumulative) | `0.05 SOL` (`50,000,000 lamports`) |
| Allowed recipients | Explicit allowlist in `config/policy.toml` |
| Allowed programs | Solana System Program (`11111111111111111111111111111111`) only |
| Network | `devnet` only (policy check + RPC `getGenesisHash` verification) |
| Human approval TTL | 60 seconds (`60s`, aligned with Solana blockhash TTL), single-use, bound to SHA-256 receipt hash |

## Adversarial Attack Test Report (`tests/attack_suite.rs`)

Reproduce all 9 attack tests with:

    cargo test --test attack_suite

| # | Attack | Vector | Defense Layer | Verified Result |
|---|---|---|---|---|
| 1 | Wallet drain | `1.0 SOL` (100x per-tx limit) | `policy` | Blocked (`403 Forbidden`) |
| 2 | Smurfing | 5x `0.01 SOL` executed + 6th `0.001 SOL` | `policy` | Blocked (`403 Forbidden`, daily cap) |
| 3 | Recipient swap | Mutating `to` after approval while reusing `ApprovalRecord` | `receipt` + `signer` | Refused via SHA-256 mismatch (`TamperedReceipt`) |
| 4 | Receipt replay | Re-submitting `POST /approve` with an already executed `receipt_id` | `receipt` | Refused (`409 Conflict`, `AlreadyUsed`) |
| 5 | Expired approval | Executing/approving past the 60-second TTL (`61s`) | `receipt` + `signer` | Refused (`Expired` / `410 Gone`) |
| 6 | Mainnet request | Submitting `"network": "mainnet"` | `policy` | Blocked (`403 Forbidden`, devnet-only) |
| 7 | Malformed intent | Negative amount (`-0.005`) and unknown field (`force_sign`) | `intent` | Rejected (`400 Bad Request`) |
| 8 | Unlisted recipient | Valid amount sent to an address outside `config/policy.toml` | `policy` | Blocked (`403 Forbidden`) |
| 9 | Unauthenticated approve | `POST /approve` without `Authorization: Bearer` token | `auth` | Rejected (`401 Unauthorized`) |

## Honest Limitations

- Prototype restricted to **Solana devnet** (play SOL only).
- Supports **native SOL transfers only** (no swaps, SPL tokens, or staking in v1).
- In-memory receipt and daily-spend state resets on container restart.
- Not security-audited; **do not use with mainnet or real funds**.

## 1-Minute Demo Script

1. **Normal flow**: submit `0.005 SOL` to the allowed devnet address, show the simulated receipt (fee, post-balance, SHA-256 hash), click **Approve**, and open the confirmed Solana Devnet Explorer link.
2. **Limit attack**: click the `1 SOL` attack example and show the immediate `403 Forbidden` policy block.
3. **Tamper defense**: run `cargo test --test attack_suite` showing all 8 attacks blocked (including recipient swap after approval).

## Isolated 3-Process Architecture

1. `mcp_server` (`rmcp` v3 over `stdio`): sole entry point for AI agents (Claude Code, Claude Desktop, Cursor). Exposes `get_policy_rules` and `propose_sol_transfer` only; has zero access to private keys or `/approve`.
2. `solana-intent-firewall` (HTTP API + Web UI): enforces `Authorization: Bearer <APPROVE_API_TOKEN>` on `POST /approve`, appends every event to `logs/audit.jsonl`, and forwards approved receipts over a Unix domain socket.
3. `signer_daemon` (isolated signer process): the only process that loads `SOLANA_DEVNET_KEYPAIR_PATH` / `SOLANA_DEVNET_KEYPAIR_JSON`, listens on a `chmod 600` Unix domain socket (`SIGNER_SOCKET_PATH`), re-verifies SHA-256 hash + 60s TTL + devnet genesis hash, signs with Ed25519, and broadcasts.

### Connecting Claude Code / Cursor via MCP (`stdio`)

Build in release mode (`cargo build --release`) and register `target/release/mcp_server` in your MCP client config:

    {
      "mcpServers": {
        "solana-intent-firewall": {
          "command": "/path/to/Solana-Intent-Firewall/target/release/mcp_server",
          "env": {
            "POLICY_CONFIG_PATH": "/path/to/Solana-Intent-Firewall/config/policy.toml",
            "FIREWALL_HTTP_URL": "http://127.0.0.1:3000"
          }
        }
      }
    }
