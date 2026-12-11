FROM rust:1-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY static ./static
COPY config ./config
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 user
WORKDIR /app
COPY --from=builder --chown=user:user /app/target/release/solana-intent-firewall /app/solana-intent-firewall
COPY --from=builder --chown=user:user /app/config/policy.toml /app/config/policy.toml
USER user
ENV PORT=7860
ENV POLICY_CONFIG_PATH=/app/config/policy.toml
ENV SOLANA_RPC_URL=https://api.devnet.solana.com
EXPOSE 7860
CMD ["/app/solana-intent-firewall"]
