FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --locked --workspace

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 korsis && mkdir -p /data && chown korsis:korsis /data
COPY --from=builder /app/target/release/korsis-node /usr/local/bin/korsis-node
COPY --from=builder /app/target/release/korsis-wallet /usr/local/bin/korsis-wallet
USER korsis
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8545 30333
ENTRYPOINT ["korsis-node"]
# Safe standalone default: unmistakably runs local --devnet.
# For mainnet, explicitly override CMD with --network mainnet and either
# --launch-config /etc/korsis/mainnet-launch.toml or --genesis-anchor <64-hex-btc-hash>.
CMD ["--devnet", "--data-dir", "/data", "--rpc-addr", "0.0.0.0:8545", "--p2p-addr", "0.0.0.0:30333"]
