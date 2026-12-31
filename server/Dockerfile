FROM rust:slim-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY server ./server
RUN cargo build --release --locked -p wardknox-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd -r -m -s /usr/sbin/nologin wardknox
WORKDIR /app
COPY --from=builder /app/target/release/wardknox-server /usr/local/bin/wardknox-server
COPY rules-content ./rules-content
RUN mkdir -p /app/releases /data/runtime /data/releases /data/rules \
    && chown -R wardknox:wardknox /app /data
USER wardknox
EXPOSE 8080
CMD ["wardknox-server"]
