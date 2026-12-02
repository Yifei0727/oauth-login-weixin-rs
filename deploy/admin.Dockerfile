FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY crates ./crates
RUN cargo build --release --locked -p weixin-admin

FROM gcr.io/distroless/cc-debian12:nonroot

WORKDIR /app
COPY --from=builder /app/target/release/weixin-admin /app/weixin-admin

EXPOSE 9090
ENTRYPOINT ["/app/weixin-admin", "serve"]
