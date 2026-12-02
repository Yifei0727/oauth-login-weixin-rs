FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY crates ./crates
RUN cargo build --release --locked -p weixin-auth

FROM gcr.io/distroless/cc-debian12:nonroot

WORKDIR /app
COPY --from=builder /app/target/release/weixin-auth /app/weixin-auth

EXPOSE 8080
ENTRYPOINT ["/app/weixin-auth"]
