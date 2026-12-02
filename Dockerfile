FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

# 运行镜像：无 shell、无包管理器，默认以 nonroot 用户运行
FROM gcr.io/distroless/cc-debian12:nonroot

WORKDIR /app
COPY --from=builder /app/target/release/oauth-login-weixin-rs /app/oauth-login-weixin-rs

# 镜像内不包含任何配置与机密，运行时挂载配置文件并通过环境变量 / secrets 注入
ENV APP_CONFIG=/app/config/application.yml
EXPOSE 8080

ENTRYPOINT ["/app/oauth-login-weixin-rs"]
