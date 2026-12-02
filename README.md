# oauth-login-weixin-rs

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

基于微信公众号网页授权（`snsapi_base`）的统一登录认证服务，采用 Rust 实现并遵循 Apache-2.0 协议开源。

## 架构设计：认证与管理分离

```text
接入方后端 / 手机微信 ──HTTPS──▶ 反向代理 ──▶ weixin-auth (:8080) ──▶ Redis（扫码会话与缓存）
                                                    │ ▲
                                       LISTEN/NOTIFY│ │ 只读加载快照 (ArcSwap + X25519私钥)
                                                    ▼ │
管理员浏览器 ──内网/SSH隧道──▶ weixin-admin (:9090) ──▶ PostgreSQL（配置底座 + 只追加审计日志）
```

- **weixin-auth（认证服务）**：仅面向公网提供 `/api/request/*` 与 `/weixin/*` 接口；使用只读账号 `weixin_auth_ro` 连接 PostgreSQL，启动时全量加载并解密配置到内存 `ArcSwap` 快照，所有业务验签零数据库查询。
- **weixin-admin（管理服务）**：仅绑定 `127.0.0.1:9090`；提供传统用户名+密码登录的 Web 管理控制台，统一管理 **公众号配置（系统配置）** 与 **业务配置（接入管理）**，所有变更写入防篡改哈希链审计日志，并在同一事务内触发 `NOTIFY config_changed`。
- **非对称信封加密（X25519 + HKDF-SHA256 + AES-256-GCM）**：管理端仅持有认证服务的公钥用于加密公众号 `AppSecret`/`Token` 及接入方 `secretKey`，管理端和数据库均无法解密已存密钥；只有认证服务持有私钥并在内存中解密。
- **数据联动**：管理端提交修改后，`weixin-auth` 收到 PostgreSQL `LISTEN/NOTIFY` 秒级原子替换内存快照（同时具备每 15 秒版本号轮询兜底）；当公众号 `AppID` 或 `AppSecret` 变更时自动驱逐 Redis 中的 `access_token` 与 `jsapi_ticket` 缓存。

## 主要功能

1. **Web 管理控制台**（`weixin-admin`）：
   - 传统 **管理员用户名 + 密码** 登录（`scrypt` 盐值哈希 + 常量时间校验 + 登录限流 + `HttpOnly; SameSite=Strict` 会话 + CSRF 防护）。
   - **公众号配置（系统配置）**：在线修改认证服务对外域名（`hostname`）、公众号 `AppID`、`AppSecret`、回调 `Token`、二维码超时参数及关注回复语。
   - **业务配置（接入管理）**：新增接入方（一次性展示 `secretKey`）、编辑应用名称/说明/接口权限范围（`qrcode`/`redirection`/`jsconfig`）、停用/启用/删除（需填写审计原因）、密钥平滑轮换（支持旧密钥宽限期）与紧急吊销。
   - **审计日志与同步状态**：查看不可篡改审计流水、一键校验整条 SHA-256 哈希链、查看各 `weixin-auth` 节点版本同步与心跳状态。
2. **统一认证接口**（`weixin-auth`）：
   - 微信内置浏览器静默跳转登录（`/api/request/redirection` + `/api/request/openid`）。
   - PC / 非微信浏览器扫码确认登录（`/api/request/qrcode` + `/api/request/qrstatus` + 手机端确认页 `/weixin/login/confirm`，5 状态：`PENDING` / `SCANNED` / `SUCCESS` / `CANCELLED` / `EXPIRED`）。
   - 微信 JS-SDK 签名（`/api/request/jsconfig`）。
   - 公众号服务器事件回调（`/weixin/callback`）。

## 安全特性

- **无反序列化执行风险**：JSON / YAML 均由编译期生成的 `serde` 代码解析；Redis 仅存储强类型 JSON 与 Hash。
- **XML 防 XXE**：微信回调 XML 使用 `quick-xml` 解析并拒绝 `<!DOCTYPE>`。
- **最小数据库权限**：`weixin_auth_ro` 无权读写 `audit_log`、`admin_users`、`admin_sessions` 且对业务表只有 `SELECT`；`audit_log` 设有数据库触发器禁止任何 `UPDATE` / `DELETE`。
- **最小容器权限**：基于 `gcr.io/distroless/cc-debian12:nonroot`（无 shell），`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`；后端 `redis` 与 `postgres` 位于 `internal: true` 隔离网络。

## 使用 Docker Compose 部署（推荐：`auth + admin -> {redis, postgres}`）

```bash
# 1. 复制环境变量模板并修改 REDIS_PASSWORD 等配置
cp .env.example .env

# 2. 初始化机密文件目录（secrets/ 已被 .gitignore 忽略）
mkdir -p secrets
chmod 700 secrets

# 3. 生成认证服务与管理服务所需的非对称密钥对（X25519）
# 若本机已安装 weixin-admin 可直接运行：weixin-admin keygen --out-dir ./secrets
# 或者在拉取镜像后通过容器执行：
docker run --rm -v "$(pwd)/secrets:/out" --entrypoint /app/weixin-admin \
  ghcr.io/yifei0727/oauth-login-weixin-admin:latest keygen --out-dir /out

# 4. 生成数据库密码与连接串、管理台初始管理员密码
PG_OWNER_PW=$(openssl rand -hex 24)
PG_AUTH_PW=$(openssl rand -hex 24)
PG_ADMIN_PW=$(openssl rand -hex 24)
ADMIN_INIT_PW=$(openssl rand -base64 18)

printf '%s' "$PG_OWNER_PW" > secrets/postgres_owner_password
printf '%s' "$PG_AUTH_PW"  > secrets/postgres_auth_password
printf '%s' "$PG_ADMIN_PW" > secrets/postgres_admin_password
printf 'postgres://weixin_auth_ro:%s@postgres:5432/weixin_oauth' "$PG_AUTH_PW"  > secrets/auth_database_url
printf 'postgres://weixin_admin_rw:%s@postgres:5432/weixin_oauth' "$PG_ADMIN_PW" > secrets/admin_database_url
printf '%s' "$ADMIN_INIT_PW" > secrets/admin_bootstrap_password

# auth / admin 容器内以 nonroot (UID 65532) 运行，确保单文件可被只读挂载读取（父目录保持 700）
chmod 644 secrets/*

echo "初始管理员用户名: admin"
echo "初始管理员密码:   $ADMIN_INIT_PW"

# 5. 启动完整栈（postgres + redis + auth + admin）
docker compose up -d
```

启动完成后：
1. 若从公网管理或运维机器管理，请通过 SSH 隧道转发 `9090` 端口：`ssh -L 9090:127.0.0.1:9090 <server>`，或将 `127.0.0.1:9090` 仅映射到内网网关 Nginx（切勿暴露到公网）。
2. 浏览器访问管理台，使用 `admin` 和初始密码登录。
3. 在 **公众号配置（系统配置）** 填写对外域名（若挂载在子路径下请填完整前缀，例如 `https://auth.example.com/wx/gzh/auth`）、AppID 与 AppSecret；在 **业务配置（接入管理）** 新增业务接入方并获取一次性 `secretKey`。
4. 通过反向代理（如 Nginx）终止 HTTPS 并转发到 `127.0.0.1:8080`，强制由 Nginx 通过 `X-Wx-Auth-Real-IP` 覆盖客户端真实 IP（服务会忽略客户端伪造的 `X-Real-IP` / `X-Forwarded-For` 以及重复头）：

```nginx
location ^~ /wx/gzh/auth/ {
    client_max_body_size 64k;
    proxy_set_header X-Wx-Auth-Real-IP $remote_addr;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Real-IP "";
    proxy_set_header X-Forwarded-For "";
    proxy_pass http://127.0.0.1:8080/;
}
```

## 纯静态 YAML 模式（无 PostgreSQL / 无管理端）

对于仅需要固定配置的小规模部署，`weixin-auth` 仍支持不连接 PostgreSQL 的单机模式：复制 [application.example.yml](application.example.yml) 并设置 `APP_CONFIG`（不要设置 `DATABASE_URL` / `DATABASE_URL_FILE`）。

## 从源码构建与测试

```bash
cargo test --workspace
cargo build --workspace --release
```

生成产物位于 `target/release/weixin-auth` 与 `target/release/weixin-admin`。可用 CLI 子命令：
- `weixin-admin serve`：启动管理控制台 Web 服务
- `weixin-admin keygen [--key-id k1] [--out-dir ./secrets]`：生成 X25519 密钥对
- `weixin-admin migrate`：执行数据库表结构迁移
- `weixin-admin bootstrap-admin --username <user>`：创建管理员账号
- `weixin-admin import-yaml --config ./application.yml`：将旧版 YAML 中的公众号与接入方批量导入 PostgreSQL

## 开源协议

本项目基于 [Apache License 2.0](LICENSE) 开源。
