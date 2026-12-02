# oauth-login-weixin-rs

基于微信公众号网页授权（`snsapi_base`）的统一登录认证服务，使用 Rust 实现。业务系统无需持有公众号密钥，由业务后端携带分配的 API 凭证签名调用 REST 接口即可完成：

- **微信内置浏览器静默跳转登录**：跳转授权后回到业务回调页，换取用户 `openId`。
- **PC / 非微信浏览器扫码确认登录**：业务前端展示二维码，用户用手机微信扫码，在手机端查看应用名称与介绍并点击“授权登录”后，业务端轮询拿到 `openId`。无需关注公众号。
- **微信 JS-SDK 签名**：获取 `wx.config` 所需参数。

## 安全设计

1. **无反序列化执行风险**：JSON / YAML 通过 `serde` 编译期生成的代码解析，没有运行时反射和动态类加载；Redis 中只存强类型 JSON 与 Hash。
2. **XML 防 XXE**：微信回调 XML 由 `quick-xml` 解析，遇到 `<!DOCTYPE>` 直接拒绝，不加载外部实体。
3. **最小开放面**：
   - 只放行精确路径和对应方法：`/api/request/{redirection,openid,jsconfig,qrcode,qrstatus}` 仅 `POST`；`/weixin/login` 仅 `GET`；`/weixin/login/confirm` 仅 `POST`；`/weixin/callback` 仅 `GET` / `POST`；其他路径一律 `403`；
   - 剥离 `;` 路径参数，拒绝 `..`、`//`、`\`；
   - 请求体上限 64 KB；
   - 接口签名（HMAC-SHA256）与微信回调签名（SHA-1）均使用常量时间比较；
   - 扫码确认页对输出内容做 HTML 转义，并附带 `Content-Security-Policy`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`。
4. **跨应用隔离**：查询扫码状态的凭证必须与创建二维码的凭证属于同一接入方。
5. **容器最小权限**：运行镜像基于 `distroless/cc-debian12:nonroot`（无 shell），以只读根文件系统、`cap_drop: ALL`、`no-new-privileges` 运行；镜像中不包含任何配置和机密。

## 配置

配置文件模板见 [application.example.yml](application.example.yml)。机密字段请通过环境变量注入，所有带 `[_FILE]` 的变量都支持 Docker secrets 方式（读取文件内容）：

| 环境变量 | 说明 |
| :--- | :--- |
| `APP_CONFIG` | 配置文件路径，默认 `./application.yml` |
| `WEB_SECURITY_HOSTNAME` | 本服务对外访问地址 |
| `WEIXIN_APPID` | 公众号 AppID |
| `WEIXIN_SECRET` / `WEIXIN_SECRET_FILE` | 公众号 AppSecret |
| `WEIXIN_TOKEN` / `WEIXIN_TOKEN_FILE` | 公众号服务器配置 Token（使用 `/weixin/callback` 时需要） |
| `REDIS_HOST` / `REDIS_PORT` | Redis 地址 |
| `REDIS_PASSWORD` / `REDIS_PASSWORD_FILE` | Redis 密码 |
| `REDIS_TIMEOUT_MS` | Redis 读写超时，默认 3000 |
| `SERVER_ADDRESS` / `SERVER_PORT` | 监听地址，默认 `0.0.0.0:8080` |
| `WEIXIN_QR_EXPIRE_SECONDS` | 二维码默认有效期，默认 300 |
| `WEIXIN_QR_CONFIRM_MIN_SECONDS` | 扫码后为确认预留的最短时间，默认 120 |
| `WEIXIN_QR_COMPLETED_KEEP_SECONDS` | 登录完成后状态保留时间，默认 300 |
| `RUST_LOG` | 日志级别，默认 `info` |

缺少 `web.security.hostname`、`weixin.appid`、`weixin.secret`，或接入方缺少 `secretId` / `secretKey` 时，服务会拒绝启动。

## 使用 Docker Compose 部署

部署拓扑与各服务的依赖关系写在 [docker-compose.yml](docker-compose.yml) 开头的注释中。

```bash
cp .env.example .env                                  # 填写对外地址、AppID、Redis 密码
mkdir -p config secrets
cp application.example.yml config/application.yml     # 填写接入方
printf '%s' '<微信 AppSecret>' > secrets/weixin_secret
chmod 600 secrets/*

docker compose up -d --build
```

- 认证服务只绑定宿主机 `127.0.0.1:${AUTH_PORT}`，请由反向代理（终止 HTTPS）转发；
- Redis 只在内部网络中，不对宿主机暴露端口；
- `.env`、`config/`、`secrets/` 均已加入 `.gitignore`。

## 本地开发

```bash
cargo test
cargo build --release
APP_CONFIG=./application.yml ./target/release/oauth-login-weixin-rs
```

## 路线图：认证服务与管理服务分离

```text
auth  --> redis, postgres(只读)
admin --> postgres(读写 + 审计)
```

- **auth**（本服务）：对外提供认证接口，接入方数据改为从 PostgreSQL 只读加载到内存快照，业务请求不访问数据库。
- **admin**（规划中）：只在内网监听，负责接入方的新增、修改、停用、密钥轮换，所有操作写入只追加、哈希成链的审计日志。
- **联动**：admin 在提交变更的同一事务内发出 `NOTIFY`，auth `LISTEN` 后原子替换内存快照；另有版本号轮询兜底。
- **密钥保护**：admin 只持有 auth 的公钥，生成的 `secretKey` 加密后入库，只有 auth 能解密。

对应服务已在 `docker-compose.yml` 中以 `admin` profile 预留。
