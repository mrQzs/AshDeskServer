# AshDeskServer 运维手册

本手册面向部署和维护 `ash_server` 的人：怎么装、开哪些端口、怎么挂反向代理、账号/同步 HTTP 接口长什么样、监控什么、怎么备份、哪些上限会触发。架构与性能数据见 [README](../README.md)。

**核实范围。** 手册里的命令和返回值，是在 Linux（Ubuntu 24.04 / gcc 13.3，WSL2）上用本仓库 master 源码编出的 `ash_server` / `ash_ctl`，在回环地址上逐条跑过的；Windows 上只跑了 `--help`、`ash_ctl`、启动与 `curl`。以下几项**没有**在真机验证，用到时请先在测试机上走一遍：systemd 实际安装与重启、`DynamicUser` 下的文件属主和 `0600` 权限、nginx / Caddy 配置（两者当时都没装，配置只对照了各自文档）、真实 MTA 的 SPF / DKIM / DMARC、公网 TLS。Windows 构建仅用于开发调试，生产目标是 Linux。

目录：1 端口 · 2 构建与安装 · 3 systemd · 4 HTTPS 反向代理 · 5 验证码邮件 · 6 命令行参数 · 7 `ash_ctl` · 8 账号与同步接口 · 9 限额与限速 · 10 监控 · 11 备份与恢复 · 12 排障 · 13 安全注意

---

## 1. 端口与进程

| 用途 | 协议 / 端口 | 参数 | 默认绑定 |
|---|---|---|---|
| 信令 + 中继 | UDP 44200 | `--port` | `::`（`--bind`） |
| NAT 类型探测 | UDP 44201（固定为主端口 + 1） | — | 同 `--bind` |
| 防火墙回退 / WebSocket | TCP，默认关闭，建议 443 | `--tcp-port` | 同 `--bind` |
| 独立 WebSocket 回源口 | TCP，默认关闭 | `--ws-port` | 同 `--bind` |
| Prometheus `/metrics`、`/healthz` | TCP，默认关闭 | `--metrics-port` | `127.0.0.1`（`--metrics-bind` 可改） |
| 账号与端到端同步 HTTP | TCP，默认关闭，建议 18389 | `--account-port` | `127.0.0.1`（`--account-bind` 可改） |

- 对公网开放的只应是 UDP 44200、UDP 44201 和（若启用）TCP 443。`/metrics` 与账号 HTTP 默认只听回环；账号 HTTP 要经 TLS 反代出去（第 4 节），不要直接把 `--account-bind` 改成 `0.0.0.0` 暴露明文口。
- Linux 上每个 UDP 端口用 `SO_REUSEPORT` 开多个套接字（实测自动模式下是 8 个），数量由 `--workers` 控制（0 = 自动）。
- 账号服务只有 `--account-port` 非 0 才启动，未指定时启动行里显示 `AccountHTTP=0`。
- 启动成功时打印一行（节选）：`AshDeskServer 已启动 [All-in-One 信令+中继]：UDP=44200（探测=44201） TCP=443 WS=0 Metrics=18388 AccountHTTP=18389 预分配表内存=77.57 MB`，随后一行 `服务器公钥=<43 位 Base64>（--require-key=1）`。**把这个公钥发给客户端**（或用 `ash_ctl show-server-key` 取）。
- `SIGINT` / `SIGTERM` 会优雅关闭（退出码 0），并把尚未落盘的账号数据写完。`systemctl stop` 走的就是这条路径。

## 2. 构建与安装

需要 CMake ≥ 3.24、C17 编译器（gcc / clang）与 OpenSSL 开发头文件（Linux：`libssl-dev`；Windows 使用系统内置 Schannel，无需额外三方库）。下面两条命令在 Ubuntu 24.04 + cmake 3.28 + gcc 13.3 上跑通：

```bash
cmake -S . -B out/linux -DCMAKE_BUILD_TYPE=Release
cmake --build out/linux --target ash_server ash_ctl
```

产物是 `out/linux/ash_server` 与 `out/linux/ash_ctl`（Linux 下链接 OpenSSL `libssl`/`libcrypto`，Windows 下链接系统 `secur32`/`crypt32`）。单元测试、Sanitizer、Fuzz 见 README“构建与质量门禁”和 `tools/verify_all.sh`。

Windows（仅开发调试）：`build.bat`，产物在 `build\`。

## 3. 用 systemd 部署

`deploy/ashdesk-server.service` 是现成的单机合一单元：

```bash
install -d /opt/ashdesk-server && install -m 755 out/linux/ash_server out/linux/ash_ctl /opt/ashdesk-server/
install -m 644 deploy/ashdesk-server.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now ashdesk-server
journalctl -u ashdesk-server -f
```

单元里的要点（逐条以文件为准）：

- `ExecStart` 同时开了：UDP 44200、TCP 443（`--tcp-port`）、`/metrics` 127.0.0.1:18388、账号 HTTP 127.0.0.1:18389、验证码走本机 `127.0.0.1:25`；设备库 `devices.db`、账号库 `accounts.db`、服务器私钥 `server.key` 都放在 `/var/lib/ashdesk-server/`；`--require-key` 开启；统计每 60 秒一行。
- `DynamicUser=yes` + `StateDirectory=ashdesk-server`：进程以临时用户运行，状态目录归它所有（按 systemd 的约定，实际目录是 `/var/lib/private/ashdesk-server`，`/var/lib/ashdesk-server` 是指向它的符号链接）。只授予 `CAP_NET_BIND_SERVICE`（绑 443 用），`NoNewPrivileges=yes`，`LimitNOFILE=65536`。
- `Restart=on-failure`、`RestartSec=2`：崩溃后 2 秒重启。启动失败（端口被占、账号库损坏）同样会被反复拉起，见第 12 节。
- 防火墙放行 UDP 44200、UDP 44201、TCP 443（反代自己的 80/443 由反代负责）。内核调优见 README §4。

首次启动时，`server.key` 不存在会自动生成（代码里按 `0600` 创建）并打印公钥。想在启动前就拿到公钥，用 `ash_ctl gen-server-key --out`（第 7 节）。**`server.key` 丢了 = 公钥变了，所有用 `--require-key` 钉住旧公钥的客户端都会连不上**，务必备份（第 11 节）。

`systemd-analyze verify` 对这个单元文件的结果：把 `ExecStart` 指到存在的二进制时无任何告警（只有 WSL 的 `/mnt/d` 挂载带来的“文件可执行 / 可写”提示，与单元无关）；二进制不在 `/opt/ashdesk-server/` 时报 `Command ... is not executable`，属预期。

## 4. HTTPS 反向代理（账号与同步接口）

客户端用 HTTPS 访问账号接口，由 nginx / Caddy 终止 TLS，再回源到 `http://127.0.0.1:18389`。

**服务端对反代的要求（实测）**

- 回源用 HTTP/1.0 或 HTTP/1.1 都可以；每个连接只处理一个请求，响应都带 `Connection: close`、`Cache-Control: no-store`。`Expect: 100-continue` 也能正常处理。
- 请求体必须有 `Content-Length`；`Transfer-Encoding: chunked` 一律 400。所以 nginx 要保持 `proxy_request_buffering on`（默认）。
- 不检查 `Host`。请求体上限 64 KiB，`/api/v1/sync/*` 为 256 KiB（超限 413）；请求头上限 16 KiB（超限 431）。反代的 `client_max_body_size` 至少设 300k。
- 反代必须把**真实客户端地址**交给服务端，否则所有人共用反代的回环地址，登录限速（第 9 节）会让一个人的失败拖累所有人。

**客户端地址怎么传**

服务端只信任来自回环地址、或 `--trusted-proxy <IP>` 指定的那一个地址的 `X-Real-IP` / `X-Forwarded-For`；其他来源发来的这两个头一律忽略，按 TCP 对端地址算。`--trusted-proxy` 只接受**一个** IP，用于反代与服务端不在同一台机器时。

反代必须把**两个头都覆盖**成它自己看到的对端地址，**不要**把客户端自带的 `X-Forwarded-For` 原样透传或追加（客户端可以在里面写任意地址，换取新的限速额度）：

```nginx
server {
    listen 443 ssl;
    server_name accounts.example.com;
    # ssl_certificate / ssl_certificate_key 按你的证书填写

    client_max_body_size 300k;

    location /api/ {
        proxy_pass http://127.0.0.1:18389;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_read_timeout 15s;
    }
    location = /terms   { proxy_pass http://127.0.0.1:18389; }
    location = /privacy { proxy_pass http://127.0.0.1:18389; }
}
```

Caddy：

```caddyfile
accounts.example.com {
    reverse_proxy 127.0.0.1:18389 {
        header_up X-Real-IP {remote_host}
        header_up X-Forwarded-For {remote_host}
    }
}
```

`/metrics` 和 `/healthz` 在账号口上返回 404（它们在 `--metrics-port` 上），所以反代到账号口不会泄露监控数据。若反代前面还有 CDN / 负载均衡，要先在反代这一层把真实地址还原成 `$remote_addr`（nginx 的 `real_ip` 模块），这一点未验证。

WebSocket（TCP 443 / `--ws-port`）的反代配置见 README §6；服务端对 `--ws-port` 上的任意路径都会完成 RFC 6455 握手（实测 `/ws` 与其他路径都返回 101）。

## 5. 验证码邮件（注册 / 重置密码）

注册和重置密码都要邮箱验证码。**没有可用的 SMTP 就没有人能注册**：`--smtp-server` 没设置、连不上或 TLS 校验失败时，`send-code` 对调用方仍返回 200（防邮箱枚举），但投递失败会计入 `ash_account_mail_failed_total`。

内置 SMTP 客户端支持原生 TLS（Linux 使用 OpenSSL 1.2+，Windows 使用系统 Schannel）与明文模式：

- `--smtp-server` 支持 `<主机名或IP>:<端口>`，省略端口时按 `--smtp-tls` 自动补全默认端口：`smtps` 默认 **465**，`starttls` 默认 **587**，`auto`/`none` 默认 **25**。
- `--smtp-tls` 取值：`auto`（默认：465 走 SMTPS，587 走 STARTTLS，其余端口走明文）、`smtps`（连接即 TLS 握手）、`starttls`（明文 `EHLO` 后必须升级 TLS 并重新 `EHLO`；服务端未声明或拒绝 `STARTTLS` 时**直接失败退出，绝不降级明文发送账号密码**）、`none`（纯明文，仅适合本机 `127.0.0.1:25`）。
- 证书校验默认严格开启（校验 CA 信任链与 RFC 6125 主机名/IP SAN）。使用私有 CA 时可用 `--smtp-ca <PEM文件>` 指定根证书；仅在临时测试自签名环境可使用 `--smtp-insecure` 关闭校验（启动时会在 stderr 打印告警）。
- 超时 5 秒（每步连接/IO）。
- 流程：`EHLO`（仅非 STARTTLS 模式允许回退 `HELO`）→（若 STARTTLS）`STARTTLS` → TLS 握手 → 重新 `EHLO` → 若配置了 `--smtp-user` 与 `--smtp-pass-file` 则优先 `AUTH PLAIN`，服务端仅声明 `LOGIN` 时走 `AUTH LOGIN`（各 ≤128 字符）→ `MAIL FROM:<--smtp-from>` → `RCPT TO` → `DATA`。邮件主题是 `AshDesk Verification Code: NNNNNN`，正文中英双语，“10 分钟内有效”。

投递质量（SPF、DKIM、DMARC、反向 DNS、发件域名信誉）完全由本机 MTA 负责：在 `--smtp-from` 的域名上配好 SPF / DKIM / DMARC，并让 MTA 用这个域名发信，否则验证码容易进垃圾箱。这部分是建议，未实测。

验证码规则：6 位数字，同一邮箱两次发送间隔 60 秒（冷却内再发返回 429 `rate_limited`，带 `retry_after_sec`），有效期 10 分钟，最多试 5 次；重置密码核验通过后签发的 `reset_ticket` 有效 5 分钟，只能用一次（实测重复使用返回 400 `reset_ticket_invalid`）。

## 6. `ash_server` 命令行参数

`ash_server --help`（或 `-h`、任何未知参数、缺少参数值）把用法打印到 **stderr** 并以退出码 **2** 结束，stdout 为空。`--metrics-bind` 目前没有出现在这份用法里，但参数确实存在（见下表）。

| 参数 | 默认 | 说明 |
|---|---|---|
| `--mode all\|id\|relay` | `all` | 合一 / 仅信令注册 / 仅中继转发 |
| `--bind <IP>` | `::` | 信令 / 中继 / TCP 的绑定地址 |
| `--port <N>` | 44200 | 主 UDP 端口，探测口 = 本端口 + 1 |
| `--tcp-port <N>` | 0（关闭） | TCP 回退端口，同时识别裸 TCP、TLS AppData 与 WebSocket；建议 443 |
| `--ws-port <N>` | 0 | 独立 WebSocket 回源口，供反代分流 |
| `--trusted-proxy <IP>` | 仅回环 | 额外信任一个反代地址发来的 `X-Real-IP` / `X-Forwarded-For` |
| `--metrics-port <N>` | 0（关闭） | `/metrics` 与 `/healthz` 端口。该端口被占用**不是**致命错误：服务照常启动，启动行显示 `Metrics=0` |
| `--metrics-bind <IP>` | `127.0.0.1` | 监控口绑定地址（实测 `0.0.0.0` 会监听所有地址）。监控口没有认证，不要对公网开放 |
| `--workers <N>` | 0（自动） | 工作线程数（Linux） |
| `--max-hosts <N>` | 65536 | 在线设备槽位 |
| `--max-sessions <N>` | 65536 | 并发中继会话 |
| `--max-tcp-conns <N>` | 4096 | 并发 TCP 连接 |
| `--strict-v2` | 关 | 强制 Ed25519 v2 鉴权，拒绝未签名的 v1 注册 |
| `--limit-new-numbers <N>` | 300 | 一个来源 IP 一天最多新占几个号码，0 = 不限 |
| `--cookie adaptive\|always\|off` | `adaptive` | UDP 源地址无状态 Cookie 策略 |
| `--keystore <文件>` | 无 | 设备公钥防抢注持久化文件（`devices.db`） |
| `--cluster-key[-file]` | 无 | 集群 HMAC 主密钥（64 位十六进制），ID 与 Relay 共用 |
| `--license-key[-file]` | 无 | 商业授权 Token 验签密钥 |
| `--free-bw-kbps` / `--pro-bw-kbps` / `--vip-bw-kbps` | — / 20000 / 100000 | 各档位单会话限速（`--session-bw-kbps` 是 `--free-bw-kbps` 的旧名） |
| `--free-pool-kbps` / `--total-bw-kbps` | — / 0 | 免费池总带宽 / 本节点总带宽（0 = 不限） |
| `--node-id` / `--pool-id` | — | 分布式中继节点编号 / 专享池 ID（0 = 公共池） |
| `--public-udp` / `--public-tcp <IP:Port>` | — | 中继节点对外宣告的公网地址 |
| `--id-server <IP:Port>` | — | 独立 Relay 节点上报心跳的信令服务器 |
| `--server-key <64位HEX>` / `--server-key-file <文件>` | 无 | 服务器身份 Ed25519 私钥种子；文件不存在时自动生成 |
| `--require-key` | 关 | 拒绝未携带或公钥不匹配的 `0xE3` 客户端；必须同时给出 `--server-key[-file]`，否则报错退出（码 2） |
| `--account-port <N>` | 0（关闭） | 账号与同步 HTTP 端口 |
| `--account-bind <IP>` | `127.0.0.1` | 账号 HTTP 绑定地址 |
| `--account-db <文件>` | 工作目录下 `accounts.db` | 账号分片存储前缀（实际目录为 `<文件>.shards/`）。没有任何账号写入时不会创建；若存在旧版单文件 `ASHA` 快照，启动时自动迁移为 256 分片目录 |
| `--max-account-db-bytes <N>` | 0（不限） | 账号分片库磁盘总字节上限（0 = 取消 256 MiB 上限，不限大小） |
| `--max-account-devices <N>` | 0（不限） | 单账号活跃设备会话上限（0 = 动态扩容不限；>0 时按旧策略先逐出已吊销/90天未活跃设备） |
| `--max-sync-devices <N>` | 0（不限） | 单账号设备同步记录上限（0 = 不限） |
| `--max-sync-secrets <N>` | 0（不限） | 单账号密码同步记录上限（0 = 不限） |
| `--smtp-server <Host:Port>` / `--smtp-from` / `--smtp-user` / `--smtp-pass-file` | — / `noreply@ashdesk.local` / — / — | 见第 5 节（支持域名解析、`AUTH PLAIN` 与 `AUTH LOGIN`） |
| `--smtp-tls auto\|none\|starttls\|smtps` | `auto` | SMTP TLS 模式（`auto`：465 走 SMTPS，587 走 STARTTLS） |
| `--smtp-ca <PEM文件>` | 无 | SMTP TLS 自定义 CA 根证书 PEM 文件 |
| `--smtp-insecure` | 关 | 跳过 SMTP TLS 证书与主机名校验（仅限测试，不安全） |
| `--terms-url` / `--privacy-url` | `/terms` / `/privacy` | `GET /api/v1/account/meta` 返回的协议链接。内置的 `/terms`、`/privacy` 只是一句话的占位页，正式环境请指到自己的页面 |
| `--audit-log <文件>` | 输出到 `stderr` | 结构化认证失败审计日志文件路径（设为 `-` 或 `stderr` 时写标准错误；指定显式文件路径若无法打开则快速失败退出） |
| `--stats-interval <秒>` | 10 | 控制台统计行周期（`[运行统计] RSS=… CPU=…`），0 = 关闭 |

启动失败时打印 `AshDeskServer 启动失败（请检查端口 N / TCP M 是否被占用或权限不足）` 并以退出码 1 结束。**这条提示对多种原因通用**（端口被占、权限不足、`accounts.db` 损坏等），见第 12 节。

## 7. `ash_ctl`

不带参数或 `--help` 时在 stdout 打印用法并以退出码 2 结束。

```bash
ash_ctl gen-secret                                   # 64 位十六进制随机密钥（集群主密钥 / 授权验签密钥）
ash_ctl gen-devkey                                   # 一对 Ed25519 设备密钥，打印 seed= / pubkey= / secret=（十六进制，测试用）
ash_ctl gen-server-key --out /var/lib/ashdesk-server/server.key
                                                     # 打印 pubkey=<43 位 Base64> 与 file=<路径>；文件已存在时报“文件已存在”，退出码 1，不覆盖
ash_ctl show-server-key --file /var/lib/ashdesk-server/server.key
ash_ctl issue-license --secret <64HEX> --tier vip --kbps 50000 --days 30 [--pool-id N] [--device 名称]
                                                     # 打印 80 位十六进制 Token；--tier 取 free|pro|vip|dedicated
ash_ctl verify-license --secret <64HEX> --token <80HEX> [--device 名称]
                                                     # 打印“验证通过: tier=… pool_id=… max_kbps=… expire_ms=…”
```

这些子命令已在 Linux 与 Windows 上实测。`--server-key-file` 指向同一个文件，重启后公钥不变（实测）。

## 8. 账号与同步接口

零知识设计：服务器只存口令派生出的校验值（`auth_verifier`）和客户端加密后的密文，看不到明文设置和密钥。所有接口都在 `--account-port` 上，JSON，UTF-8。

**通用约定（实测）**

- 受保护的接口带 `Authorization: Bearer <access_token>`（64 位十六进制）。`access_token` 有效期 1 小时；`refresh_token` 在“保持登录”（`keep_signed_in: true`）时 90 天，否则 24 小时。默认不再限制单账号设备数量（`--max-account-devices=0`），若配置了显式上限则超过后先清理 90 天不活动/已吊销设备。
- 成功响应 200；错误响应统一为 `{"error":"<码>","message":"…"}`，部分带附加字段（见下）。
- 一个连接一个请求；每次读的超时 10 秒。已排队的请求超过 256 个返回 `503 server_busy`，处理线程 8 个。
- 路径或方法不对返回 404（例如 `GET /api/v1/account/login`）。
- 二进制字段都是标准 Base64。`m` 的单位是 KiB。

**账号接口**

| 方法 路径 | 认证 | 请求体（关键字段） | 成功响应 |
|---|---|---|---|
| `GET /api/v1/account/meta` | 否 | — | `{"service":"AshDesk Account Service","api_version":1,"terms_url":…,"privacy_url":…}` |
| `GET /terms`、`GET /privacy` | 否 | — | 占位 HTML 页 |
| `POST /api/v1/account/prelogin` | 否 | `email` | `{"kdf_alg":"argon2id","kdf_salt":"<b64>","m":32768,"t":6,"p":4}`。邮箱不存在时同样返回一个盐，不能用它枚举账号 |
| `POST /api/v1/account/send-code` | 否 | `email`、`purpose`（`register` 或 `reset_password`） | `{"ok":true,"cooldown_sec":60,"ttl_sec":600}` |
| `POST /api/v1/account/register` | 否 | `email`、`code`、`kdf{alg,salt,m,t,p}`、`device{device_id,device_name,device_code,platform}`、`auth_verifier`（32 字节 Base64）、`cfg_key_envelope`、`keep_signed_in?` | 认证结果（见下） |
| `POST /api/v1/account/login` | 否 | `email`、`auth_verifier`、`device`、`keep_signed_in?` | 认证结果；密码错误 401 `invalid_credentials` |
| `POST /api/v1/account/token/refresh` | 否 | `refresh_token` | `{"access_token","refresh_token"}`；旧 refresh_token 立即作废，再用返回 401 `token_expired` |
| `POST /api/v1/account/logout` | 可选 | — | `{"ok":true}`；之后该 token 返回 401。没带 Bearer 也返回 200（幂等） |
| `GET /api/v1/account/devices` | 是 | — | `{"devices":[{device_id,device_name,device_code,platform,last_seen_ms,is_current}]}` |
| `DELETE /api/v1/account/devices/{device_id}` | 是 | — | 删除其他设备；删当前设备返回 400 `cannot_remove_current_device` |
| `POST /api/v1/account/change-password` | 是 | `auth_verifier_old`、`auth_verifier_new`、`kdf_new`、`cfg_key_envelope_new` | `{"cfg_key_epoch":N}`；旧口令随即失效（实测），旧口令不对返回 401 `current_password_wrong` |
| `POST /api/v1/account/reset-password/verify` | 否 | `email`、`code` | `{"reset_ticket":"…"}` |
| `POST /api/v1/account/reset-password/commit` | 否 | `email`、`reset_ticket`、`kdf`、`auth_verifier`、`cfg_key_envelope`、`device`、`replaces_cfg_key?`（默认 true）、`keep_signed_in?` | 认证结果；`replaces_cfg_key` 为 true 时 `cfg_key_epoch` 加 1，**该账号所有旧会话立即失效**（实测旧 token 返回 401） |

认证结果（register / login / reset commit 共用）的字段：`account_id`、`email`、`cfg_key_epoch`、`cfg_key_envelope`、`access_token`、`refresh_token`、`session_id`。

**同步接口（都需要 Bearer）**

| 方法 路径 | 说明 |
|---|---|
| `GET /api/v1/sync/devices?since_seq=&limit=` | 增量拉取设备记录，`limit` 1–256；返回 `cfg_key_epoch`、`cfg_key_envelope`、`server_seq`、`min_retained_seq`、`has_more`、`items[]` |
| `PUT /api/v1/sync/devices/{32位十六进制 record_id}` | 请求体 `{base_version,key_epoch,client_mutation_id(≤63 字符),ciphertext_b64(≤4096 字节),deleted?}`；成功 `{"version":N,"sync_seq":N}` 并带 `ETag: "vN"` |
| `GET` / `PUT /api/v1/sync/settings/basic`、`/advanced` | 设置密文。`PUT` 体 `{base_version,cfg_key_epoch,client_mutation_id,ciphertext_b64(≤32768 字节),schema_version?}`；从未写过时 `GET` 返回 404 `not_found` 并附 `cfg_key_epoch`、`cfg_key_envelope` |
| `GET /api/v1/sync/secrets?since_seq=&limit=`、`PUT /api/v1/sync/secrets/{32位十六进制 id}` | 秘密条目，密文 ≤2048 字节，字段同设备记录（`PUT` 也接受 `If-Match: "vN"`） |
| `GET` / `PUT /api/v1/sync/secrets/envelope` | 秘密信封。未配置时 `GET` 返回 404 `{"error":"not_configured","configured":false,"current_sec_key_epoch":N}`。`PUT` 体含 `sec_key_epoch`、`kdf`、`passphrase_envelope`、`recovery_envelope`、`new_sec_proof_verifier`，可选 `expected_epoch`、`items[]`（重加密后的条目）；**已经配置过信封时**还必须带 `old_sec_proof_key` 与 `sec_proof_hmac`，否则 401 `proof_invalid`（这个 proof 的性质见 §13）。成功返回 `{"sec_key_epoch":N}` |
| `DELETE /api/v1/sync/secrets` | 请求体 `{"auth_verifier":"<账号口令校验值>"}`；清空全部秘密，`sec_key_epoch` 加 1。口令不对返回 401 `wrong_password` |
| `POST /api/v1/sync/rotate-cfg-key` | 轮换配置密钥：`base_cfg_epoch`、`base_dev_sync_seq`、`base_basic_version`、`base_advanced_version`、`cfg_key_envelope`，可附 `basic_ciphertext_b64`、`advanced_ciphertext_b64`、`devices[]`；成功 `{"cfg_key_epoch":N}`，基线已变（含重复提交）返回 409 `stale_cursor` |

乐观并发：写入带 `base_version`，不是最新版返回 `409 version_mismatch`，体内含 `server_record`（服务器上的最新记录）；密钥纪元不对返回 `409 epoch_mismatch`（带 `current_cfg_epoch` 与 `cfg_key_envelope`，秘密接口为 `current_sec_epoch`）；游标早于服务端保留范围返回 `410 cursor_expired`（带 `min_retained_seq`）。默认不限制每账号同步记录条数（`--max-sync-devices=0` / `--max-sync-secrets=0`）；仅当显式配置配额上限时，超出才返回 `409 quota_exceeded`。

**最短的端到端示例**（shell；`$A` 是账号口地址，`$SALT`、`$AV`、`$ENV` 是客户端按协议算出的 Base64 值，此处只示意字段）：

```bash
A=http://127.0.0.1:18389
curl -s $A/api/v1/account/meta
curl -s -X POST $A/api/v1/account/prelogin  -H 'Content-Type: application/json' -d '{"email":"you@example.com"}'
curl -s -X POST $A/api/v1/account/send-code -H 'Content-Type: application/json' -d '{"email":"you@example.com","purpose":"register"}'
# 收到验证码后：
curl -s -X POST $A/api/v1/account/register  -H 'Content-Type: application/json' -d "{\"email\":\"you@example.com\",\"code\":\"123456\",\"kdf\":{\"alg\":\"argon2id\",\"salt\":\"$SALT\",\"m\":32768,\"t\":6,\"p\":4},\"device\":{\"device_id\":\"dev-1\",\"device_name\":\"PC\",\"device_code\":\"123456\",\"platform\":\"windows\"},\"auth_verifier\":\"$AV\",\"cfg_key_envelope\":\"$ENV\"}"
curl -s $A/api/v1/account/devices -H "Authorization: Bearer $TOKEN"
```

在 Windows PowerShell 里用 `curl.exe` 时，`-d '{"a":"b"}'` 里的双引号会被吃掉（得到 400 `invalid_json`）：把 JSON 存成文件，用 `--data-binary "@body.json"`（实测可用）。

**错误码**

| HTTP | `error` |
|---|---|
| 400 | `invalid_email`、`invalid_kdf_params`、`otp_invalid`（带 `remaining_attempts`）、`otp_expired`、`reset_ticket_invalid`、`cannot_remove_current_device`、`invalid_version`、`invalid_request`、`invalid_json`、`bad_request`（含 chunked） |
| 401 | `invalid_credentials`、`current_password_wrong`、`proof_invalid`、`wrong_password`、`token_expired`、`session_revoked`、`device_revoked`、`unauthorized` |
| 404 | `device_not_found`、`not_found`、`not_configured` |
| 409 | `email_exists`、`too_many_devices`、`quota_exceeded`、`version_mismatch`、`epoch_mismatch`、`stale_cursor` |
| 410 | `cursor_expired` |
| 413 / 431 | `payload_too_large` / `headers_too_large` |
| 429 | `rate_limited`（带 `retry_after_sec`） |
| 500 / 503 | `storage_error`（账号库写盘失败）/ `mail_unavailable`、`server_busy` |

## 9. 限额与限速

| 项 | 值 | 备注 |
|---|---|---|
| 登录 / 注册 / 重置等鉴权类请求 | 每个来源 IP 每 60 秒 15 次 | 第 16 次返回 429 `rate_limited`（实测；换个来源 IP 不受影响） |
| 同一邮箱连续登录失败 | 第 5 次失败后进入退避：5 秒、15 秒、60 秒，之后 300 秒 | 实测第 6 次返回 429 `retry_after_sec:5` |
| 发验证码 | 每个 IP 每 10 分钟 5 次；每个邮箱每天 10 次；同一邮箱间隔 60 秒 | 来自代码；60 秒冷却已实测 |
| 请求体 | 64 KiB；`/api/v1/sync/*` 为 256 KiB | 超限 413 |
| 请求头 | 16 KiB | 超限 431 |
| JSON | 深度 16、节点 16384 | |
| 字段长度 | 邮箱 ≤255；`device_id` ≤36；`device_name` ≤63；`device_code`、`platform` ≤11；密钥信封 ≤1024 字节 | |
| KDF 参数 | `m` 16384–262144 KiB（默认 32768）、`t` 2–10（默认 6）、`p` 1–16（默认 4） | 越界返回 400 `invalid_kdf_params` |
| 每账号 | 默认不限（可配 `--max-account-devices` / `--max-sync-devices` / `--max-sync-secrets`） | `0` = 动态扩容不设硬上限 |
| 内存表 | 账号相关表 4096 项；验证码 4096；重置票据 2048 | |
| 读超时 | 每次读 10 秒 | 目前没有“整个请求”的总期限；慢速占用连接的问题见仓库的 `fix/http-request-deadline` 分支 |

来源 IP 的取法见第 4 节。限速表放在进程内存里，重启后清零。

## 10. 监控

`--metrics-port` 上：

- `GET /healthz` → `{"status":"ok","mode":"all"}`。
- 其他任何路径返回 Prometheus 文本（`text/plain; version=0.0.4`，`Connection: close`）。

共 24 个指标：

| 类型 | 指标 |
|---|---|
| gauge | `ash_online_hosts`、`ash_healthy_relay_nodes`、`ash_active_relay_sessions`、`ash_active_tcp_connections`、`ash_account_users_total`、`ash_account_db_bytes`、`ash_process_rss_bytes` |
| counter | `ash_signaling_registrations_total`、`ash_signaling_auth_failures_total`、`ash_signaling_lookups_total`、`ash_signaling_notfound_total`、`ash_relay_forwarded_packets_total`、`ash_relay_forwarded_bytes_total`、`ash_relay_dropped_auth_total`、`ash_relay_dropped_qos_total`、`ash_relay_stateless_hydrated_total`、`ash_guard_dropped_rate_total`、`ash_guard_dropped_penalty_total`、`ash_tcp_backpressure_drops_total`、`ash_account_auth_failures_total`、`ash_account_rate_limited_total`、`ash_account_mail_failed_total`、`ash_account_persist_failures_total`、`ash_process_cpu_seconds_total` |

指标只有 `# TYPE` 行，没有 `# HELP`。值得告警的几个：`ash_account_auth_failures_total` / `ash_account_rate_limited_total` 突增（撞库）、`ash_signaling_auth_failures_total`、`ash_guard_dropped_*`（被限频丢包）、`ash_tcp_backpressure_drops_total`、`ash_process_rss_bytes`。

账号库：

- `ash_account_persist_failures_total` 涨了：分片存储（`<db>.shards/`）没写进去（磁盘满、没有写权限，或开启 `--max-account-db-bytes` 后超限被拒写）。上次写成功之后的改动只在内存里，服务重启就没了；同步数据这类请求先回了 200、过约 1 秒才写盘，这个计数是它们写失败的唯一迹象。写不进磁盘时后台每 0.25 秒重试一次、每次加一；超上限被拒的不重试，下一次改动再试。
- `ash_account_db_bytes` 是 `<db>.shards/` 下所有文件（`manifest.bin`、`global.dat` 及所有 `shard_XX.dat`）的磁盘总字节数（启动时读到的，或最后一次写成功的）。默认不设 256 MiB 硬上限，仅在显式配置 `--max-account-db-bytes` 时校验上限。

Prometheus 抓取示例（通用写法，未接真实 Prometheus 验证）：

```yaml
scrape_configs:
  - job_name: ashdesk
    static_configs: [{ targets: ["127.0.0.1:18388"] }]
```

**认证失败审计日志（Fail2ban / CrowdSec 对接）**

启用 `--audit-log /var/log/ashdesk/auth_audit.log` 后（不传或传 `-` / `stderr` 时输出到标准错误），`ratelimit`、`signaling`、`relay` 与 `account_http` 的认证失败事件均以单行结构化格式写入，并对账号与设备 ID 自动脱敏、剔除控制字符防日志注入：

```text
2026-12-25T00:15:30.123Z AUTH_FAIL component=account_http reason=invalid_credentials ip=203.0.113.10 account=a***e@example.com device=de***01
```

Fail2ban `failregex` 示例（无需额外解析器，同时兼容 CrowdSec grok 抽取 `ip=<HOST>`）：

```ini
[Definition]
failregex = ^\S+ AUTH_FAIL component=\S+ reason=\S+ ip=<HOST>\b
```

## 11. 备份与恢复

状态文件共三个，都在 `StateDirectory`（`/var/lib/ashdesk-server/`）：

| 文件 / 目录 | 内容 | 丢了会怎样 |
|---|---|---|
| `accounts.db.shards/` | 256 分片账号库目录（`manifest.bin` `ASHM`、`global.dat` `ASHG`、`shard_00..ff.dat` `ASHS`） | 所有用户的账号和同步数据没了 |
| `devices.db` | 设备 Ed25519 公钥钉住记录（只追加，每条 112 字节，带校验） | 号码 / 设备 ID 的归属丢失，别人可以重新抢注 |
| `server.key` | 服务器身份私钥种子 | 公钥变化，`--require-key` 客户端全部连不上 |

**写盘方式**：`accounts.db.shards/` 按邮箱 FNV-1a 哈希分为 256 个分片，每次仅对发生变更的脏分片及 `global.dat` 执行 `<文件>.tmp`、`fsync`、`rename` 原子写盘，未改动分片保持原样。启动时逐个校验 `manifest.bin`、`global.dat` 与存在的 `shard_XX.dat` 文件头、版本和 SHA-256 尾部，任何一项不对都**拒绝启动**（不会静默从空库开始）；若仅存在旧版单文件 `accounts.db`（`ASHA`），启动时会自动校验并迁移至 `accounts.db.shards/`。默认取消了 256 MiB 总库容量限制（除非显式设置 `--max-account-db-bytes`）。`devices.db` 启动时跳过损坏或不完整的记录。

**哪些操作立刻落盘**：注册、登录、刷新 token、登出、重置密码、修改密码、删除设备、写入 / 清空秘密信封、轮换配置密钥——这些在返回成功前已经写盘（实测：注册后立刻 `kill -9`，账号还在）。**同步写入有延迟**：设备记录 / 秘密 / 设置的 `PUT` 约 1 秒后才落盘（实测：`PUT` 返回 200 后立刻 `kill -9`，重启后该记录**不在**；等 2 秒再 `kill -9` 则在）；`last_seen_ms` 之类的“软状态”最多 5 分钟落一次。所以硬崩溃（断电、`kill -9`、OOM）最多丢约 1 秒的同步写入和 5 分钟的软状态；正常 `systemctl stop` 会先写完再退出。

**备份**：

```bash
d=/var/backups/ashdesk/$(date +%F)
install -d -m 700 "$d"
cp -a /var/lib/ashdesk-server/accounts.db.shards /var/lib/ashdesk-server/devices.db /var/lib/ashdesk-server/server.key "$d"/
```

`server.key` 是私钥，备份目录权限要收紧，不要和普通备份一起传到不受信任的地方。`DynamicUser` 下上面的路径要用 root 访问。

**恢复**：

```bash
systemctl stop ashdesk-server
rm -rf /var/lib/ashdesk-server/accounts.db.shards
cp -a "$d"/accounts.db.shards "$d"/devices.db "$d"/server.key /var/lib/ashdesk-server/
systemctl start ashdesk-server
ash_ctl show-server-key --file /var/lib/ashdesk-server/server.key   # 公钥应与备份前一致
```

`DynamicUser` 下复制进去的文件，属主要让新进程能读写（`chown -R` 到当前动态用户，或先 `systemctl start` 一次让 systemd 建好目录再覆盖文件）——这一步没有在 systemd 真机验证。

## 12. 排障

| 现象 | 原因与处理 |
|---|---|
| 启动打印“启动失败（请检查端口 … 是否被占用或权限不足）”，退出码 1，systemd 里反复重启 | 这条提示**不区分原因**：端口被占 / 权限不足，或者 **`accounts.db` 损坏、被截断、不是库文件**（实测都是同一句话）。先 `ss -lntup` 看端口，再前台用同样的参数运行；账号库有问题就从备份恢复，不要删库。 |
| 启动成功但启动行里 `Metrics=0` | `--metrics-port` 被占用或没给；这不是致命错误，只是监控不可用 |
| `send-code` 返回 503 `mail_unavailable` | 没配 `--smtp-server`、写成了主机名，或本机 MTA 没在监听。用 `ss -ltn` 看有没有 `:25` |
| 注册后收不到邮件 | MTA 的投递问题（SPF / DKIM / 垃圾箱），不在服务端 |
| 登录返回 429 | 来源 IP 每 60 秒 15 次，或同一邮箱连续失败后的退避；`retry_after_sec` 给出等待秒数 |
| 所有用户同时被 429 | 反代没把真实客户端地址传过来，限速按反代地址算（第 4 节） |
| 413 / 431 | 请求体或请求头超限；检查反代的 `client_max_body_size` 与请求本身 |
| 400 `bad_request` | 请求用了 chunked 编码；nginx 要开 `proxy_request_buffering on`（默认） |
| 还原备份后客户端 401 | `accounts.db` 比客户端晚，或 `server.key` 不是原来的那个 |
| `--require-key` 报“必须配合 --server-key”，退出码 2 | 没给服务器密钥，先用 `ash_ctl gen-server-key` 生成 |

## 13. 安全注意

- **账号 HTTP 只绑回环**，经 TLS 反代出去。同一台机器上的任何进程，都能经回环地址发来 `X-Real-IP` / `X-Forwarded-For` 并被信任；`--trusted-proxy` 只填你自己的反代。
- **监控口没有认证**，只绑回环；要让别的机器抓取，用防火墙限制来源或走内网。
- **秘密信封的 proof 是“可轮换的持有者凭据”，不是挑战应答**：覆盖一个已存在的秘密信封时，客户端发 `old_sec_proof_key`（32 字节，Base64 明文）和 `sec_proof_hmac = HMAC(old_sec_proof_key, "envelope:" + 新纪元)`，服务端只存 `SHA256(key)`。key 与 HMAC 在同一个请求里，所以谁拿到这个请求（再加上该账号有效的 access token），谁就能用同一对值提交**另一个**信封——这个重放用 `fix/secrets-envelope-proof` 分支上的 `DISABLED_` 测试复现过。已接受的设计取舍：不改线上协议；挑战应答要服务端换存公钥、两端同时改协议，成本与收益不成比例。边界：每次成功的 `PUT` 都把 verifier 换成新值，所以抓到一个**已成功**的请求没用（再用旧 key 提交任何内容都是 401 `proof_invalid`）；剩下的窗口是请求没有成功到达服务端（被丢弃、断网，或因纪元不符被拒）而旧 key 仍然有效。后果限于覆盖信封，是可用性与数据丢失而不是泄露明文：攻击者放进去的是他自己的信封（含恢复信封），用户的口令和恢复码都解不开它，能否从其他已解锁的设备重新上传取决于客户端（未核对）；`DELETE /api/v1/sync/secrets` 清空秘密要账号口令的 `auth_verifier`，那是真验证。运维上就是：账号 HTTP 必须经 TLS 反代，不要在反代或回环上记录请求体和 `Authorization` 头。
- **高级设置同步的信任扩展**：`/api/v1/sync/settings/advanced` 里放的是会话参数（会合服务器、中继、代理等）。持有配置密钥 `K_cfg` 的任一台设备都能改写它，进而让该账号下**其他设备**改连别的服务器或代理。这是端到端同步的固有性质，服务器看不到内容也无法阻止；账号里有不再信任的设备时，先删除该设备，再轮换配置密钥（`POST /api/v1/sync/rotate-cfg-key`）。
- **`server.key`、`--cluster-key`、`--license-key` 的值是机密**：命令行参数会出现在 `ps` 里，优先用 `--*-file` 形式，并把文件权限设为 `0600`。
- 服务端自己不做 TLS：UDP 信令 / 中继靠 Ed25519 签名加客户端端到端加密，TCP 443 是裸帧或经反代的 `wss://`；账号 HTTP 是明文，**必须**经 TLS 反代。
