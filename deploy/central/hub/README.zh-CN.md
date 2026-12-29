# DiagSpan Central `v0.3.1` Linux `amd64` 容器快速部署指南（外置 MySQL 8.4）

DiagSpan Central 是面向团队的集中式 Web 管理与 MCP 服务端，用于经用户授权的只读诊断。本部署包（`DiagSpan-Central-0.3.1-compose.tar.gz`，不含容器镜像）对应 **Docker Hub 镜像 `yufeiyohi/diagspan-central:0.3.1`** 与 GitHub Release [`v0.3.1`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.3.1)（当前 `Latest`），仅拉取预构建 Linux `amd64` 镜像并连接用户自建的**外置 MySQL 8.4**，无需现场构建镜像。

> **版本与文件说明**：
> - **DiagSpan Central（[`v0.3.1`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.3.1)）**：包含预构建 Linux `amd64` 镜像、本 Compose 配置包（`DiagSpan-Central-0.3.1-compose.tar.gz`，Release 中的 `SHA256SUMS.txt` 仅对应此压缩包）及离线升级包（`diagspan-update-0.3.1.run` 与 `diagspan-update-0.3.1.run.sha256`）。
> - **Windows 桌面端（[`v0.2.0`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.2.0)）**：Windows 客户端（`DiagSpan.Client.exe`，协议 v4 mTLS，可连接 Central `v0.3.1`）与不依赖 Central 的独立 Windows 服务端（`DiagSpan.Server.exe`）固定发布于 `v0.2.0`；下载 Windows EXE 请使用固定 `v0.2.0` 链接，切勿使用 `/releases/latest/download`。
> - **从 `v0.3.0` 离线升级与回滚**：`diagspan-update-0.3.1.run` 仅适用于 Linux `amd64` 下**外置 MySQL + 单 `central` 服务 + 既有独立反向代理**部署，运行前请通过独立可信渠道核对整包 SHA-256，详见 [deploy/central/update/README.zh-CN.md](https://github.com/yufeiyohi/diagspan/blob/v0.3.1/deploy/central/update/README.zh-CN.md)（回滚仅恢复应用镜像与 `compose.yaml`，不会自动回退数据库）。

---

## 前置条件

- Linux 主机，已安装 Docker Engine、Docker Compose `>= 2.24.4`（`compose.edge.yml` 依赖 `!reset`）与 `openssl`。
- 已就绪的**外置 MySQL 8.4**（支持 TLS 连接，且容器通过默认外联网络 `central_egress` 可达）。
- 一个真实局域网域名（下文以 `central.lan.example` 为例），浏览器和 Windows 终端均能解析到本机局域网 IP。
- 专用 Edge 网桥子网 `172.30.240.0/29` 空闲（若冲突，请在 `.env` 中同步调整 `CENTRAL_EDGE_SUBNET`、`CENTRAL_EDGE_IPV4` 与 `CENTRAL_EDGE_CENTRAL_IPV4`）。

---

## 1. 解压部署包并初始化 `.env`

归档内**没有外层目录**，请先新建空目录再解压：

```bash
mkdir -p /opt/diagspan-central
tar -xzf DiagSpan-Central-0.3.1-compose.tar.gz -C /opt/diagspan-central
cd /opt/diagspan-central

cp .env.example .env
chmod 600 .env
```

默认 `.env.example` 已设置 Linux 叠加栈：
`COMPOSE_FILE=compose.yaml:compose.mtls.override.yml:compose.edge.yml`，设备证书目录为 `./certs/device`，Web 证书目录为 `./certs/web`。

---

## 2. 在外置 MySQL 8.4 创建数据库与最小权限账号

在外置 MySQL 8.4 上执行（将 `192.0.2.10` 替换为运行 Central 容器的实际来源主机 IP 或精确网段，将 `<STRONG_MYSQL_PASSWORD>` 替换为强密码，避免包含未转义分号 `;`）：

```sql
CREATE DATABASE IF NOT EXISTS diagspan_central
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE USER 'diagspan_app'@'192.0.2.10'
  IDENTIFIED BY '<STRONG_MYSQL_PASSWORD>';

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES
  ON diagspan_central.* TO 'diagspan_app'@'192.0.2.10';
```

- 仅授予 `diagspan_central.*` 所需权限，切勿授予 `ALL PRIVILEGES`、`DROP` 或 `*.*`。
- 首次启动时 `CENTRAL_INIT_SCHEMA=true` 会幂等创建表结构。
- 在 `.env` 中配置连接串并强制启用 `SslMode=VerifyFull`（使用单引号包裹，防止密码中的 `$` 被 Compose 插值）：

```dotenv
CENTRAL_MYSQL_CONNECTION_STRING='Server=mysql.lan.example;Port=3306;Database=diagspan_central;User ID=diagspan_app;Password=<STRONG_MYSQL_PASSWORD>;SslMode=VerifyFull;'
```

> 若 MySQL 使用企业私有 CA 签发的证书，请将 CA 公钥 PEM 只读挂载进 `central` 容器，并在连接串末尾追加 `SslCa=/etc/ssl/certs/mysql-ca.pem;`。

---

## 3. 生成本地管理员密码哈希（隐藏输入 + stdin + 单引号）

切勿将明文密码直接写在命令行参数或历史记录中。使用隐藏读取并通过 `stdin` 传给镜像内置 `hash-password` 命令：

```bash
read -r -s -p "Admin password: " ADMIN_PW && echo
printf '%s\n' "$ADMIN_PW" | docker run --rm -i yufeiyohi/diagspan-central:0.3.1 hash-password
unset ADMIN_PW
```

将输出的哈希写入 `.env`，并务必使用**单引号**包裹：

```dotenv
CENTRAL_LOCAL_ADMIN_USERNAME=admin
CENTRAL_LOCAL_ADMIN_PASSWORD_HASH='<paste-hash-here>'
```

---

## 4. 生成设备 v4 mTLS 自签 PEM 证书并设置 `app`（UID `1654`）权限

设备端证书用于 Windows v4 客户端核对服务端 `SPKI SHA-256` 指纹。生成非 CA、RSA >= 2048、`serverAuth` EKU 且包含域名 SAN 的自签 PEM 证书与未加密私钥，并赋予容器非 `root` 运行用户 `app`（UID/GID `1654`）最小读取权限：

```bash
mkdir -p ./certs/device ./certs/web

openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 3650 \
  -keyout ./certs/device/server.key \
  -out ./certs/device/server.pem \
  -subj "/CN=central.lan.example" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:central.lan.example"

sudo chown -R 1654:1654 ./certs/device
sudo chmod 0550 ./certs/device
sudo chmod 0444 ./certs/device/server.pem
sudo chmod 0400 ./certs/device/server.key
```

- `.env.example` 已默认配置：
  - `CENTRAL_DEVICE_CERTS_HOST_DIR=./certs/device`
  - `CENTRAL_DEVICE_CERT_PATH=/var/lib/diagspan-central/certs/server.pem`
  - `CENTRAL_DEVICE_KEY_PATH=/var/lib/diagspan-central/certs/server.key`
- **务必长期保留 `./certs/device` 中的证书与私钥**；重建或替换会导致已绑定的 Windows 客户端触发服务端指纹变更拦截。

---

## 5. 准备独立的 Web HTTPS 证书（`./certs/web`）

**不要与设备自签证书混用。** 请将浏览器/内网 CA 信任的完整证书链与未加密私钥放入 `./certs/web/`（SAN 必须包含真实局域网域名 `central.lan.example`）：

```bash
# 请先将 fullchain.pem 与 privkey.pem 复制到 ./certs/web/
sudo chown root:root ./certs/web/fullchain.pem ./certs/web/privkey.pem
sudo chmod 0644 ./certs/web/fullchain.pem
sudo chmod 0600 ./certs/web/privkey.pem
```

---

## 6. 配置 SNI 域名、局域网 IP 与密钥保留约定

1. 将 `edge/nginx.conf` 中的全部 `central.example.test` 替换为你的真实局域网域名（`stream` SNI 映射与 `http` `server_name` 须保持一致）：

   ```bash
   sed -i 's/central\.example\.test/central.lan.example/g' edge/nginx.conf
   ! grep -Fq 'central.example.test' edge/nginx.conf && echo "SNI updated"
   ```

2. 在 `.env` 中将 `CENTRAL_EDGE_BIND_IP` 改为本机实际局域网 IPv4（默认 `127.0.0.1` 仅回环监听；绑定局域网 IP 时须通过主机或边界防火墙将 `TCP/443` 严格限制在授权运维与终端网段）：

   ```dotenv
   CENTRAL_EDGE_BIND_IP=<your-lan-ipv4>
   ```

3. **保留既有密钥与数据卷**：Docker 卷 `central_dp_keys` 保存 ASP.NET Core DataProtection 密钥（用于加密认证 Cookie 与 CSRF 保护），`./certs/device` 保存设备端身份私钥。**维护、重启或升级期间切勿执行 `docker compose down -v`，也不要删除已有数据卷或证书目录。**

---

## 7. 校验配置、拉取镜像、启动与验证

在部署目录中依次执行（自动读取 `.env` 中的 `COMPOSE_FILE`）：

```bash
docker compose config --quiet
docker compose pull
docker compose up -d --no-build
docker compose ps
```

进一步验证 Nginx 配置与 HTTPS `/health`（使用真实域名与受信任 CA，**切勿使用 `-k` 跳过 TLS 校验**）：

```bash
docker compose exec edge nginx -t

curl --fail --cacert /path/to/lan-root-ca.pem \
  --resolve central.lan.example:443:<your-lan-ipv4> \
  https://central.lan.example/health
```

> 若系统信任库已安装该 CA，可省略 `--cacert /path/to/lan-root-ca.pem`。

### 核验边界（切勿误把容器状态当作端到端可用）

- `docker compose ps` 中 `central` 显示 `healthy` **仅证明**容器内 `127.0.0.1:8080/health` 可响应且外置 MySQL 可执行 `SELECT 1`；**不证明**浏览器信任 Web 证书、LDAPS 已通或 Windows 终端 mTLS 握手成功。
- `edge` 的容器健康检查**仅检测** `/var/run/nginx.pid` 进程存活，**不验证** TLS 证书链、SNI 分流或后端转发正常。
- 确认 `docker compose ps` 中仅有 `edge` 映射了 `443` 端口且 `central` 未发布任何宿主机端口。
- 投产前请完成两项实测：① 浏览器访问 `https://central.lan.example` 使用管理员账号登录；② 使用 Windows `v0.2.0` 客户端连接 `central.lan.example:443`（或直连端口），完成 SPKI 指纹核对、人工审批与重连。

---

## 8. 已有反向代理 / 443 冲突与 Raw TCP v4 说明

- **443 端口冲突**：若宿主机已运行 Nginx、Caddy、Traefik 或 Apache 并占用 `443` 端口，`edge` 无法绑定同一 `<IP>:443`。
- **Raw TCP v4 协议边界**：Windows `v0.2.0` 客户端使用**原始 TCP 上的 DiagSpan 协议 v4 mTLS**（非 HTTP/HTTPS，且**不接受** PROXY protocol 头）。常规七层（L7）HTTP/HTTPS 反向代理无法终止或转发设备 mTLS 连接。
- **可选方案**：
  1. **保留单端口 `edge`**：为 `CENTRAL_EDGE_BIND_IP` 分配宿主机上另一块空闲局域网 IPv4，或修改 `CENTRAL_EDGE_PORT` 为空闲端口（如 `8443`）。
  2. **复用现有 HTTPS 反代 + 独立 8443 Raw TCP 端口**：先安全移除 `edge`（**切勿加 `-v`**）：
     ```bash
     docker compose rm -sf edge
     ```
     将 `.env` 中 `COMPOSE_FILE` 改为 `compose.yaml:compose.mtls.override.yml`，设置 `CENTRAL_MTLS_BIND_IP=<your-lan-ipv4>` 让 Windows 客户端直连 `TCP/8443`（或由前置四层代理做纯 TCP/SNI 透传且关闭 `proxy_protocol`），现有 HTTPS 反代则将 Web/API/MCP 转发至 `127.0.0.1:8080`（若反代不经回环连接，请在 `.env` 中设置 `CENTRAL_PROXY_KNOWN_PROXY`）。
- **单端口 `edge` 模式补充说明**：
  - 设备流量剥离内部 PROXY protocol 后以原始字节透传至 `central:8443`，因此 Central 看到的设备来源 IP 为 `CENTRAL_EDGE_IPV4`（默认 `172.30.240.2`）而非终端真实局域网 IP；请勿依赖 IP CIDR 自动分组推荐，改由管理员手动分组。
  - 若有不发送 TLS ALPN 的 HTTP/MCP 客户端需共用 443，请参考 `edge/nginx.conf` 中的 Split-SNI 注释段改用双域名分流。

---

## 9. Web 系统设置（运行参数 / 设备服务 / LDAP）

Central 支持管理员通过 Web 管理页（`GET`/`PUT /api/admin/system-settings`）查看并覆写部分可运维配置，持久化保存在外置 MySQL 的 `central_system_settings` 单例表中（不读写 `.env`）：

- **权限边界**：
  - 所有 `admin` 角色（含 LDAP 管理员与本地应急管理员）可查看系统设置，并修改**运行参数**（会话超时、登录限流、诊断超时与冷却）和**设备 mTLS 服务参数**（启用开关、审批超时、会话时长、断线宽限）。
  - 仅**本地应急管理员**（`provider=local`）可修改 **LDAP 配置**或执行**重置回启动环境默认值**（`reset: true`）。
- **生效方式**：
  - **运行参数与 LDAP**：保存成功后即时热生效（新会话超时仅作用于后续新登录）。启用 LDAP 仅允许 `ldaps://` 且仍沿用容器启动环境中的 OpenLDAP TLS 校验策略（`LDAPTLS_REQCERT=demand` 及只读挂载的 CA 证书）。
  - **设备 mTLS 服务**：修改后不会中断当前在线设备，将在下一次重启 `central` 容器（`docker compose restart central`）时生效；开启前须确保 `./certs/device` 已预置有效证书与私钥。
- **凭据加密与恢复**：
  - 通过 Web 保存的 LDAP 绑定密码使用 ASP.NET Core DataProtection（依赖持久化卷 `central_dp_keys`）加密后再写入数据库，不会以明文落库；修改 LDAP `serverUrl` 或 `bindDn` 时必须重新输入密码或显式清空，且不会把 `.env` 中的旧密码转发到新地址。
  - 若 `central_dp_keys` 丢失导致密文无法解密，LDAP 认证将自动 fail-closed 停用，本地应急管理员仍可登录 Web 替换密码或重置配置以恢复服务。
- **仅部署期配置（不可在 Web 查看或修改）**：数据库连接串、监听端口与地址、反向代理信任配置、证书与 CA 路径、本地应急管理员账号与密码哈希均仅由 `.env` 与 Compose 控制，不在 Web 暴露。
