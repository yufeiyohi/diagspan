# DiagSpan Central 离线试点运维手册（Linux amd64）

本目录为 **DiagSpan Central 离线试点版本（Linux amd64）** 的只读发布包，仅支持内置 MySQL 8.4，不依赖外网、镜像仓库或现场构建。

---

## 1. 运行前提与交付物完整性校验

### 环境与权限前提
- Linux `x86_64`（`amd64`），**rootful Docker**（使用默认本地 Unix Socket，如 `/var/run/docker.sock`），Docker Compose `>= 2.24.4`（Edge 叠加配置依赖 `!reset`），Python `3.10+`（仅标准库），**`openssl` CLI 3.x**，以及标准校验命令（`sha256sum`、`tar`）。
- 发布包父目录（如新建的 `root` 属主目录 `/opt/diagspan-releases`）与解压后的各版本目录须由 `root` 拥有，发布目录对非 `root` 用户保持不可写（只读/不可变），**切勿修改解压后的发布目录内容**。
- 运行状态目录 `--state` 须为**简单的私有 `root` 属主绝对路径**（例如 `/var/lib/diagspan-pilot`，权限 `0700`），路径中**不得包含空格、`$`、`#`、`:`（冒号）等特殊字符**。
- 专用 Edge 网桥子网 **`172.30.240.0/29`** 必须空闲，不得与主机现有网卡、Docker 网络或局域网路由冲突。

### 两步离线校验与解压（执行任何代码前必做）
1. **解压 `tar` 与运行任何代码之前**，先将归档校验文件与独立可信渠道获取的摘要核对并校验归档：
   ```bash
   sha256sum -c DiagSpan-Central-0.3.0-pilot.1-linux-amd64.tar.sha256
   ```
2. 校验通过后，解压到新建的 `root` 属主目录 `/opt/diagspan-releases`，进入对应的精确版本目录，并在执行 `pilot.py` 前校验目录内全部交付文件：
   ```bash
   sudo install -d -m 0755 -o root -g root /opt/diagspan-releases
   sudo tar -xf DiagSpan-Central-0.3.0-pilot.1-linux-amd64.tar -C /opt/diagspan-releases
   cd /opt/diagspan-releases/DiagSpan-Central-0.3.0-pilot.1-linux-amd64
   sha256sum -c SHA256SUMS
   ```
确认全部显示 `OK` 且 `release.json` 中的版本与 `diagspan-pilot/*:<hex16>` 镜像别名一致。所有 Compose 服务均固定精确别名并配置 `pull_policy: never`，离线运行不会拉取或构建镜像。

---

## 2. 运维命令

所有命令均在**解压后的版本目录**下以 `root` 执行：

### 首次安装（以下两种方式二选一）

> **安装前提与限制**：本试点仅支持**单个本地管理员账号**；首次 `install` 必须使用**空的 `--state` 目录**与**全新的 `--project` 名称**。**若安装中途失败，切勿重复覆盖安装或删除数据卷/配置**，请原样保留状态目录、容器/卷与终端输出以便排查。

- **方式 A：本机回环试点安装**（仅 `--bind 127.0.0.1` 与 `--host localhost` 时默认生成本地自签名 Web 证书）：
  ```bash
  sudo python3 -B pilot.py --state /var/lib/diagspan-pilot --project dsname \
    install --host localhost --port 443 --bind 127.0.0.1 --admin admin
  ```
- **方式 B：非回环显式 IP 安装**（**必须**提供 `--web-certs` 绝对路径目录，内含 `fullchain.pem` 与 `privkey.pem`）：
  ```bash
  sudo python3 -B pilot.py --state /var/lib/diagspan-pilot --project dsname \
    install --host central.example.test --port 443 --bind 198.51.100.10 \
    --admin admin --web-certs /etc/diagspan/web-certs
  ```

> **密码输入安全**：日常运维请**省略 `--password-stdin`**，程序将通过交互式 `getpass` 隐藏输入初始管理员密码。`--password-stdin` 仅保留给受控安全管道场景使用，**严禁使用 `echo` 传递或在终端命令行中输入明文密码**。

### 状态、备份、升级与回滚

```bash
# 查看运行状态与健康状态
sudo python3 -B pilot.py --state /var/lib/diagspan-pilot --project dsname status

# 创建备份（升级或维护前必做）
sudo python3 -B pilot.py --state /var/lib/diagspan-pilot --project dsname backup

# 升级（保留旧版本目录，切换到“新版本”解压目录后执行）
cd /opt/diagspan-releases/DiagSpan-Central-0.3.0-pilot.2-linux-amd64
sudo python3 -B pilot.py --state /var/lib/diagspan-pilot --project dsname upgrade

# 回滚（回退至上一保留版本，见第 5 节限制）
sudo python3 -B pilot.py --state /var/lib/diagspan-pilot --project dsname rollback
```

### 安装与升级后健康验证
执行 `status` 确认所有服务健康，并使用对应 CA 证书校验 `/health`（禁止使用 `-k` 跳过 TLS 校验）：
```bash
# 方式 A（回环 --host localhost）验证命令
sudo curl --http1.1 --fail \
  --cacert /var/lib/diagspan-pilot/certs/web/fullchain.pem \
  --resolve localhost:443:127.0.0.1 \
  https://localhost/health

# 方式 B（非回环显式 IP）验证示例：请替换为实际绑定 IP 与受信任的企业根 CA 证书
ENTERPRISE_ROOT_CA="/path/to/enterprise-root-ca.pem"
PILOT_HOST="central.example.test"
PILOT_BIND_IP="198.51.100.10"
curl --http1.1 --fail --cacert "$ENTERPRISE_ROOT_CA" \
  --resolve "${PILOT_HOST}:443:${PILOT_BIND_IP}" \
  "https://${PILOT_HOST}/health"
```

---

## 3. Web 证书、设备证书与内置 MySQL 初始化

- **Web HTTPS 证书（Edge 443）**：
  - 安装时外部 `--web-certs` 目录中的证书会被**复制到 `--state` 私有状态目录**中，不修改只读发布目录。
  - 叶证书的 **SAN 必须与 `--host` 完全匹配**；证书链必须被访问端与宿主机信任（含企业内部根 CA 时需完整提供链路并提前部署信任）。
  - 私钥文件 `privkey.pem` 必须为**未加密私钥**（无口令短语）且严格限制权限（`root` 属主、`0600`，禁止其他用户读取）。
- **设备 v4 mTLS 证书与密钥卷**：
  - `central` 容器以非 `root` UID `1654` 运行，设备 mTLS 证书存储在 `--state` 内并仅对运行所需权限可读；ASP.NET Core DataProtection 密钥保存在 Docker 卷 `central_dp_keys` 中。
- **内置 MySQL 8.4**：
  - 本试点仅使用内置 MySQL 8.4（部署于 `internal: true` 内部网络，不对外发布 3306 端口）。首次 `install` 离线加载 `images.tar.gz` 并自动初始化数据库凭据、管理员密码哈希与库表结构。

---

## 4. 备份内容与安全恢复（仅恢复至新建空库）

### 备份位置与保密要求
执行 `backup` 后，备份保存在 `STATE/backups/<stamp>/`（实际时间戳目录由运行结果输出），目录包含：
- `SHA256SUMS`（备份目录完整性校验清单）
- `database.sql`（内置 MySQL 逻辑导出）
- `config-certs.tar.gz`（状态配置与证书归档）
- `dp-keys.tar.gz`（DataProtection 密钥归档）
- `manifest.json`（备份元数据清单）

> **高度敏感警告**：备份目录包含**明文凭据、私钥与保护密钥**。请仅保存在受控私有存储中，离线归档前必须加密，**严禁上传至公有云盘或不受信任位置**。

### 安全恢复演练（仅导入新建空测试库，严禁直接覆盖生产库）
以下示例中的路径与网络名仅为示意，执行前请替换为实际备份目录、临时凭据文件路径与隔离测试网络名：
1. 在当前版本目录读取 `release.json` 中的精确离线 MySQL 镜像别名，并先校验备份目录完整性：
   ```bash
   BACKUP_DIR="/var/lib/diagspan-pilot/backups/REPLACE_WITH_STAMP"
   BACKUP_SQL="$BACKUP_DIR/database.sql"
   MYSQL_IMAGE="$(python3 -B -c 'import json; print(json.load(open("release.json"))["images"]["mysql"])')"
   (cd "$BACKUP_DIR" && sha256sum -c SHA256SUMS)
   ```
2. 准备独立的隔离测试网络、**全新的空 MySQL 8.4 测试库**（例如 `diagspan_central_restore_test`）以及 `0600` 权限的临时 MySQL 客户端凭据文件 `restore.cnf`（`[client]` 段内含 `host`、`user`、`password`）。
3. 使用 `--pull never` 与 `-i`（`docker run` 使用 `-i`，不使用 `-T`）将 `$BACKUP_SQL` 导入该新建空测试库：
   ```bash
   RESTORE_NET="diagspan_restore_net"
   RESTORE_CNF="/run/diagspan-restore/restore.cnf"
   NEW_DB="diagspan_central_restore_test"

   docker run --rm -i --pull never \
     --network "$RESTORE_NET" \
     -v "${RESTORE_CNF}:/run/secrets/restore.cnf:ro" \
     "$MYSQL_IMAGE" \
     sh -ec 'exec mysql --defaults-extra-file=/run/secrets/restore.cnf "$1"' _ "$NEW_DB" \
     < "$BACKUP_SQL"
   ```
4. 在新建测试库中核对关键表与记录数无误，再按变更流程切换并执行 `status` 与 `/health` 校验。

---

## 5. 升级与回滚限制

- **保留新旧两个不可变版本目录**：升级与回滚期间须同时保留旧版本与新版本两个只读发布目录；**严禁执行 `docker compose down -v`**（会永久销毁 MySQL 数据卷与 DataProtection 密钥卷）。
- **要求完全一致的 MySQL 镜像别名与兼容 Schema**：本试点包的 `upgrade` / `rollback` 要求新旧版本使用**完全相同的 MySQL 镜像别名**，且**运维人员必须在执行 `upgrade` 前自行确认数据库 Schema 兼容**；本工具不提供自动数据库版本升级或不可逆 Schema 升降级。若存在不兼容的 Schema 变更，回滚前必须停止服务并将升级前备份恢复至**新的空数据库**中。
- 升级或回滚时请沿用原 `--state` 目录中的设备 mTLS 证书，避免破坏已审批终端的 SPKI 指纹信任。

---

## 6. 后续事项：企业 AD（LDAPS）

- 本离线试点默认仅启用单个本地管理员账号，**本次试点包不包含且未验证企业 AD / LDAPS 联调**。
- 后续阶段如需接入企业 AD，需在目标目录环境中单独规划与验证：严格使用 `ldaps://`（636 端口）、挂载企业根 CA PEM 并校验服务器证书（Linux 进程启动环境要求 `LDAPTLS_REQCERT=demand` 与对应 `LDAPTLS_CACERT`）、配置只读绑定账号以及基于直接 `memberOf` 的精确安全组 DN 映射。

---

## 7. Windows v4 客户端接入与单端口 443 / ALPN / CIDR 说明

- **Windows v4（v0.2.0）分批接入**：终端首次接入需人工核对服务端 SPKI SHA-256 指纹并在 Web 控制台审批。服务端默认最多允许 **16 个并发待审批请求**（仅限制待审批队列，不限制已批准在线设备数），请按每批 **5–8 台**分波次接入审批。
- **单端口 443 与 ALPN 分流**：Edge 在 `:443` 基于 SNI + ALPN 执行默认拒绝（fail-closed）路由——携带 `h2` / `http/1.1` ALPN 的请求转发至 Web/API/MCP；无 ALPN 连接在剥离内部 PROXY protocol 后以原始 mTLS 字节透传至 `central:8443`；未知/缺失 SNI 或未知 ALPN 直接拒绝。
- **非 ALPN HTTP/MCP 客户端**：单域名模式下，不发送 TLS ALPN 的 HTTP 或 MCP 客户端会被路由至设备 mTLS 端口而失败；如需兼容此类客户端，需在后续部署中改用独立双域名架构，不要直接修改只读发布目录。
- **CIDR 推荐局限**：单端口 443 Edge 模式下，v4 mTLS 透传不携带 PROXY protocol，Central 记录的设备来源 IP 为 Edge 内部固定 IP（`172.30.240.2`）而非终端真实局域网 IP。请**勿依赖 IP CIDR 自动推荐分组**，应由管理员手动路由或分配设备分组。
- **网络边界**：绑定非回环 IP 时，务必通过主机或边界防火墙将 `TCP/443` 严格限制在授权运维与受管终端网段内。
