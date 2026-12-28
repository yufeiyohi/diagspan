# DiagSpan Central `0.3.x` 离线升级与回滚运维手册

**适用范围**：仅适用于使用 `compose.yaml` 与 `.env`、外置 MySQL 及既有独立 Nginx 反向代理的 Linux `amd64` 单 `central` 服务离线升级与回滚（详细前提与排除项见下文）。

> **示例说明**：下文中的版本号（`0.3.0` → `0.3.1`）、文件名（`diagspan-update-0.3.1.run`）及目录（`/docker/diagspan`）均**仅为操作示例**。实际运维请始终使用经正式批准发布的离线升级包，并按现场实际部署目录与目标版本替换。

## 离线升级与回滚操作步骤

以下示例以 `/docker/diagspan` 作为部署目录（含 `compose.yaml` 与 `.env`，请替换为实际部署目录），假设升级包已上传至该目录。

### 1. 执行前备份与窗口确认

- **先由运维独立备份**：升级前务必先完成外置 MySQL 备份，并妥善备份 DataProtection 密钥卷（`central_dp_keys`）、设备/TLS 证书及 `.env`（切勿打印或外泄凭据）。
- **变更窗口与防并发**：重建 `central` 容器会造成短暂服务中断，既有登录态与活跃会话**可能**受到中断。执行期间禁止并发修改 `compose.yaml`/`.env` 或并发运行升级/回滚。

### 2. 核对整包 SHA-256（运行前必做）

将单个 `.run` 升级包放入实际部署目录后，**运行前**必须计算整包 SHA-256，并与**独立可信渠道**获取的摘要逐位核对一致（包内载荷校验仅用于防文件损坏，不能替代发布者签名）：

```bash
cd /docker/diagspan  # 示例目录，请替换为实际部署目录
sha256sum diagspan-update-0.3.1.run
# 若同时持有独立核验过的摘要文件，可在同目录执行：
# sha256sum -c diagspan-update-0.3.1.run.sha256
```

### 3. 预检与执行升级

```bash
cd /docker/diagspan  # 示例目录，请替换为实际部署目录
bash diagspan-update-0.3.1.run --check  # 可选：只读预检，不修改文件或 Docker 状态
bash diagspan-update-0.3.1.run          # 执行离线升级
```

### 4. 升级后验收与保留项

确认容器运行正常、回环 `/health` 返回 HTTP `200` 且 JSON 含 `{"status":"healthy"}`，并通过既有 Nginx 登录 Web UI 验证核心功能：

```bash
cd /docker/diagspan  # 示例目录，请替换为实际部署目录
docker-compose -f compose.yaml ps       # 若无独立 docker-compose，改用：docker compose -f compose.yaml ps
curl -fsS http://127.0.0.1:8080/health  # 若自定义了本机回环映射端口，请将 8080 替换为实际端口
```

- **务必保留回滚所需全部文件**：保留旧版镜像（如 `yufeiyohi/diagspan-central:0.3.0`）、本次使用的 `.run` 包，以及部署目录下的隐藏目录 **`.diagspan-updates/`**（保存 `compose.yaml` 备份与升级状态，切勿删除或清理）。

### 5. 手动回滚与中断恢复

如需回滚，或升级/回滚中途异常中断后需要恢复，请在原部署目录使用**与最近一次升级严格匹配的 `.run` 包**执行：

```bash
cd /docker/diagspan  # 示例目录，请替换为实际部署目录
bash diagspan-update-0.3.1.run --rollback
```

## 详细说明与运行边界

### 适用前提与排除项

- **适用部署**：已运行的**外置 MySQL + 既有独立 Nginx 反向代理**单服务部署目录（含 `compose.yaml` 与 `.env`，且 `compose.yaml` 仅定义 `services.central`、4 空格字面量 `image: yufeiyohi/diagspan-central:0.3.x`、回环端口映射如 `127.0.0.1:8080:8080`，不含 `build:`）。
- **关于 `.env` 中的 `COMPOSE_FILE`**：升级器固定显式传入 `-f compose.yaml`，因此 `.env` 中即使写有 `COMPOSE_FILE` 也会被忽略，不会仅因存在该字段而被排除。
- **明确排除**：实际运行中的内置 MySQL（`compose.yml`）部署，或**实际运行中的多服务/多文件叠加栈**（如叠加运行 `compose.mtls.override.yml`、`compose.edge.yml` 等多文件栈）。
- **主机环境**：Linux `amd64`（`x86_64`）本机 Unix Socket Docker 守护进程（须为 `default` 上下文）；兼容 CentOS 7（Bash `4.2+`，系统 `python2.7` 或 `python3` `3.6+`）；优先使用独立 `docker-compose`（如 `v2.40.3`）配合 `-f compose.yaml`，不可用时自动回退至 `docker compose` 插件。

### 升级动作与数据保护

- **仅作用于 `central`**：校验并加载内嵌镜像后执行 `up -d --no-build --pull never --no-deps central`，**不执行** `docker pull`、`down`、`prune` 或删除数据卷。
- **最小化文件改动**：仅替换 `compose.yaml` 中唯一的 `image: yufeiyohi/diagspan-central:0.3.x` 行；完整保留既有镜像标签、`central_dp_keys`、证书、Nginx、网络与 `.env`（不修改、不复制、不打印 `.env`，仅记录 `.env` 的 SHA-256 哈希）。
- **保留隐藏目录 `.diagspan-updates/`**：升级器在部署目录下维护 `0700` 权限的隐藏目录 `.diagspan-updates/`，用于保存 `0600` 权限的 `compose.yaml` 备份与状态记录。自动/手动回滚及中断恢复均依赖该目录，运维清理时切勿删除。

### 回滚与数据库边界

- **仅限确认向后兼容的发布**：离线包仅用于经正式批准且明确确认可安全回滚的 `0.3.x` 增量升级。
- **不自动降级数据库**：`--rollback` 仅恢复 `compose.yaml` 并切回保留的旧镜像，**不会**恢复或降级外置 MySQL；新版本新增的兼容表结构或设置会留在库中。如确需回退数据库状态，请在停服后单独恢复升级前数据库备份。

## 故障排查与退出码

| 退出码 | 含义 | 处理建议 |
| --- | --- | --- |
| `0` | 成功（升级、预检、回滚，或已运行目标校验版本时的幂等重跑） | 正常完成 |
| `1` | 安全/预检拒绝，或升级失败后**自动回滚成功**（原版本已恢复健康） | 按错误提示修正后重试；切勿删除隐藏目录 `.diagspan-updates/`、旧镜像或 `.run` 包 |
| `2` | 命令行参数不受支持 | 仅支持无参数、`--check`、`--rollback`、`--help` |
| `3` | 自动或手动回滚未能恢复原版本健康 | 排查 Docker/MySQL/配置异常后重跑 `--rollback`；必要时结合 `.diagspan-updates/` 备份与数据库备份人工恢复 |

**常见拒绝（fail-closed）场景**：
- 来源版本不匹配，或本地目标标签与包内镜像冲突。
- 运行中容器与 `compose.yaml`/`.env` 存在配置漂移，或检测到实际运行中的多服务/多文件叠加栈。
- 升级后外部手动修改了 `compose.yaml` 或 `.env`。
- 检测到上次升级或回滚未完成/异常中断（须先使用对应 `.run` 包执行 `--rollback` 恢复）。

## 维护者打包说明

- **环境要求**：从仓库根目录运行，Python `3.9+`，本地 Docker Engine API 须支持 `docker save --platform`（API `>= 1.48`）。
- **本地镜像前提**：目标 Linux `amd64` 镜像（示例 `yufeiyohi/diagspan-central:0.3.1`）已存在于本地，且包含正确的 OCI 标签（`org.opencontainers.image.version`、40 位小写十六进制 `org.opencontainers.image.revision`、`org.opencontainers.image.source=https://github.com/yufeiyohi/diagspan`）。
- **打包命令**（要求严格递增的 `0.3.x` 并显式传入 `--rollback-compatible`；不打标签、不推送、不发布，不覆盖已有文件）：
  ```bash
  python3 deploy/central/update/package.py \
    --from-version 0.3.0 --to-version 0.3.1 \
    --rollback-compatible --output-dir ./dist
  ```
  生成 `diagspan-update-0.3.1.run` 及同目录 `.run.sha256` 摘要文件（请通过独立可信渠道向运维分发摘要）。
- **单元测试**：
  ```bash
  python3 -m unittest discover -s deploy/central/update -p 'test_*.py'
  ```
