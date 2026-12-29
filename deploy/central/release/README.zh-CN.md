# DiagSpan Central `0.3.x` 维护者发布指南

本指南说明如何通过 `.github/workflows/central-release.yml` 在 `yufeiyohi/diagspan` 安全发布 DiagSpan Central（Linux `amd64`）Docker Hub 镜像与 GitHub 正式 **Latest** Release。分支推送仅执行构建、测试与打包校验，不会推送镜像或创建 Release；独立的 Windows `v0.2.0` 发行版保持不变。

## 1. 打标签前必须完成的前置条件（缺一不可）

在推送任何 `v0.3.*` 标签前，维护者必须逐项确认以下全部条件：

1. **受保护环境与精确标签放行规则（必需）：**
   - 确认仓库已配置受保护 GitHub Environment **`central-dockerhub`**，且其部署分支/标签策略（`branch_policy` / **Deployment branches and tags**）**精确允许本次待发布的数字标签**（如假设的未发布示例标签 `v0.3.99`），不要使用宽泛通配规则提前放行未评审标签。
   - **建议**按需为 `central-dockerhub` 配置 Required reviewers（`required_reviewers`）；仅在已配置审批人时，`publish` 才会在写入前暂停等待人工批准。
2. **环境 Secret 已就绪（必需）：**
   - 确认 `central-dockerhub` 环境中已配置有效的 **`DOCKERHUB_TOKEN`** Secret（若未配置，写阶段会在任何外部写入前直接失败）。
   - 严禁将凭据写入 `.env`、仓库文件、提交信息或日志。
3. **版本、离线升级策略与文档对齐：**
   - `src/DiagSpan.Central/DiagSpan.Central.csproj` 中的 `Version`、`InformationalVersion` 与 `web/central/package.json` 必须一致且为严格数字 `0.3.x`（如假设示例 `0.3.99`）；`AssemblyVersion` 与 `FileVersion` 对应带末尾 `.0`（如 `0.3.99.0`）。
   - 已人工评审并显式更新 `deploy/central/release/upgrade-policy.json`：目标 `version` 精确匹配本次版本，`from` 为严格递增的前序 `0.3.x`（如假设示例 `0.3.98` → `0.3.99`），且显式声明 `"rollback_compatible": true`（工作流绝不自动推断回滚兼容性，过期或缺失策略将直接阻断）。
   - `web/central/src/releaseNotes.ts` 已包含精确匹配的 `platform: 'Central'`、`prerelease: false` 正式双语条目。
   - 根目录固定版本说明（`README.md`、`README.zh-CN.md`）以及 `deploy/central/hub/README.zh-CN.md` 等随包文档中的版本号与固定链接均已同步更新并核对无误。
4. **分支 CI 已通过且目标标签/镜像不存在：**
   - 目标提交已在分支推送中完整通过 `Central CI and release` 的 `build` 任务（含 `.NET`、Web UI、`pilot`/`hub`/`update`/`release` 测试、非 root 镜像烟测、Compose 与离线 `.run` 打包及双语说明渲染）。
   - 确认 Docker Hub 不存在 `yufeiyohi/diagspan-central:<version>`，且 GitHub 不存在对应 `v<version>` 的正式 Release 或 Draft（工作流拒绝覆盖）。

## 2. 打标签与发布

1. 推送标签前先确认目标提交 SHA、版本号与 4 个预期发布资产无误，然后在已通过分支 CI 的新提交上创建并推送**新的**精确匹配附注标签（以下 `v0.3.99` 仅为假设的未发布示例标签，请替换为本次实际新版本，切勿重推已发布标签）：

   ```bash
   git tag -a v0.3.99 -m "DiagSpan Central v0.3.99"
   git push origin v0.3.99
   ```

2. `build` 任务通过后，**仅当** `central-dockerhub` 已配置 `required_reviewers`（审批人）时，`publish` 任务才会暂停等待人工批准（批准前请再次核对触发提交 SHA、标签名与 4 个构建资产）；若仅启用了 `branch_policy` 而未配置审批人，`publish` 将在精确标签规则匹配后直接执行写入。

## 3. 发布后核验与异常处理

发布成功后确认：

- Docker Hub 已存在 `yufeiyohi/diagspan-central:<version>` 且远端摘要核验通过。
- GitHub Release `v<version>` 为正式版（`draft: false`、`prerelease: false`），且 `/releases/latest` 指向 `v<version>`。
- 资产列表**精确包含 4 个文件**且摘要一致：
  1. `DiagSpan-Central-<version>-compose.tar.gz`
  2. `SHA256SUMS.txt`（仅对应 Compose 压缩包）
  3. `diagspan-update-<version>.run`
  4. `diagspan-update-<version>.run.sha256`
- Windows `v0.2.0` 独立发行版及其固定下载链接保持可用。

若 `publish` 中途失败导致半发布状态（例如 Docker Hub 镜像已推送，但 GitHub Release 仍停留在 Draft 或资产上传不全）：**保留**现有 Draft 与已推送镜像，先核查远端镜像摘要（digest）、已上传/缺失资产及失败日志；待获得**单独授权**后再进行人工恢复，严禁盲目删除 Draft/标签、覆盖已有镜像或直接重跑工作流。
