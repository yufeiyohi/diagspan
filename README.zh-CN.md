# DiagSpan · 诊桥

[English](README.md) · [下载发行版](https://github.com/yufeiyohi/diagspan/releases) · [Central 发布工作流](https://github.com/yufeiyohi/diagspan/actions/workflows/central-release.yml) · [Windows 构建](https://github.com/yufeiyohi/diagspan/actions/workflows/build-release.yml) · [Central Linux v0.3.1 部署指南](deploy/central/hub/README.zh-CN.md) · [Central 离线升级手册](deploy/central/update/README.zh-CN.md)

DiagSpan 提供两条产品线，用于完成**经用户授权的只读诊断**：**DiagSpan Central**（面向团队的 Linux 集中式 Web 管理与 MCP 服务）和 **DiagSpan Windows 桌面端**（Windows 终端客户端，另提供不依赖 Central 的独立 Windows 服务端作为备选）。连接均由用户主动发起，并可随时取消申请或断开连接；两条产品线都不依赖外部 AI 服务。

**请仅在获准的环境中使用。** 本工具不提供远程桌面、命令执行、文件传输或系统修复。CI 自动构建的 Windows 可执行文件未做代码签名，自动化测试不能代替 Windows 11 真机验收。

## 固定版本下载

GitHub 的 `Latest` 指向 Linux Central（[`v0.3.1`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.3.1)）。Windows 桌面端固定发布在 [`v0.2.0`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.2.0)，下载 Windows EXE 时**切勿**使用 `/releases/latest/download`。

| 产品线 | 版本 | 直链下载 | 说明与指南 |
| --- | --- | --- | --- |
| **DiagSpan Central**<br>面向团队的 Web 管理与 MCP（Linux `amd64`，外置 MySQL 8.4） | [`v0.3.1`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.3.1)<br>（`Latest`） | **新部署（仅 Compose 配置，不含镜像）：**<br>[`DiagSpan-Central-0.3.1-compose.tar.gz`](https://github.com/yufeiyohi/diagspan/releases/download/v0.3.1/DiagSpan-Central-0.3.1-compose.tar.gz) · [`SHA256SUMS.txt`](https://github.com/yufeiyohi/diagspan/releases/download/v0.3.1/SHA256SUMS.txt)<br>**离线升级（仅限从 `v0.3.0` 升级）：**<br>[`diagspan-update-0.3.1.run`](https://github.com/yufeiyohi/diagspan/releases/download/v0.3.1/diagspan-update-0.3.1.run) · [`diagspan-update-0.3.1.run.sha256`](https://github.com/yufeiyohi/diagspan/releases/download/v0.3.1/diagspan-update-0.3.1.run.sha256) | 拉取 `yufeiyohi/diagspan-central:0.3.1`，支持 Windows `v0.2.0` `DiagSpan.Client.exe`（协议 v4 mTLS）接入；`SHA256SUMS.txt` 仅校验 Compose 包。见 [部署指南](deploy/central/hub/README.zh-CN.md) 与 [离线升级手册](deploy/central/update/README.zh-CN.md)。 |
| **DiagSpan Windows 桌面端**<br>终端客户端与独立 Windows 备选方案（x64） | [`v0.2.0`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.2.0) | [`DiagSpan.Client.exe`](https://github.com/yufeiyohi/diagspan/releases/download/v0.2.0/DiagSpan.Client.exe)<br>[`DiagSpan.Server.exe`](https://github.com/yufeiyohi/diagspan/releases/download/v0.2.0/DiagSpan.Server.exe)<br>[`SHA256SUMS.txt`](https://github.com/yufeiyohi/diagspan/releases/download/v0.2.0/SHA256SUMS.txt) | `DiagSpan.Client.exe` 可连 Central `v0.3.1` 或独立 `DiagSpan.Server.exe`（无需 Central 直接在 Windows 上查看已批准设备）。使用说明见下文。 |

- **离线升级限制（`diagspan-update-0.3.1.run`）：** **仅适用**于 Linux `amd64` 上从 `v0.3.0` 升级/回滚且采用**外置 MySQL、单 `central` 服务、既有独立反向代理**的部署；运行前务必通过**独立可信渠道**核对整包 SHA-256 校验值。
- **Windows 桌面端说明（`v0.2.0`）：** 下方各节（从“界面预览”到“让 AI 读取一次授权的诊断快照（v0.2.0）”）均针对 `DiagSpan.Client.exe` 与独立 `DiagSpan.Server.exe`。Linux Central 请查看 [deploy/central/hub/README.zh-CN.md](deploy/central/hub/README.zh-CN.md) 与 [deploy/central/update/README.zh-CN.md](deploy/central/update/README.zh-CN.md)。

## 界面预览

以下是 Windows 11 上的 v0.1.2 实机截图。地址、设备名和设备标识已替换为示例，两端的身份指纹均已隐藏。

**服务端**：在上方审批连接申请，选择左侧的受信任设备即可查看只读概览。

![DiagSpan 服务端：一台受信任设备在线，没有待审批申请](docs/images/server.png)

**客户端**：查看共享范围，随时断开连接，也可设置关闭窗口时是否最小化到托盘。

![DiagSpan 客户端：已连接，正在共享基础概览，已选择最小化到托盘](docs/images/client.png)

## 安全首次配对

请从上方固定版本 [v0.2.0](https://github.com/yufeiyohi/diagspan/releases/tag/v0.2.0) 发行版下载 Windows x64 服务端和客户端（请勿使用 `/releases/latest/download`，该入口指向 Linux Central）。两个程序均为自包含单文件，无需另装 .NET。可用 `Get-FileHash .\DiagSpan.Client.exe -Algorithm SHA256` 检查客户端，服务端同理，结果与 Windows `v0.2.0` 的 `SHA256SUMS.txt` 核对。校验值能验证文件完整性，不能代替发布者签名。

自 `v0.1.2` 起，DiagSpan 采用**双向 TLS（mTLS）**，两端各自自动生成持久化自签身份，私钥保存在 Windows 当前用户不可导出 CNG 密钥存储中（不落盘裸私钥，不写入系统受信任根证书库），不再使用一次性认证码。

1. **支持人员的电脑（`DiagSpan.Server.exe`）：** 选择获准监听的本机地址和端口后启动服务。界面直接显示本机**服务端指纹（`SPKI SHA-256`）**。请通过电话或可信渠道将地址、端口与指纹告知对方。
2. **被诊断的电脑（`DiagSpan.Client.exe`）：** 确认只读共享范围，填写服务端 IP 或主机名与端口并点击**申请连接**。首次连接某个 `主机:端口` 时，客户端会弹出服务端指纹核对对话框（**默认为拒绝**），请与支持人员逐位核对一致后再确认。确认后该指纹会绑定到该 `主机:端口`；若后续服务端指纹发生变化，客户端将自动阻止连接，仅当核实变更合法后，点击**重置该服务端已保存指纹**才可重新确认。
3. **服务端首次人工审批：** 新设备连接会在服务端待审批区以非阻塞方式显示客户端 `SPKI SHA-256` 指纹、来源 IP 与 60 秒倒计时。同意后将设备身份写入本机 SQLite 持久化信任；拒绝、取消、断开或超时均立即清理且不信任。认证与审批完成前，客户端不会采集或发送任何诊断信息。
4. **后续重连、备注、断开与删除撤销：** 已信任设备重连时自动验证，无需重复审批。支持人员可为在线或离线设备设置友好名称/备注（清空后回退显示真实计算机名）。**断开连接**仅结束当前会话并保留持久信任；**删除并撤销信任**（须二次确认）会原子删除 SQLite 中的信任记录、立即断开该设备全部活动连接并使恢复票据失效，下次连接须重新人工审批。不要将监听端口直接暴露到公网。

## 兼容性与升级说明

- **`v0.2.0` 正式版使用设备协议 v4**，拒绝协议 v1/v2/v3。**服务端和客户端必须同时升级到 `v0.2.0`**，不可与旧正式版或早期测试版混用（`v0.2.0-beta.1` 和 `v0.2.0-beta.2` 使用协议 v3）。
- **`v0.1.2` 使用协议 v2**，严格拒绝旧版协议 v1（`v0.1.0` / `v0.1.1`）。升级时请**同时更新** `DiagSpan.Server.exe` 与 `DiagSpan.Client.exe`。
- 服务端本机 SQLite 仅保存受信任设备的身份元数据（客户端 `SPKI SHA-256`、真实机名、最后 IP、客户端版本、首次批准/最后在线时间与备注），不保存诊断快照、私钥或恢复票据。

共享的概览包括计算机名、Windows 版本和构建号、系统架构、运行时间、客户端版本及采集时间。请保护这些信息，不要在公开问题或截图中发布真实设备资料、私钥或未经脱敏的日志。

## 服务端数据保存在哪里？

**退出服务端不会删除数据。** 默认目录是 `%LOCALAPPDATA%\DiagSpan\Server`。`preferences.json` 保存监听地址、端口、语言和主题；`trusted-devices.db` 是保存设备信任和备注的 SQLite 数据库。

**自选目录功能自 `v0.2.0-beta.1` 测试版起提供，`v0.1.2` 正式版没有此按钮。**

1. 停止服务，打开**存储设置**。分别输入或浏览选择配置和数据库目录，也可以共用一个目录，例如 `D:\DiagSpan\Data`。请选只有授权人员能访问的本地空目录，不要用网络共享或链接。
2. 核对完整文件路径，点击**确认并关闭**，再确认迁移。程序只复制并校验位置变更的文件，不覆盖目标目录中的同名文件。
3. 使用同一 Windows 账户重新打开服务端，核对设备和备注。旧文件仍保留，但不再同步更新。

请保留默认目录中的 `storage-paths.json` 和 `storage-paths.required`。前者记录所选目录，后者防止路径文件丢失时误读旧库。不要用旧版服务端打开原库，以免重新信任已撤销的设备。文件或目录不可用时，请恢复访问权限或从最新的已验证备份恢复。服务端证书不移动，私钥仍由 Windows 密钥存储保护。

**应用请求审计日志（`v0.2.0`）：** 服务端默认在 `%LOCALAPPDATA%\DiagSpan\Server\AuditLogs` 以脱敏 JSONL 格式持久化记录请求审计（配置存于 `audit-settings.json`，默认留存 7 天、上限 100 MB；仅含方向、方法、结果、真实 socket 来源 IPv4 与错误码，绝不记录令牌、私钥或原始敏感正文）。可在服务端**请求审计**窗口筛选查看，或在停服时配置本机私有审计目录、留存天数（1–365）与总容量上限（1–1024 MB，支持按日/容量自动轮转与清理）。客户端在已授权诊断会话期间，也会在 `%LOCALAPPDATA%\DiagSpan\Client\journal` 记录本地脱敏会话日志。

## 让 AI 读取一次授权的诊断快照（v0.2.0）

**设备已连接，不代表 AI 已获授权。** `8443` 是默认设备端口，不能填入 MCP 客户端。`v0.1.2` 正式版没有 MCP 服务。`v0.2.0`（构建产物未签名，自动化测试不能替代 Windows 11 真机验收）中，MCP 与全部细分授权项均**默认关闭**，需使用获准的、支持 Streamable HTTP 和 Bearer 认证的 MCP 客户端（WorkBuddy 实机联调与 Microsoft 365 Copilot 连接器均**未**经过实机验证）。

1. **客户端（按会话授权）**：连接前勾选扩展只读诊断，再按需选择 Identity、Events、Network、SystemInfo、Refresh、Connectivity。后两项附加数据权限 `SecurityEvents`、`ProcessArguments` 分别依赖 Events、SystemInfo。跨机需另选允许跨机 MCP；明文还须额外勾选允许 HTTP。连接期间锁定，断开清空，不跨次保存。
2. **服务端（双端权限交集与监听模式）**：启动诊断服务并完成设备审批，等概览出现。打开 **MCP 设置**，选择监听模式并只勾选需要排查的在线会话，按需开启服务端细分权限与日志查询授权（**允许 MCP 查询请求审计摘要** / **允许 MCP 查询请求审计完整详情**，均默认关闭），点击**启动 MCP**。AI 实际可见能力严格取**客户端本次授权与服务端 MCP 授权的交集**。默认端口 `18765`，不能与设备端口相同：
   - **本机回环 HTTP（默认）**：`127.0.0.1`（或显式选择 `::1`）。注意 `localhost` 别名可能解析为 `127.0.0.1` 或 `::1`，建议直接使用界面显示的明确回环 IP。
   - **内网跨机 HTTPS**：仅手动开启。需从本机已分配的 RFC1918 内网 IPv4（`10.x` / `172.16-31.x` / `192.168.x`）中选择监听地址，填写 RFC1918 私网来源白名单——支持单个 IPv4 或 `/24` 至 `/32` 窄网段（**优先填写单个 IP / `/32`**，支持英文逗号分隔，须排除监听 IP 本身，拒绝更宽网段、公网地址及伪造转发头），并选择 `CurrentUser\My` 中有效、带私钥且 IP SAN 精确匹配监听 IP 的 HTTPS 证书。跨机来访端同样必须验证并信任该 HTTPS 证书（如通过内部 CA 签发并信任），**切勿**跳过或关闭 TLS 证书校验。HTTPS 模式不会自动降级为 HTTP，也不会自动修改系统配置（如 Windows 防火墙或受信任证书库）。
   - **内网跨机 HTTP 明文**：仅用于隔离测试网。在设备端明确同意后，在 MCP 设置中选择此模式，选择已分配的内网 IPv4，并填写上述来源白名单。MCP 不加载 HTTPS 证书，只用临时令牌；地址为 `http://<内网 IPv4>:<端口>/mcp`。令牌和诊断数据可被同网段截获。Windows 防火墙须由管理员限制来源。停止 MCP 后可选择 HTTPS 并配证书重启。设备到服务端仍使用 TLS/mTLS。
3. **令牌与客户端配置**：默认使用每次启动轮换的临时令牌；可选启用固定令牌（由 Windows DPAPI 保护，固定存于 `%LOCALAPPDATA%\DiagSpan\Server`，不随自定义存储迁移；取消勾选仅本次改用临时令牌，若需彻底关闭并删除 DPAPI 令牌请点击**忘记固定令牌**）。在客户端添加 **Streamable HTTP** MCP 服务器并填入界面显示的地址（默认 `http://127.0.0.1:18765/mcp`）。一键**复制 WorkBuddy 配置**与**复制通用 JSON** 仅输出 `<TOKEN>` 占位符，绝不混入真实令牌；粘贴模板后请单独点击**复制令牌**（或临时显示）手动替换安全凭据栏中的 `<TOKEN>`（若需请求头则填 `Authorization: Bearer <本次令牌>`，勿重复写 `Bearer`）。不要把令牌写进 URL、聊天、工单或仓库。
4. **自检与 10 个 MCP 工具**：MCP 运行时可点击**一键自检**异步检查当前活动宿主的连通性与鉴权，并在下方实时安全请求日志中查看记录（自检记录带有 `[自检]` 可视标签；仅首次未带令牌的 `401 missing_token` 属于预期，`401 invalid_token` 表示认证失败）。在 AI 客户端刷新工具列表，`v0.2.0` 共提供 **10 个只读工具**：
   - 已授权会话基础工具：`list_devices`、`get_overview`。
   - 受客户端 ∩ 服务端细分权限交集门控（默认关闭）：`get_network_diagnostics`（网络明细）、`get_system_diagnostics`（系统明细）、`get_events`（事件明细）、`refresh_snapshot` 与 `get_refresh_status`（按需限频刷新快照）、`run_connectivity_test`（连通性探测，仅允许探测设备本机配置的授权别名 及已启用方法，拒绝任意地址/端口/批量扫描）。
   - 受服务端审计开关门控（默认关闭，仅限本次 MCP 运行及当前仍在线已授权设备）：`get_request_logs`（审计摘要列表）、`get_request_detail`（脱敏请求详情）。
   先调用 `list_devices`，再把返回的匿名 `deviceId` 传入对应设备工具，例如 `{"deviceId":"<本次返回的 ID>"}`，不要填主机名、IP 或指纹。
5. **结束与重连**：关闭设置窗口会自动清屏但不会停止 MCP。完成后点击**停止 MCP**。临时令牌、匿名设备 ID 与服务端细分权限开关在每次停止/重启后都会重置。设备离线或信任被撤销后无法再查询。即使设备自动重连，旧 MCP 授权也不会恢复（重新授权后会轮换新的 `dev_` ID）；如需继续共享，请停止 MCP、重新选择设备并启动 MCP。

可直接问 AI：

> 请列出 DiagSpan 已授权设备。若不止一台，先让我确认 ID。用户反馈电脑卡顿，请读取目标的最新概览，说明采集时间、内存和系统盘余量、CPU 采样及近期错误能支持哪些判断。分开列出事实、推测和下一步只读检查，不要执行任何修改。

**如何读结果：** 缓存类工具读取的是最近一次快照，不是实时监控。需要新数据时，可在服务端点击**手动刷新**，或仅在双端均勾选 `Refresh` 时通过 `refresh_snapshot` 按需刷新。概览摘要包含 CPU、物理内存、系统盘、进程/服务/网卡计数及近 24 小时系统/应用程序错误统计；勾选 `Events` 后，`get_events` 默认返回过去 24 小时内 `System` 与 `Application` 日志（不含 `Security` 日志与原始 XML），按时间由新到旧合并快照最多 **200** 条，单条正文经脱敏并限制 2 KiB UTF-8。`null` 或不可用不等于零；`truncated` 表示结果不完整。单次 CPU 采样或单个事件 ID 不能单独说明根因。

**内网诊断附加选项**

- 双端开启 Events 和 SecurityEvents 后，显式调用 `get_events` 并传入 `logName: "Security"`。单独读取近 24 小时最多 200 条，返回时间、来源、级别、ID 和按 ID 生成的摘要，不返回安全事件正文或 XML。无系统读取权限时返回 `FIELD_UNAVAILABLE`，不自动提权。
- 双端开启 SystemInfo 和 ProcessArguments 后，`get_system_diagnostics` 传 `includeCommandLine: true` 可查启动摘要。客户端使用本机 WMI 核对进程创建时间，只保留已知开关，参数值、路径及未知内容用 `[redacted]` 替代。不可用时 `commandLine.value` 为 `null`。
- 客户端可为 System/Application 事件正文和任务分类追加 24 条不区分大小写的字面文本遮盖规则，每行 2–128 字符，不能取消内置脱敏。
- 健康检查主别名为 `service`。可按 `别名|域名|内网IPv4|端口` 另加 4 行；别名为小写字母开头的字母、数字、短横线，最多 32 位。沿用上方允许的方法，未启用的列留空。例如仅 DNS 时填 `backup|backup.corp.internal||`。双端授权 Connectivity 后从 `get_overview.probeAliases` 选一个，每次只传一个别名，所有目标共享限频，不接受远端地址或端口。

**常见排错：**
- **`GET` 返回 `405 Method Not Allowed`**：属于正常安全拦截——Streamable HTTP MCP 仅接受 `POST` 请求。直接用浏览器地址栏打开端点或发送 `GET` 探活均会返回 `405`，并记录在实时请求日志中；请勿使用旧版 SSE。
- **`406 Not Acceptable`**：客户端请求的 `Accept` 头必须**同时**包含 `application/json` 和 `text/event-stream`（Streamable HTTP MCP 协议要求）。
- **实时请求日志为空**：若客户端报错但此处没有任何记录，请检查客户端配置的 URL/传输类型以及其运行环境（例如云端沙箱、容器或虚拟机无法访问宿主机的 `127.0.0.1` / `::1` 回环地址）。
- **`401 Unauthorized`**：仅 `[自检]` 且原因为 `missing_token` 属于正常预期（第 1 阶段验证拒绝未带令牌的请求；该标签仅用于界面展示，不可作为凭证）。无论 `[客户端]` 还是 `[自检]`，只要出现 `invalid_token` 均表示认证异常，请核对当前 Bearer 令牌（临时模式每次重启都会轮换，固定令牌重置后也须同步更新客户端）；`[客户端]` 出现 `missing_token` 表示未发送 `Authorization: Bearer` 请求头。未认证等中间件拒绝也会以 `Denied` 与真实 socket 来源 IP 写入服务端 JSONL 审计日志（不记录凭据）。
- **`200` 且原因为 `tool_error`**：不代表工具调用成功，表示工具业务失败（如对应细分权限未授权、快照已过期、`deviceId` 无效/过期，或目标会话已离线/被撤销），日志会以错误高亮提示。
- **`403 Forbidden`**：请使用界面配置的明确 IP（`127.0.0.1`、`[::1]` 或所选内网 IP）；携带 `Origin` 头的浏览器请求及不在私网白名单内的真实 socket 来源 IP（`PEER_IP_NOT_ALLOWED`）均会被拒绝。
- **设备列表为空或返回 `FIELD_UNAVAILABLE`**：检查客户端是否勾选扩展诊断（跨机模式还须勾选允许跨机 MCP）、会话是否仍在线、服务端是否已勾选该会话，以及所需细分权限是否在**双端同时**勾选。
- **内网跨机 HTTPS 失败**：核对来源白名单仅含 RFC1918 私网 IPv4 或 `/24`–`/32` 网段且不含监听 IP（优先 `/32`）、证书位于 `CurrentUser\My`、在有效期内、私钥可访问、IP SAN 精确匹配监听 IP、来访客户端已正确验证并信任该证书（切勿跳过 TLS 证书校验），并按需手动放行对应来源的防火墙规则；严禁将 MCP 端口暴露或代理到公网。

**数据边界：** 默认状态下 MCP 不返回设备真名、IP、指纹、备注、进程名或日志正文。即便双端显式勾选细分权限，DiagSpan 仍不执行任何命令，不暴露原始进程命令行、`Security` 日志原文、原始 XML、身份指纹、私钥或令牌，不自动发起外部探测，也不修改系统配置。本机 AI 应用仍可能将已授权结果转发至云端模型，请遵守组织的数据政策。[Microsoft 365 Copilot 的云端 MCP 插件](https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/configure-plugin-mcp-servers)不能直接访问这台电脑的回环地址；这不是已验证的 Copilot 连接器。使用 v0.1.2 或仅允许 Copilot 时，如政策允许，手动提供必要的脱敏指标和症状即可，不上传数据库、审计日志或配置文件。

## 编译与测试

在 Windows 上开发 WPF 程序需安装 `global.json` 指定的 .NET SDK 10.0.405。在仓库根目录运行：

```powershell
dotnet build DiagSpan.slnx -c Release
dotnet test tests/DiagSpan.Core.Tests/DiagSpan.Core.Tests.csproj -c Release
```

核心测试使用回环网络、进程内临时自签身份、临时 SQLite 库和合成数据，无需启动桌面程序。Windows 打包参数见 [`.github/workflows/build-release.yml`](.github/workflows/build-release.yml)；Central 发布流程与维护者说明见 [`.github/workflows/central-release.yml`](.github/workflows/central-release.yml) 与 [deploy/central/release/README.zh-CN.md](deploy/central/release/README.zh-CN.md)。

- **Central 发布工作流（`.github/workflows/central-release.yml`，`v0.3.*`）：** 仅由推送到 `main`、`feature/central-030` 分支及 `v0.3.*` 标签触发（无手动触发）。分支推送仅执行构建与校验，不发布 Release。经显式批准且版本号匹配的全新 `v0.3.x` 数字标签在 CI 与发布流程成功、核验全部 4 个上传资产后，将自动发布并成为正式的 GitHub `Latest` 发行版（不覆盖已有发行版，而非手动提升），同时 Windows `v0.2.0` 保持独立可用。维护者发布步骤请查阅 [deploy/central/release/README.zh-CN.md](deploy/central/release/README.zh-CN.md)。
- **Windows 发布工作流（`.github/workflows/build-release.yml`，不含 `v0.3.*`）：** 推送到 `main` 或手动触发时，仅执行扫描、编译、测试并提供临时构建包 `DiagSpan-win-x64` 和构建环境记录 `DiagSpan-dotnet-info`，不发布 Release。推送 `v主版本.次版本.修订号` 或 `v主版本.次版本.修订号-beta.N`（小写 `-beta.`，`N` 为无前导零的正整数）标签时，完整版本须与 `Directory.Build.props` 大小写一致；检查全部通过后发布两个 EXE 和 SHA-256 清单，不覆盖已有发行版。Windows `v0.2.0` 保持为独立可用的固定版本正式发行版；其余 Windows `v0.*` 和全部 `-beta.N` 标签仍按预发布处理。
- 最终发布状态以 [GitHub Releases](https://github.com/yufeiyohi/diagspan/releases) 为准。

## 许可证

本项目采用 [Apache License 2.0](LICENSE)。第三方组件遵循各自的许可证。
