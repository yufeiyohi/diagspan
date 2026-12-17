# DiagSpan · 诊桥

[English](README.md) · [下载发行版](https://github.com/yufeiyohi/diagspan/releases) · [查看构建](https://github.com/yufeiyohi/diagspan/actions/workflows/build-release.yml)

DiagSpan 用两个 Windows 桌面程序完成经用户授权的只读诊断。支持人员可以同时查看多台已批准设备的系统概览。用户主动发起连接，并可随时取消申请或断开连接。两端都不依赖外部 AI 服务。

**请仅在获准的环境中使用。** 自动构建的 EXE 未做代码签名，自动化测试不能代替 Windows 11 真机验收。本工具不提供远程桌面、命令执行、文件传输或系统修复。

## 安全首次配对（v0.1.2 / 协议 v2）

从同一个发行版下载 Windows x64 服务端和客户端。两个程序均为自包含单文件，无需另装 .NET。可用 `Get-FileHash .\DiagSpan.Client.exe -Algorithm SHA256` 检查客户端，服务端同理，结果与 `SHA256SUMS.txt` 核对。校验值能验证文件完整性，不能代替发布者签名。

自 `v0.1.2` 起，DiagSpan 采用**双向 TLS（mTLS）**，两端各自自动生成持久化自签身份，私钥保存在 Windows 当前用户不可导出 CNG 密钥存储中（不落盘裸私钥，不写入系统受信任根证书库），不再使用一次性认证码。

1. **支持人员的电脑（`DiagSpan.Server.exe`）：** 选择获准监听的本机地址和端口后启动服务。界面直接显示本机**服务端指纹（`SPKI SHA-256`）**。请通过电话或可信渠道将地址、端口与指纹告知对方。
2. **被诊断的电脑（`DiagSpan.Client.exe`）：** 确认只读共享范围，填写服务端 IP 或主机名与端口并点击**申请连接**。首次连接某个 `主机:端口` 时，客户端会弹出服务端指纹核对对话框（**默认为拒绝**），请与支持人员逐位核对一致后再确认。确认后该指纹会绑定到该 `主机:端口`；若后续服务端指纹发生变化，客户端将自动阻止连接，仅当核实变更合法后，点击**重置该服务端已保存指纹**才可重新确认。
3. **服务端首次人工审批：** 新设备连接会在服务端待审批区以非阻塞方式显示客户端 `SPKI SHA-256` 指纹、来源 IP 与 60 秒倒计时。同意后将设备身份写入本机 SQLite 持久化信任；拒绝、取消、断开或超时均立即清理且不信任。认证与审批完成前，客户端不会采集或发送任何诊断信息。
4. **后续重连、备注、断开与删除撤销：** 已信任设备重连时自动验证，无需重复审批。支持人员可为在线或离线设备设置友好名称/备注（清空后回退显示真实计算机名）。**断开连接**仅结束当前会话并保留持久信任；**删除并撤销信任**（须二次确认）会原子删除 SQLite 中的信任记录、立即断开该设备全部活动连接并使恢复票据失效，下次连接须重新人工审批。不要将监听端口直接暴露到公网。

## 兼容性与升级说明

- **`v0.1.2` 使用协议 v2**，严格拒绝旧版协议 v1（`v0.1.0` / `v0.1.1`）。升级时请**同时更新** `DiagSpan.Server.exe` 与 `DiagSpan.Client.exe`。
- 服务端本机 SQLite 仅保存受信任设备的身份元数据（客户端 `SPKI SHA-256`、真实机名、最后 IP、客户端版本、首次批准/最后在线时间与备注），不保存诊断快照、私钥或恢复票据。

共享的概览包括计算机名、Windows 版本和构建号、系统架构、运行时间、客户端版本及采集时间。请保护这些信息，不要在公开问题或截图中发布真实设备资料、私钥或未经脱敏的日志。

## 编译与测试

建议在安装 .NET 10 SDK 的 Windows 环境开发 WPF 程序。在仓库根目录运行：

```powershell
dotnet build DiagSpan.slnx -c Release
dotnet test tests/DiagSpan.Core.Tests/DiagSpan.Core.Tests.csproj -c Release
```

核心测试使用回环网络、进程内临时自签身份、临时 SQLite 库和合成数据，无需启动桌面程序。打包参数见 [GitHub Actions 工作流](.github/workflows/build-release.yml)。

- 推送到 `main` 或手动触发时，执行扫描、编译、测试并提供临时构建包 `DiagSpan-win-x64`，不发布 Release。
- 推送 `v主版本.次版本.修订号` 标签时，版本须与 `Directory.Build.props` 一致。检查全部通过后发布两个 EXE 和 SHA-256 清单。工作流默认将 `v0.*` 标为预发布版，不覆盖已有发行版。最终发布状态以 [GitHub Releases](https://github.com/yufeiyohi/diagspan/releases) 为准。

## 许可证

本项目采用 [Apache License 2.0](LICENSE)。第三方组件遵循各自的许可证。
