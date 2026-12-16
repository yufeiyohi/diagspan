# DiagSpan · 诊桥

[English](README.md) · [下载发行版](https://github.com/yufeiyohi/diagspan/releases) · [查看构建](https://github.com/yufeiyohi/diagspan/actions/workflows/build-release.yml)

DiagSpan 用两个 Windows 桌面程序完成经用户授权的只读诊断。支持人员可以同时查看多台已配对设备的系统概览。用户主动发起连接，并可随时断开。两端都不依赖外部 AI 服务。

**目前为预览版。** 请先在获准的环境中试用。自动构建的 EXE 未做代码签名，自动化测试不能代替 Windows 11 真机验收。本工具不提供远程桌面、命令执行、文件传输或系统修复。

## 第一次连接

从同一个发行版下载 Windows x64 服务端和客户端。两个程序均为自包含单文件，无需另装 .NET。可用 `Get-FileHash .\DiagSpan.Client.exe -Algorithm SHA256` 检查客户端，服务端同理，结果与 `SHA256SUMS.txt` 核对。校验值能验证文件完整性，不能代替发布者签名。

1. **支持人员的电脑：** 打开 `DiagSpan.Server.exe`，选择获准监听的本机地址、端口和 TLS 服务证书，启动服务。证书应在 Windows 当前用户或本地计算机的“个人”证书库中，须在有效期内、可用于服务器身份验证、私钥可访问，且证书链受客户端信任。
2. 每台设备单独生成一个一次性认证码。通过可信渠道告知用户服务端名称、端口和认证码。使用证书覆盖的 DNS 名；如使用 IP，证书的使用者备用名称必须包含相应 IP 地址。
3. **被诊断的电脑：** 打开 `DiagSpan.Client.exe`，确认共享范围，填写连接信息并连接。若证书验证失败，不要跳过验证。支持人员在服务端选中正确的设备后再刷新概览。
4. 完成后主动断开。再次发起新会话须使用新码。不要将监听端口直接暴露到公网。

共享的概览包括计算机名、Windows 版本和构建号、系统架构、运行时间、客户端版本及采集时间。服务端也能看到连接和会话信息。请保护这些信息，不要在公开问题或截图中发布真实认证码、设备资料、私钥或未经脱敏的日志。

## 编译与测试

建议在安装 .NET 10 SDK 的 Windows 环境开发 WPF 程序。在仓库根目录运行：

```powershell
dotnet build DiagSpan.slnx -c Release
dotnet test tests/DiagSpan.Core.Tests/DiagSpan.Core.Tests.csproj -c Release
```

核心测试使用回环网络、临时测试身份和合成数据，无需启动桌面程序。打包参数见 [GitHub Actions 工作流](.github/workflows/build-release.yml)。

- 推送到 `main` 或手动触发时，执行扫描、编译、测试并提供临时构建包 `DiagSpan-win-x64`，不发布 Release。
- 推送 `v主版本.次版本.修订号` 标签时，版本须与 `Directory.Build.props` 一致。检查全部通过后发布两个 EXE 和 SHA-256 清单。`v0.*` 标为预发布版，不覆盖已有发行版。

## 许可证

本项目采用 [Apache License 2.0](LICENSE)。第三方组件遵循各自的许可证。
