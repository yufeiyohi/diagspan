// Maintenance: When cutting a release, move entries from `unreleasedChanges` into a new
// `ReleaseNote` prepended at the top of `releaseNotes` (newest first, raw version without
// a "v" prefix, YYYY-MM-DD date), then empty `unreleasedChanges`.

export type Change = {
  kind: 'added' | 'changed' | 'fixed' | 'compatibility';
  zh: string;
  en: string;
};

export interface ReleaseNote {
  version: string;
  date: string;
  platform: 'Central' | 'Windows';
  prerelease: boolean;
  changes: Change[];
}

export const releaseNotes: ReleaseNote[] = [
  {
    version: '0.3.1',
    date: '2026-12-29',
    platform: 'Central',
    prerelease: false,
    changes: [
      {
        kind: 'added',
        zh: '管理员可在「系统设置」里调整运行参数、LDAP 和设备配置，不必反复编辑 .env。LDAP 密码加密保存，多人编辑时会提示冲突。',
        en: 'Admins can adjust runtime, LDAP and device options in System settings instead of editing .env. LDAP passwords are encrypted and conflicting edits are flagged.'
      },
      {
        kind: 'changed',
        zh: '设备监听配置在重启 Central 后生效，不会立即断开现有连接。',
        en: 'Device listener changes take effect when Central restarts, without immediately disconnecting active sessions.'
      },
      {
        kind: 'fixed',
        zh: '修复了 B 看板顶部中文菜单逐字换行、文字被裁切的问题。',
        en: 'Fixed clipped and vertically wrapped Chinese navigation labels in board view (B).'
      },
      {
        kind: 'added',
        zh: '登录页、表格视图与看板视图中的版本号现可点击查看离线版本说明。',
        en: 'Added a clickable version on the login, table, and board views for offline release notes.'
      },
      {
        kind: 'added',
        zh: '支持从 0.3.0 单文件离线升级与回滚（适用于单服务外置 MySQL 部署；回滚仅切回应用镜像与配置，不会自动回退数据库）。',
        en: 'Added single-file offline update and rollback from 0.3.0 for single-service external MySQL deployments (rollback restores the container image and compose file only and does not revert the database).'
      }
    ]
  },
  {
    version: '0.3.0',
    date: '2026-12-28',
    platform: 'Central',
    prerelease: true,
    changes: [
      {
        kind: 'added',
        zh: '推出 Central 服务端（Linux amd64、Docker、MySQL）。浏览器支持表格与看板两种视图，可通过 AD/LDAP 登录并按设备组授权。',
        en: 'Introduced the Linux amd64 Docker and MySQL Central server with browser table and board views, AD/LDAP sign-in, and device group permissions.'
      },
      {
        kind: 'added',
        zh: '支持设备连接审批、会话认领与归属管理，以及诊断历史快照和审计日志。',
        en: 'Added device connection approvals, session ownership management, diagnostic history snapshots, and audit logs.'
      },
      {
        kind: 'added',
        zh: '支持按用户签发个人访问令牌，为 12 个 MCP 工具提供受控访问。',
        en: 'Added per-user tokens for accessing 12 MCP tools.'
      },
      {
        kind: 'compatibility',
        zh: '通过协议 v4 直接复用 Windows 0.2.0 客户端，本次发布不包含 Windows 端升级。',
        en: 'Reuses the Windows 0.2.0 client over protocol v4; no Windows upgrade is included in this release.'
      }
    ]
  },
  {
    version: '0.2.0',
    date: '2026-12-26',
    platform: 'Windows',
    prerelease: false,
    changes: [
      {
        kind: 'added',
        zh: '新增经授权的按需诊断、事件摘要与审计日志功能。',
        en: 'Added authorized on-demand diagnostics, event summaries, and audit logs.'
      },
      {
        kind: 'added',
        zh: '提供 10 个只读 MCP 工具，默认保持关闭状态。',
        en: 'Added 10 read-only MCP tools, disabled by default.'
      },
      {
        kind: 'compatibility',
        zh: '协议 v4 与 v1 至 v3 不兼容，需同步升级 Windows 客户端与服务端。',
        en: 'Protocol v4 is incompatible with v1 through v3; upgrade the Windows client and server together.'
      }
    ]
  },
  {
    version: '0.2.0-beta.2',
    date: '2026-12-22',
    platform: 'Windows',
    prerelease: true,
    changes: [
      {
        kind: 'added',
        zh: '新增 WorkBuddy 配置项与 MCP 自检工具。',
        en: 'Added WorkBuddy configuration and an MCP self-test.'
      },
      {
        kind: 'added',
        zh: '支持可选的持久化令牌，并使用 Windows DPAPI 进行加密保护。',
        en: 'Added an optional persistent token protected by Windows DPAPI.'
      },
      {
        kind: 'added',
        zh: '支持按需开启带授权校验的 HTTPS MCP 局域网共享。',
        en: 'Added opt-in HTTPS MCP LAN sharing with authorization.'
      }
    ]
  },
  {
    version: '0.2.0-beta.1',
    date: '2026-12-21',
    platform: 'Windows',
    prerelease: true,
    changes: [
      {
        kind: 'added',
        zh: '支持按需开启扩展诊断与本地只读 MCP 服务。',
        en: 'Added opt-in extended diagnostics and local read-only MCP support.'
      },
      {
        kind: 'added',
        zh: '可自行选择服务端数据目录。',
        en: 'Added the option to choose the server data folder.'
      },
      {
        kind: 'fixed',
        zh: '修复设备右键菜单消失的问题。',
        en: 'Fixed an issue where the device context menu disappeared.'
      },
      {
        kind: 'compatibility',
        zh: '协议 v3 需要同步更新客户端与服务端。',
        en: 'Protocol v3 requires updating both ends.'
      }
    ]
  },
  {
    version: '0.1.2',
    date: '2026-12-17',
    platform: 'Windows',
    prerelease: false,
    changes: [
      {
        kind: 'changed',
        zh: '两端自动生成各自的 mTLS 身份，首次连接由管理员审批，不再使用一次性配对码。',
        en: 'Replaced one-time pairing codes with per-install mTLS and first-time manual approval.'
      },
      {
        kind: 'added',
        zh: '已批准的设备重连时无需再次审批，可以添加备注或撤销信任。',
        en: 'Added remembered devices, notes, and trust revocation.'
      },
      {
        kind: 'fixed',
        zh: '修复刷新过程中取消操作或断开连接后状态显示不准确的问题。',
        en: 'Fixed incorrect status after cancellation or disconnect during a refresh.'
      },
      {
        kind: 'compatibility',
        zh: '协议 v2 需要同步升级客户端与服务端。',
        en: 'Protocol v2 requires upgrading both ends.'
      }
    ]
  },
  {
    version: '0.1.1',
    date: '2026-12-16',
    platform: 'Windows',
    prerelease: true,
    changes: [
      {
        kind: 'added',
        zh: '提供独立的 Windows 客户端与服务端，支持多台设备经用户同意后的只读状态总览。',
        en: 'Introduced a self-contained Windows client and server for consent-based read-only overview across multiple devices.'
      },
      {
        kind: 'added',
        zh: '支持通过一次性配对码与受信任的 TLS 证书完成设备配对。',
        en: 'Added pairing with one-time codes and a trusted TLS certificate.'
      },
      {
        kind: 'added',
        zh: '提供断开连接后的状态清理与会话隔离。',
        en: 'Added disconnect cleanup and session isolation.'
      }
    ]
  }
];

export const unreleasedChanges: Change[] = [];
