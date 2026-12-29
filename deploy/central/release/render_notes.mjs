#!/usr/bin/env node
/**
 * Render bilingual GitHub release notes for DiagSpan Central (0.3.x) from
 * web/central/src/releaseNotes.ts using Node 22 --experimental-strip-types.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO_URL = 'https://github.com/yufeiyohi/diagspan';
const IMAGE_REPO = 'yufeiyohi/diagspan-central';
const DIGEST_PLACEHOLDER = '__DIAGSPAN_IMAGE_DIGEST__';
const VERSION_RE = /^0\.3\.(0|[1-9][0-9]*)$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

const KIND_ZH = Object.freeze({
  added: '新增',
  changed: '变更',
  fixed: '修复',
  compatibility: '兼容性',
});

const KIND_EN = Object.freeze({
  added: 'Added',
  changed: 'Changed',
  fixed: 'Fixed',
  compatibility: 'Compatibility',
});

function parsePatch(value, label) {
  if (typeof value !== 'string') {
    throw new Error(`Invalid ${label}: expected strict numeric 0.3.x string`);
  }
  const match = VERSION_RE.exec(value);
  if (!match) {
    throw new Error(`Invalid ${label} '${value}': expected strict numeric 0.3.x version`);
  }
  return Number.parseInt(match[1], 10);
}

function parseArgs(argv) {
  const opts = {};
  const allowed = new Set([
    '--version',
    '--from-version',
    '--commit',
    '--digest',
    '--notes-source',
    '--output',
  ]);
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (!allowed.has(flag)) {
      throw new Error(`Unsupported argument: ${flag}`);
    }
    if (i + 1 >= argv.length) {
      throw new Error(`Missing value for ${flag}`);
    }
    const val = argv[i + 1];
    i += 1;
    if (Object.prototype.hasOwnProperty.call(opts, flag)) {
      throw new Error(`Duplicate argument: ${flag}`);
    }
    opts[flag] = val;
  }

  const version = opts['--version'];
  const fromVersion = opts['--from-version'];
  const commit = opts['--commit'];
  const digest = opts['--digest'] ?? DIGEST_PLACEHOLDER;
  const defaultSource = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '../../../web/central/src/releaseNotes.ts',
  );
  const notesSource = opts['--notes-source']
    ? path.resolve(opts['--notes-source'])
    : defaultSource;
  const output = opts['--output'] ? path.resolve(opts['--output']) : null;

  const toPatch = parsePatch(version, '--version');
  const fromPatch = parsePatch(fromVersion, '--from-version');
  if (toPatch <= fromPatch) {
    throw new Error(
      `--version (${version}) must be strictly greater than --from-version (${fromVersion})`,
    );
  }
  if (typeof commit !== 'string' || !COMMIT_RE.test(commit)) {
    throw new Error(`Invalid --commit '${commit}': expected 40-character lowercase hex SHA`);
  }
  if (digest !== DIGEST_PLACEHOLDER && !DIGEST_RE.test(digest)) {
    throw new Error(
      `Invalid --digest '${digest}': expected sha256:<64-hex> or ${DIGEST_PLACEHOLDER}`,
    );
  }

  return { version, fromVersion, commit, digest, notesSource, output };
}

async function loadCentralEntry(notesSource, version) {
  if (!fs.existsSync(notesSource) || !fs.statSync(notesSource).isFile()) {
    throw new Error(`Release notes source not found: ${notesSource}`);
  }
  const mod = await import(pathToFileURL(notesSource).href);
  if (!Array.isArray(mod.releaseNotes)) {
    throw new Error(`'releaseNotes' export in ${notesSource} must be an array`);
  }

  const matches = mod.releaseNotes.filter(
    (item) =>
      item !== null &&
      typeof item === 'object' &&
      item.platform === 'Central' &&
      item.version === version,
  );
  if (matches.length !== 1) {
    throw new Error(
      `Expected exactly one Central release note entry for version '${version}', found ${matches.length}`,
    );
  }

  const entry = matches[0];
  if (entry.prerelease !== false) {
    throw new Error(
      `Central release note entry for version '${version}' must have prerelease: false`,
    );
  }
  if (typeof entry.date !== 'string' || !DATE_RE.test(entry.date)) {
    throw new Error(
      `Central release note entry for version '${version}' has invalid date '${entry.date}'`,
    );
  }
  if (!Array.isArray(entry.changes) || entry.changes.length === 0) {
    throw new Error(
      `Central release note entry for version '${version}' must contain at least one change`,
    );
  }

  const changes = entry.changes.map((item, idx) => {
    if (item === null || typeof item !== 'object') {
      throw new Error(`Change #${idx} must be an object`);
    }
    if (!Object.prototype.hasOwnProperty.call(KIND_ZH, item.kind)) {
      throw new Error(`Change #${idx} has unsupported kind '${item.kind}'`);
    }
    if (typeof item.zh !== 'string' || item.zh.trim().length === 0) {
      throw new Error(`Change #${idx} missing non-empty Chinese description`);
    }
    if (typeof item.en !== 'string' || item.en.trim().length === 0) {
      throw new Error(`Change #${idx} missing non-empty English description`);
    }
    const zh = item.zh.trim();
    const en = item.en.trim();
    if (
      zh.includes(DIGEST_PLACEHOLDER) ||
      en.includes(DIGEST_PLACEHOLDER) ||
      zh.includes('\0') ||
      en.includes('\0')
    ) {
      throw new Error(`Change #${idx} contains forbidden control or placeholder token`);
    }
    return { kind: item.kind, zh, en };
  });

  return { date: entry.date, changes };
}

function renderMarkdown({ version, fromVersion, commit, digest, date, changes }) {
  const tag = `v${version}`;
  const fromTag = `v${fromVersion}`;
  const composeName = `DiagSpan-Central-${version}-compose.tar.gz`;
  const runName = `diagspan-update-${version}.run`;
  const runShaName = `${runName}.sha256`;

  const dlBase = `${REPO_URL}/releases/download/${tag}`;
  const hubGuideUrl = `${REPO_URL}/blob/${tag}/deploy/central/hub/README.zh-CN.md`;
  const updateGuideUrl = `${REPO_URL}/blob/${tag}/deploy/central/update/README.zh-CN.md`;
  const winTagUrl = `${REPO_URL}/releases/tag/v0.2.0`;
  const winDlBase = `${REPO_URL}/releases/download/v0.2.0`;

  const zhChanges = changes
    .map((c) => `- **${KIND_ZH[c.kind]}：** ${c.zh}`)
    .join('\n');
  const enChanges = changes
    .map((c) => `- **${KIND_EN[c.kind]}:** ${c.en}`)
    .join('\n');

  const lines = [
    `DiagSpan Central \`${tag}\`（Linux \`amd64\`，${date}）正式 **Latest** 发行版 / Regular **Latest** Release.`,
    '',
    `- **Docker Hub 镜像 / Image:** \`${IMAGE_REPO}:${version}\``,
    `- **已校验摘要 / Verified digest:** \`${digest}\``,
    '- **按标签拉取 / Pull by tag:**',
    '  ```bash',
    `  docker pull ${IMAGE_REPO}:${version}`,
    '  ```',
    '- **按不可变摘要拉取（推荐） / Pull by immutable digest (recommended):**',
    '  ```bash',
    `  docker pull ${IMAGE_REPO}@${digest}`,
    '  ```',
    '',
    '---',
    '',
    '## 简体中文',
    '',
    '### 本版本变更',
    '',
    zhChanges,
    '',
    '### 固定版本下载与部署方式',
    '',
    '- **全新部署（Compose 部署包）：**',
    `  - 下载 [\`${composeName}\`](${dlBase}/${composeName}) 与 [\`SHA256SUMS.txt\`](${dlBase}/SHA256SUMS.txt)（\`SHA256SUMS.txt\` 仅对应 Compose 压缩包）。`,
    '  - 完整性校验：`sha256sum -c SHA256SUMS.txt`',
    `  - 快速部署指南：[deploy/central/hub/README.zh-CN.md](${hubGuideUrl})`,
    `- **从 \`${fromTag}\` 离线升级（单文件离线升级包）：**`,
    `  - 下载 [\`${runName}\`](${dlBase}/${runName}) 与 [\`${runShaName}\`](${dlBase}/${runShaName})。`,
    `  - **适用范围：** 仅适用于 Linux \`amd64\` 下从 \`${fromTag}\` 升级/回滚且采用**外置 MySQL + 单 \`central\` 服务（\`compose.yaml\` 与 \`.env\`）+ 既有独立反向代理**的部署；不适用于内置 MySQL（\`compose.yml\`）或实际运行中的多服务/多文件叠加栈。`,
    '  - **升级前备份：** 执行前请先由运维独立备份外置 MySQL、`central_dp_keys` 密钥卷、设备/TLS 证书及 `.env`。',
    `  - **完整性校验：** 运行前务必通过独立可信渠道核对整包 SHA-256（\`sha256sum -c ${runShaName}\`；校验值仅防文件损坏，不能替代发布者签名）。`,
    `  - **只读预检与升级：** 先运行只读预检 \`bash ${runName} --check\`，确认通过后再执行 \`bash ${runName}\`。`,
    `  - **回滚与限制：** 保留旧版镜像、\`.run\` 包与 \`.diagspan-updates/\` 目录；如需回滚可执行 \`bash ${runName} --rollback\`。回滚**仅恢复**应用镜像与 \`compose.yaml\`，**不会**自动回退或降级外置 MySQL 数据库（如需回退库状态，请停服后单独恢复升级前数据库备份）。`,
    `  - 离线升级与回滚运维手册：[deploy/central/update/README.zh-CN.md](${updateGuideUrl})`,
    '- **Windows 桌面端（`v0.2.0` 独立发行版，未变更）：**',
    `  - Windows 桌面程序保持独立发布于固定标签 [\`v0.2.0\`](${winTagUrl})（**非** GitHub **Latest**，请使用下方固定的 \`v0.2.0\` 链接，而非 **Latest**）：`,
    `  - [\`DiagSpan.Client.exe\`](${winDlBase}/DiagSpan.Client.exe)（协议 v4 mTLS，可连接 Central \`${tag}\` 或独立 Windows 服务端 \`v0.2.0\`）`,
    `  - [\`DiagSpan.Server.exe\`](${winDlBase}/DiagSpan.Server.exe)`,
    `  - [\`SHA256SUMS.txt\`](${winDlBase}/SHA256SUMS.txt)`,
    '',
    '---',
    '',
    '## English',
    '',
    '### What changed',
    '',
    enChanges,
    '',
    '### Version-pinned downloads and deployment paths',
    '',
    '- **Fresh install (Compose bundle):**',
    `  - Download [\`${composeName}\`](${dlBase}/${composeName}) and [\`SHA256SUMS.txt\`](${dlBase}/SHA256SUMS.txt) (\`SHA256SUMS.txt\` covers the Compose archive only).`,
    '  - Integrity verification: `sha256sum -c SHA256SUMS.txt`',
    `  - Deployment guide (Chinese): [deploy/central/hub/README.zh-CN.md](${hubGuideUrl})`,
    `- **Offline upgrade from \`${fromTag}\` (single-file updater):**`,
    `  - Download [\`${runName}\`](${dlBase}/${runName}) and [\`${runShaName}\`](${dlBase}/${runShaName}).`,
    `  - **Scope:** Only for Linux \`amd64\` upgrades/rollbacks from \`${fromTag}\` using **external MySQL, a single \`central\` service (\`compose.yaml\` + \`.env\`), and an existing independent reverse proxy**; excludes bundled MySQL (\`compose.yml\`) and active multi-service/multi-file overlay stacks.`,
    '  - **Backup before upgrading:** Independently back up external MySQL, the `central_dp_keys` DataProtection key volume, device/TLS certificates, and `.env` first.',
    `  - **Integrity verification:** Verify the full-package SHA-256 via an independently trusted channel before running (\`sha256sum -c ${runShaName}\`; checksums verify file integrity, not publisher identity).`,
    `  - **Read-only preflight and upgrade:** Run \`bash ${runName} --check\` first, then execute \`bash ${runName}\`.`,
    `  - **Rollback limits:** Keep the previous image, \`.run\` bundle, and \`.diagspan-updates/\` directory; roll back with \`bash ${runName} --rollback\`. Rollback restores the container image and \`compose.yaml\` only and does **not** automatically revert or downgrade external MySQL (restore your pre-upgrade database backup separately if needed).`,
    `  - Offline upgrade and rollback guide (Chinese): [deploy/central/update/README.zh-CN.md](${updateGuideUrl})`,
    '- **Windows desktop builds (`v0.2.0` independent release, unchanged):**',
    `  - Windows builds remain independently published at pinned tag [\`v0.2.0\`](${winTagUrl}) (**not** GitHub **Latest**; use the fixed \`v0.2.0\` links below instead of **Latest**):`,
    `  - [\`DiagSpan.Client.exe\`](${winDlBase}/DiagSpan.Client.exe) (Protocol v4 mTLS; connects to Central \`${tag}\` or standalone Windows server \`v0.2.0\`)`,
    `  - [\`DiagSpan.Server.exe\`](${winDlBase}/DiagSpan.Server.exe)`,
    `  - [\`SHA256SUMS.txt\`](${winDlBase}/SHA256SUMS.txt)`,
    '',
    `Commit: \`${commit}\``,
    '',
  ];

  const markdown = lines.join('\n');
  if (digest === DIGEST_PLACEHOLDER) {
    const count = markdown.split(DIGEST_PLACEHOLDER).length - 1;
    if (count !== 2) {
      throw new Error(`Expected exactly 2 digest placeholders, found ${count}`);
    }
  }
  return markdown;
}

async function main() {
  try {
    const opts = parseArgs(process.argv.slice(2));
    const entry = await loadCentralEntry(opts.notesSource, opts.version);
    const markdown = renderMarkdown({ ...opts, ...entry });
    if (opts.output) {
      fs.mkdirSync(path.dirname(opts.output), { recursive: true });
      fs.writeFileSync(opts.output, markdown, { encoding: 'utf-8' });
    } else {
      process.stdout.write(markdown);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error: ${msg}\n`);
    process.exit(1);
  }
}

await main();
