import type { DeviceSession, ManagedDevice, McpTokenDto, UserRole } from '../types/api';

export function formatUtcIso(iso: string | null | undefined): string {
  if (!iso) {
    return '—';
  }
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) {
    return iso;
  }
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function formatLocalTime(
  iso: string | null | undefined,
  locale: 'en' | 'zh' = 'en'
): string {
  if (!iso) {
    return '—';
  }
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) {
    return iso;
  }
  try {
    return new Date(ms).toLocaleString(locale === 'zh' ? 'zh-CN' : 'en-GB', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false
    });
  } catch {
    return formatUtcIso(iso);
  }
}

export function getMcpTokenStatus(
  token: Pick<McpTokenDto, 'revokedAtUtc' | 'expiresAtUtc'>,
  nowMs: number = Date.now()
): 'active' | 'expired' | 'revoked' {
  if (token.revokedAtUtc) {
    return 'revoked';
  }
  const expMs = Date.parse(token.expiresAtUtc);
  if (!Number.isNaN(expMs) && expMs <= nowMs) {
    return 'expired';
  }
  return 'active';
}

export function formatFingerprint(fingerprint: string): string {
  const normalized = fingerprint.replace(/\s+/g, '').toUpperCase();
  const chunks = normalized.match(/.{1,8}/g);
  return chunks ? chunks.join(' ') : normalized;
}

export function truncateFingerprint(fingerprint: string): string {
  const normalized = fingerprint.replace(/\s+/g, '').toUpperCase();
  if (normalized.length <= 24) {
    return normalized;
  }
  return `${normalized.slice(0, 16)}…${normalized.slice(-6)}`;
}

export function getRemainingSeconds(expiresAtUtc: string, nowMs: number): number {
  const expiryMs = Date.parse(expiresAtUtc);
  if (Number.isNaN(expiryMs)) {
    return 0;
  }
  return Math.max(0, Math.ceil((expiryMs - nowMs) / 1000));
}

export function formatCountdown(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(totalSeconds));
  const minutes = Math.floor(safe / 60);
  const seconds = safe % 60;
  return `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;
}

export function getUserInitials(username: string): string {
  const trimmed = username.trim();
  if (!trimmed) {
    return '?';
  }
  const parts = trimmed.split(/[.\s_-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return trimmed.slice(0, 2).toUpperCase();
}

export function parseMultilineEntries(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return '—';
  }
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[unitIdx]}`;
}

export function formatBytesPerSec(bps: number | null | undefined): string {
  const formatted = formatBytes(bps);
  return formatted === '—' ? '—' : `${formatted}/s`;
}

export function formatPercent(val: number | null | undefined): string {
  if (val === null || val === undefined || !Number.isFinite(val)) {
    return '—';
  }
  return `${val.toFixed(1)}%`;
}

export function calcUsedPercent(
  total: number | null | undefined,
  freeOrAvailable: number | null | undefined
): number | null {
  if (
    total === null ||
    total === undefined ||
    freeOrAvailable === null ||
    freeOrAvailable === undefined ||
    !Number.isFinite(total) ||
    !Number.isFinite(freeOrAvailable) ||
    total <= 0
  ) {
    return null;
  }
  const used = Math.max(0, total - freeOrAvailable);
  return Math.min(100, Math.max(0, (used / total) * 100));
}

export function formatUptime(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) {
    return '—';
  }
  const total = Math.floor(seconds);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0 || days > 0) parts.push(`${hours}h`);
  parts.push(`${minutes}m`);
  return parts.join(' ');
}

export function resolveDeviceSessionId(
  device: ManagedDevice,
  sessions: DeviceSession[],
  allDevices?: ManagedDevice[]
): string | null {
  if (!device.online) {
    return null;
  }
  if (device.sessionId && device.sessionId.length > 0) {
    if (allDevices) {
      const claimingDevices = allDevices.filter(
        (d) => d.online && d.sessionId === device.sessionId
      );
      if (claimingDevices.length > 1) {
        return null;
      }
    }
    const matching = sessions.filter((s) => s.sessionId === device.sessionId);
    if (matching.length > 1) {
      return null;
    }
    if (matching.length === 1) {
      const matched = matching[0];
      if (matched.deviceId && matched.deviceId !== device.deviceId) {
        return null;
      }
      return matched.sessionId;
    }
    return device.sessionId;
  }
  const byDeviceId = sessions.filter(
    (s) => Boolean(s.deviceId) && s.deviceId === device.deviceId
  );
  return byDeviceId.length === 1 ? byDeviceId[0].sessionId : null;
}

export function isAdminRole(role: UserRole): boolean {
  return role === 'admin';
}

export function canMutateRole(role: UserRole): boolean {
  return role !== 'viewer';
}

export function canReleaseSession(
  role: UserRole,
  username: string,
  owner: string | null
): boolean {
  if (!owner || !canMutateRole(role)) {
    return false;
  }
  return owner === username || role === 'admin';
}
