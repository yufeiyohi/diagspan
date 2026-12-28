import {
  ApiError,
  type AdminAuditPageResponse,
  type AdminAuditQueryParams,
  type AdminHistoryOverviewResponse,
  type AdminSystemSettingsResponse,
  type AuditLogRow,
  type AuditSource,
  type BugCheckDetailsDto,
  type ConnectivityCheckRequest,
  type ConnectivityCheckResult,
  type ConnectivityMethod,
  type CpuDetailsDto,
  type CreateMcpTokenRequest,
  type CreateMcpTokenResponse,
  type DashboardResponse,
  type DeviceGroup,
  type DeviceGroupInput,
  type DiagnosticDetailsDto,
  type DiagnosticEventDto,
  type DiagnosticOverviewDto,
  type DiagnosticScope,
  type DiagSpanApiClient,
  type DiskDetailDto,
  type FirewallProfileDetailDto,
  type HistoryCleanupResultDto,
  type HistoryPageResponse,
  type HistoryQueryParams,
  type HistoryRetentionMode,
  type HistorySettingsDto,
  type HistorySnapshotDetailResponse,
  type HistorySnapshotRow,
  type HistoryUsageDto,
  type HistoryUserGrantDto,
  type HotfixDetailDto,
  type LayoutMode,
  type LayoutUpdateResponse,
  type LoginRequest,
  type ManagedDevice,
  type McpAdminOverviewResponse,
  type McpAdminUserDto,
  type McpCallDto,
  type McpPersonalTokensResponse,
  type McpScope,
  type McpTokenDto,
  type MemoryDetailsDto,
  type NetworkAdapterDetailDto,
  type NetworkAdapterStatisticsDetailDto,
  type NetworkDetailsDto,
  type NetworkRouteDetailDto,
  type OsDetailsDto,
  type OverviewSummaryDto,
  type ProcessDetailDto,
  type ServiceDetailDto,
  type SessionDiagnosticsDto,
  type SessionWork,
  type SessionWorkUpdateRequest,
  type SystemDetailsDto,
  type SystemDeviceSettingsDto,
  type SystemLdapSettingsDto,
  type SystemRuntimeSettingsDto,
  type TcpConnectionDetailDto,
  type TcpListenerDetailDto,
  type UpdateAdminHistoryUserRequest,
  type UpdateAdminMcpSettingsRequest,
  type UpdateAdminMcpUserRequest,
  type UpdateAdminSystemSettingsRequest,
  type UserProfile,
  type UserRole,
  type WifiDetailsDto
} from '../types/api';

const VALID_ROLES: readonly UserRole[] = ['admin', 'lead', 'engineer', 'viewer'];
const VALID_LAYOUTS: readonly LayoutMode[] = ['table', 'board'];
const VALID_SCOPES: readonly DiagnosticScope[] = [
  'identity',
  'systemInfo',
  'network',
  'events',
  'refresh',
  'connectivity'
];
const VALID_METHODS: readonly ConnectivityMethod[] = ['dns', 'tcp', 'icmp'];
const VALID_MCP_SCOPES: readonly McpScope[] = ['read', 'refresh', 'connectivity', 'history'];
const VALID_HISTORY_MODES: readonly HistoryRetentionMode[] = ['off', 'latest', 'timeline'];
const VALID_AUDIT_SOURCES: readonly AuditSource[] = ['web', 'mcp', 'system'];

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isUserRole(value: unknown): value is UserRole {
  return typeof value === 'string' && VALID_ROLES.includes(value as UserRole);
}

function isLayoutMode(value: unknown): value is LayoutMode {
  return typeof value === 'string' && VALID_LAYOUTS.includes(value as LayoutMode);
}

function isConnectivityMethod(value: unknown): value is ConnectivityMethod {
  return typeof value === 'string' && VALID_METHODS.includes(value as ConnectivityMethod);
}

function parseNullableId(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function parseNullableString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function parseNullableNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function parseNullableBoolean(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

function parseStringArray(value: unknown, fieldName: string): string[] {
  if (!Array.isArray(value) || !value.every((entry) => typeof entry === 'string')) {
    throw new ApiError('invalid_response', 200, `Malformed ${fieldName} array`);
  }
  return value;
}

function parseOptionalStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((entry): entry is string => typeof entry === 'string');
}

function parseOptionalNumberArray(value: unknown): number[] {
  if (!Array.isArray(value)) return [];
  return value.filter((entry): entry is number => typeof entry === 'number' && Number.isFinite(entry));
}

export function resolveLayoutForAccount(
  role: UserRole,
  savedLayout: LayoutMode | null | undefined
): LayoutMode {
  if (isLayoutMode(savedLayout)) {
    return savedLayout;
  }
  return role === 'engineer' ? 'board' : 'table';
}

function parseUserProfile(data: unknown): UserProfile {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid user profile response');
  }
  if (
    typeof data.username !== 'string' ||
    !data.username ||
    !isUserRole(data.role) ||
    typeof data.csrfToken !== 'string' ||
    !data.csrfToken
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed user profile fields');
  }
  const layout = isLayoutMode(data.layout) ? data.layout : null;
  return {
    username: data.username,
    role: data.role,
    layout,
    csrfToken: data.csrfToken
  };
}

function parseDashboardResponse(data: unknown): DashboardResponse {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid dashboard payload');
  }
  if (
    typeof data.managedCount !== 'number' ||
    typeof data.onlineCount !== 'number' ||
    !Array.isArray(data.pending) ||
    !Array.isArray(data.sessions)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed dashboard fields');
  }
  return {
    managedCount: data.managedCount,
    onlineCount: data.onlineCount,
    pending: data.pending.map((item) => {
      if (!isRecord(item)) {
        throw new ApiError('invalid_response', 200, 'Malformed pending approval item');
      }
      return {
        requestId: String(item.requestId ?? ''),
        remoteAddress: String(item.remoteAddress ?? ''),
        clientVersion: String(item.clientVersion ?? ''),
        fingerprint: String(item.fingerprint ?? ''),
        expiresAtUtc: String(item.expiresAtUtc ?? ''),
        groupId: parseNullableId(item.groupId),
        suggestedGroupId: parseNullableId(item.suggestedGroupId)
      };
    }),
    sessions: data.sessions.map((item) => {
      if (!isRecord(item)) {
        throw new ApiError('invalid_response', 200, 'Malformed session item');
      }
      const parsed = {
        sessionId: String(item.sessionId ?? ''),
        computerName: String(item.computerName ?? ''),
        remoteAddress: String(item.remoteAddress ?? ''),
        clientVersion: String(item.clientVersion ?? ''),
        owner: parseNullableId(item.owner),
        connectedAtUtc: String(item.connectedAtUtc ?? ''),
        groupId: parseNullableId(item.groupId)
      };
      if ('deviceId' in item) {
        return { ...parsed, deviceId: parseNullableId(item.deviceId) };
      }
      return parsed;
    })
  };
}

function parseDeviceGroup(data: unknown): DeviceGroup {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid device group payload');
  }
  if (
    typeof data.id !== 'string' ||
    !data.id ||
    typeof data.name !== 'string' ||
    !data.name
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed device group fields');
  }
  return {
    id: data.id,
    name: data.name,
    cidrs: parseStringArray(data.cidrs, 'cidrs'),
    adGroupDns: parseStringArray(data.adGroupDns, 'adGroupDns')
  };
}

function parseDeviceGroups(data: unknown): DeviceGroup[] {
  if (!Array.isArray(data)) {
    throw new ApiError('invalid_response', 200, 'Expected device groups array');
  }
  return data.map(parseDeviceGroup);
}

function parseManagedDevice(data: unknown): ManagedDevice {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid managed device payload');
  }
  if (
    typeof data.deviceId !== 'string' ||
    !data.deviceId ||
    typeof data.computerName !== 'string' ||
    typeof data.lastIp !== 'string' ||
    typeof data.clientVersion !== 'string' ||
    typeof data.lastSeenAtUtc !== 'string' ||
    typeof data.online !== 'boolean'
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed managed device fields');
  }
  const parsed: ManagedDevice = {
    deviceId: data.deviceId,
    computerName: data.computerName,
    lastIp: data.lastIp,
    clientVersion: data.clientVersion,
    lastSeenAtUtc: data.lastSeenAtUtc,
    online: data.online,
    groupId: parseNullableId(data.groupId),
    suggestedGroupId: parseNullableId(data.suggestedGroupId)
  };
  if ('sessionId' in data) {
    parsed.sessionId = parseNullableId(data.sessionId);
  }
  return parsed;
}

function parseManagedDevices(data: unknown): ManagedDevice[] {
  if (!Array.isArray(data)) {
    throw new ApiError('invalid_response', 200, 'Expected managed devices array');
  }
  return data.map(parseManagedDevice);
}

function parseOverviewSummary(data: unknown): OverviewSummaryDto {
  const s = isRecord(data) ? data : {};
  return {
    cpuPercent: parseNullableNumber(s.cpuPercent),
    memoryTotalBytes: parseNullableNumber(s.memoryTotalBytes),
    memoryAvailableBytes: parseNullableNumber(s.memoryAvailableBytes),
    systemDriveTotalBytes: parseNullableNumber(s.systemDriveTotalBytes),
    systemDriveFreeBytes: parseNullableNumber(s.systemDriveFreeBytes),
    processCount: parseNullableNumber(s.processCount),
    serviceCount: parseNullableNumber(s.serviceCount),
    runningServiceCount: parseNullableNumber(s.runningServiceCount),
    adapterCount: parseNullableNumber(s.adapterCount),
    upAdapterCount: parseNullableNumber(s.upAdapterCount),
    systemErrorCount: parseNullableNumber(s.systemErrorCount),
    applicationErrorCount: parseNullableNumber(s.applicationErrorCount)
  };
}

function parseOverview(data: unknown): DiagnosticOverviewDto | null {
  if (data === null || data === undefined) return null;
  if (!isRecord(data) || typeof data.collectedAtUtc !== 'string') {
    throw new ApiError('invalid_response', 200, 'Malformed diagnostic overview');
  }
  return {
    windowsVersion: parseNullableString(data.windowsVersion),
    windowsBuild: parseNullableString(data.windowsBuild),
    osArchitecture: parseNullableString(data.osArchitecture),
    uptimeSeconds: parseNullableNumber(data.uptimeSeconds),
    collectedAtUtc: data.collectedAtUtc,
    summary: parseOverviewSummary(data.summary)
  };
}

function parseDiagnosticEvent(item: unknown): DiagnosticEventDto | null {
  if (!isRecord(item)) return null;
  return {
    logName: typeof item.logName === 'string' ? item.logName : '',
    eventRecordId: typeof item.eventRecordId === 'number' ? item.eventRecordId : 0,
    timeCreated: typeof item.timeCreated === 'string' ? item.timeCreated : '',
    providerName: typeof item.providerName === 'string' ? item.providerName : '',
    level: typeof item.level === 'string' ? item.level : '',
    eventId: typeof item.eventId === 'number' ? item.eventId : 0,
    message: parseNullableString(item.message),
    taskCategory: parseNullableString(item.taskCategory)
  };
}

function parseProcessDetail(item: unknown): ProcessDetailDto | null {
  if (!isRecord(item)) return null;
  // Explicitly omit process arguments / sanitizedArguments
  return {
    pid: parseNullableNumber(item.pid),
    name: parseNullableString(item.name),
    cpuPercent: parseNullableNumber(item.cpuPercent),
    workingSetBytes: parseNullableNumber(item.workingSetBytes),
    startTime: parseNullableString(item.startTime)
  };
}

function parseServiceDetail(item: unknown): ServiceDetailDto | null {
  if (!isRecord(item)) return null;
  return {
    name: parseNullableString(item.name),
    displayName: parseNullableString(item.displayName),
    status: parseNullableString(item.status),
    startType: parseNullableString(item.startType)
  };
}

function parseCpuDetails(data: unknown): CpuDetailsDto | null {
  if (!isRecord(data)) return null;
  return {
    usagePercent: parseNullableNumber(data.usagePercent),
    logicalProcessorCount: parseNullableNumber(data.logicalProcessorCount),
    perCoreUsagePercent: parseOptionalNumberArray(data.perCoreUsagePercent)
  };
}

function parseMemoryDetails(data: unknown): MemoryDetailsDto | null {
  if (!isRecord(data)) return null;
  return {
    totalBytes: parseNullableNumber(data.totalBytes),
    availableBytes: parseNullableNumber(data.availableBytes),
    committedBytes: parseNullableNumber(data.committedBytes),
    pagesPerSec: parseNullableNumber(data.pagesPerSec)
  };
}

function parseDiskDetail(item: unknown): DiskDetailDto | null {
  if (!isRecord(item)) return null;
  return {
    driveLetter: parseNullableString(item.driveLetter),
    totalBytes: parseNullableNumber(item.totalBytes),
    freeBytes: parseNullableNumber(item.freeBytes),
    readBytesPerSec: parseNullableNumber(item.readBytesPerSec),
    writeBytesPerSec: parseNullableNumber(item.writeBytesPerSec),
    avgDiskSecPerTransfer: parseNullableNumber(item.avgDiskSecPerTransfer)
  };
}

function parseHotfixDetail(item: unknown): HotfixDetailDto | null {
  if (!isRecord(item)) return null;
  return {
    kbId: parseNullableString(item.kbId),
    installedOn: parseNullableString(item.installedOn)
  };
}

function parseOsDetails(data: unknown): OsDetailsDto | null {
  if (!isRecord(data)) return null;
  return {
    installDate: parseNullableString(data.installDate),
    lastBootTime: parseNullableString(data.lastBootTime),
    pendingReboot: parseNullableBoolean(data.pendingReboot),
    recentHotfixes: Array.isArray(data.recentHotfixes)
      ? data.recentHotfixes.map(parseHotfixDetail).filter((x): x is HotfixDetailDto => x !== null)
      : []
  };
}

function parseBugCheckDetails(data: unknown): BugCheckDetailsDto | null {
  if (!isRecord(data)) return null;
  return {
    lastBugCheckCode: parseNullableString(data.lastBugCheckCode),
    lastBugCheckTime: parseNullableString(data.lastBugCheckTime),
    dumpFilePresent: parseNullableBoolean(data.dumpFilePresent)
  };
}

function parseSystemDetails(data: unknown): SystemDetailsDto | null {
  if (!isRecord(data)) return null;
  return {
    processes: Array.isArray(data.processes)
      ? data.processes.map(parseProcessDetail).filter((x): x is ProcessDetailDto => x !== null)
      : [],
    services: Array.isArray(data.services)
      ? data.services.map(parseServiceDetail).filter((x): x is ServiceDetailDto => x !== null)
      : [],
    cpu: parseCpuDetails(data.cpu),
    memory: parseMemoryDetails(data.memory),
    disks: Array.isArray(data.disks)
      ? data.disks.map(parseDiskDetail).filter((x): x is DiskDetailDto => x !== null)
      : [],
    os: parseOsDetails(data.os),
    bugCheck: parseBugCheckDetails(data.bugCheck),
    truncated: data.truncated === true
  };
}

function parseAdapterDetail(item: unknown): NetworkAdapterDetailDto | null {
  if (!isRecord(item)) return null;
  return {
    name: parseNullableString(item.name),
    interfaceIndex: parseNullableNumber(item.interfaceIndex),
    status: parseNullableString(item.status),
    linkSpeedMbps: parseNullableNumber(item.linkSpeedMbps),
    macAddress: parseNullableString(item.macAddress),
    ipv4Address: parseNullableString(item.ipv4Address),
    subnetMask: parseNullableString(item.subnetMask),
    defaultGateway: parseNullableString(item.defaultGateway),
    dnsServers: parseOptionalStringArray(item.dnsServers),
    dhcpEnabled: parseNullableBoolean(item.dhcpEnabled),
    mtu: parseNullableNumber(item.mtu)
  };
}

function parseAdapterStats(item: unknown): NetworkAdapterStatisticsDetailDto | null {
  if (!isRecord(item)) return null;
  return {
    interfaceIndex: parseNullableNumber(item.interfaceIndex),
    bytesReceivedPerSec: parseNullableNumber(item.bytesReceivedPerSec),
    bytesSentPerSec: parseNullableNumber(item.bytesSentPerSec),
    packetsReceivedErrors: parseNullableNumber(item.packetsReceivedErrors),
    packetsOutboundErrors: parseNullableNumber(item.packetsOutboundErrors),
    packetsReceivedDiscards: parseNullableNumber(item.packetsReceivedDiscards),
    packetsOutboundDiscards: parseNullableNumber(item.packetsOutboundDiscards)
  };
}

function parseRouteDetail(item: unknown): NetworkRouteDetailDto | null {
  if (!isRecord(item)) return null;
  return {
    destinationPrefix: parseNullableString(item.destinationPrefix),
    nextHop: parseNullableString(item.nextHop),
    interfaceIndex: parseNullableNumber(item.interfaceIndex),
    routeMetric: parseNullableNumber(item.routeMetric)
  };
}

function parseTcpConnection(item: unknown): TcpConnectionDetailDto | null {
  if (!isRecord(item)) return null;
  return {
    localAddress: parseNullableString(item.localAddress),
    localPort: parseNullableNumber(item.localPort),
    remoteAddress: parseNullableString(item.remoteAddress),
    remotePort: parseNullableNumber(item.remotePort),
    state: parseNullableString(item.state),
    owningPid: parseNullableNumber(item.owningPid)
  };
}

function parseTcpListener(item: unknown): TcpListenerDetailDto | null {
  if (!isRecord(item)) return null;
  return {
    localAddress: parseNullableString(item.localAddress),
    localPort: parseNullableNumber(item.localPort),
    owningPid: parseNullableNumber(item.owningPid)
  };
}

function parseFirewallProfile(item: unknown): FirewallProfileDetailDto | null {
  if (!isRecord(item)) return null;
  return {
    name: parseNullableString(item.name),
    enabled: parseNullableBoolean(item.enabled),
    defaultInboundAction: parseNullableString(item.defaultInboundAction)
  };
}

function parseWifiDetails(data: unknown): WifiDetailsDto | null {
  if (!isRecord(data)) return null;
  return {
    ssid: parseNullableString(data.ssid),
    signalQualityPercent: parseNullableNumber(data.signalQualityPercent),
    band: parseNullableString(data.band),
    channel: parseNullableNumber(data.channel)
  };
}

function parseNetworkDetails(data: unknown): NetworkDetailsDto | null {
  if (!isRecord(data)) return null;
  return {
    adapters: Array.isArray(data.adapters)
      ? data.adapters.map(parseAdapterDetail).filter((x): x is NetworkAdapterDetailDto => x !== null)
      : [],
    adapterStatistics: Array.isArray(data.adapterStatistics)
      ? data.adapterStatistics
          .map(parseAdapterStats)
          .filter((x): x is NetworkAdapterStatisticsDetailDto => x !== null)
      : [],
    routes: Array.isArray(data.routes)
      ? data.routes.map(parseRouteDetail).filter((x): x is NetworkRouteDetailDto => x !== null)
      : [],
    tcpConnections: Array.isArray(data.tcpConnections)
      ? data.tcpConnections
          .map(parseTcpConnection)
          .filter((x): x is TcpConnectionDetailDto => x !== null)
      : [],
    listeners: Array.isArray(data.listeners)
      ? data.listeners.map(parseTcpListener).filter((x): x is TcpListenerDetailDto => x !== null)
      : [],
    firewallProfiles: Array.isArray(data.firewallProfiles)
      ? data.firewallProfiles
          .map(parseFirewallProfile)
          .filter((x): x is FirewallProfileDetailDto => x !== null)
      : [],
    wifi: parseWifiDetails(data.wifi),
    truncated: data.truncated === true
  };
}

function parseDiagnosticDetails(data: unknown): DiagnosticDetailsDto | null {
  if (data === null || data === undefined) return null;
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Malformed diagnostic details');
  }
  // Whitelist projection only: explicitly excludes securityEvents & securityEventsTruncated
  return {
    domainName: parseNullableString(data.domainName),
    lastBootTime: parseNullableString(data.lastBootTime),
    systemInfo: parseSystemDetails(data.systemInfo),
    network: parseNetworkDetails(data.network),
    events: Array.isArray(data.events)
      ? data.events.map(parseDiagnosticEvent).filter((x): x is DiagnosticEventDto => x !== null)
      : null,
    eventsTruncated: data.eventsTruncated === true
  };
}

function parseSessionWork(data: unknown): SessionWork {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Malformed session work payload');
  }
  if (
    typeof data.ticket !== 'string' ||
    typeof data.notes !== 'string' ||
    typeof data.revision !== 'number' ||
    !Number.isFinite(data.revision)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed session work fields');
  }
  return {
    ticket: data.ticket,
    notes: data.notes,
    revision: data.revision,
    updatedAtUtc: parseNullableString(data.updatedAtUtc),
    updatedBy: parseNullableString(data.updatedBy)
  };
}

function parseSessionDiagnostics(data: unknown): SessionDiagnosticsDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid session diagnostics payload');
  }
  if (
    typeof data.sessionId !== 'string' ||
    !data.sessionId ||
    typeof data.computerName !== 'string' ||
    typeof data.remoteAddress !== 'string' ||
    typeof data.clientVersion !== 'string' ||
    typeof data.connectedAtUtc !== 'string' ||
    typeof data.isOwner !== 'boolean' ||
    typeof data.generation !== 'number' ||
    !Number.isFinite(data.generation) ||
    typeof data.canEdit !== 'boolean' ||
    typeof data.canRefresh !== 'boolean' ||
    typeof data.canCheck !== 'boolean' ||
    !Array.isArray(data.scopes) ||
    !Array.isArray(data.probeAliases)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed session diagnostics fields');
  }

  const scopes = data.scopes.filter(
    (s): s is DiagnosticScope =>
      typeof s === 'string' && VALID_SCOPES.includes(s as DiagnosticScope)
  );
  const probeAliases = data.probeAliases.filter(
    (a): a is string => typeof a === 'string' && a.length > 0
  );

  return {
    sessionId: data.sessionId,
    computerName: data.computerName,
    remoteAddress: data.remoteAddress,
    clientVersion: data.clientVersion,
    connectedAtUtc: data.connectedAtUtc,
    groupId: parseNullableId(data.groupId),
    owner: parseNullableId(data.owner),
    isOwner: data.isOwner,
    generation: data.generation,
    canEdit: data.canEdit,
    canRefresh: data.canRefresh,
    canCheck: data.canCheck,
    scopes,
    probeAliases,
    overview: parseOverview(data.overview),
    details: parseDiagnosticDetails(data.details),
    work: parseSessionWork(data.work)
  };
}

function parseConnectivityResult(data: unknown): ConnectivityCheckResult {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid connectivity check response');
  }
  if (
    typeof data.alias !== 'string' ||
    !isConnectivityMethod(data.method) ||
    typeof data.success !== 'boolean' ||
    typeof data.checkedAtUtc !== 'string'
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed connectivity check fields');
  }
  return {
    alias: data.alias,
    method: data.method,
    success: data.success,
    latencyMs: parseNullableNumber(data.latencyMs),
    errorCode: parseNullableString(data.errorCode),
    checkedAtUtc: data.checkedAtUtc
  };
}

function parseMcpToken(data: unknown): McpTokenDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid MCP token payload');
  }
  if (
    typeof data.id !== 'string' ||
    !data.id ||
    typeof data.name !== 'string' ||
    typeof data.userId !== 'string' ||
    typeof data.username !== 'string' ||
    typeof data.provider !== 'string' ||
    !Array.isArray(data.scopes) ||
    typeof data.createdAtUtc !== 'string' ||
    typeof data.expiresAtUtc !== 'string'
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed MCP token fields');
  }
  const scopes = data.scopes.filter(
    (s): s is McpScope =>
      typeof s === 'string' && VALID_MCP_SCOPES.includes(s as McpScope)
  );
  return {
    id: data.id,
    name: data.name,
    userId: data.userId,
    username: data.username,
    provider: data.provider,
    scopes,
    createdAtUtc: data.createdAtUtc,
    expiresAtUtc: data.expiresAtUtc,
    lastUsedAtUtc: parseNullableString(data.lastUsedAtUtc),
    revokedAtUtc: parseNullableString(data.revokedAtUtc)
  };
}

function parseMcpPersonalTokensResponse(data: unknown): McpPersonalTokensResponse {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid personal MCP tokens payload');
  }
  if (
    typeof data.enabled !== 'boolean' ||
    typeof data.userEnabled !== 'boolean' ||
    typeof data.allowHistory !== 'boolean' ||
    !Array.isArray(data.tokens)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed personal MCP tokens fields');
  }
  return {
    enabled: data.enabled,
    userEnabled: data.userEnabled,
    allowHistory: data.allowHistory,
    tokens: data.tokens.map(parseMcpToken)
  };
}

function parseCreateMcpTokenResponse(data: unknown): CreateMcpTokenResponse {
  if (!isRecord(data) || typeof data.secret !== 'string' || !data.secret) {
    throw new ApiError('invalid_response', 201, 'Malformed created MCP token payload');
  }
  return {
    token: parseMcpToken(data.token),
    secret: data.secret
  };
}

function parseMcpAdminUser(data: unknown): McpAdminUserDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid MCP admin user payload');
  }
  if (
    typeof data.userId !== 'string' ||
    !data.userId ||
    typeof data.username !== 'string' ||
    typeof data.provider !== 'string' ||
    typeof data.enabled !== 'boolean' ||
    typeof data.allowHistory !== 'boolean'
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed MCP admin user fields');
  }
  return {
    userId: data.userId,
    username: data.username,
    provider: data.provider,
    enabled: data.enabled,
    allowHistory: data.allowHistory
  };
}

function parseMcpCall(data: unknown): McpCallDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid MCP call payload');
  }
  if (
    typeof data.atUtc !== 'string' ||
    typeof data.username !== 'string' ||
    typeof data.tokenId !== 'string' ||
    typeof data.tool !== 'string' ||
    typeof data.outcome !== 'string'
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed MCP call fields');
  }
  return {
    atUtc: data.atUtc,
    username: data.username,
    tokenId: data.tokenId,
    tool: data.tool,
    outcome: data.outcome
  };
}

function parseMcpAdminOverviewResponse(data: unknown): McpAdminOverviewResponse {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid MCP admin overview payload');
  }
  if (
    typeof data.enabled !== 'boolean' ||
    typeof data.requestsPerMinute !== 'number' ||
    !Number.isFinite(data.requestsPerMinute) ||
    !Array.isArray(data.users) ||
    !Array.isArray(data.tokens) ||
    !Array.isArray(data.calls)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed MCP admin overview fields');
  }
  return {
    enabled: data.enabled,
    requestsPerMinute: data.requestsPerMinute,
    users: data.users.map(parseMcpAdminUser),
    tokens: data.tokens.map(parseMcpToken),
    calls: data.calls.map(parseMcpCall)
  };
}

function parseHistorySnapshotRow(data: unknown): HistorySnapshotRow {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid history snapshot row');
  }
  if (
    typeof data.id !== 'string' ||
    !data.id ||
    typeof data.sessionId !== 'string' ||
    typeof data.deviceId !== 'string' ||
    typeof data.computerName !== 'string' ||
    typeof data.generation !== 'number' ||
    !Number.isFinite(data.generation) ||
    typeof data.capturedAtUtc !== 'string' ||
    typeof data.reason !== 'string' ||
    typeof data.ticket !== 'string' ||
    typeof data.hasDetails !== 'boolean'
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed history snapshot row fields');
  }
  return {
    id: data.id,
    sessionId: data.sessionId,
    deviceId: data.deviceId,
    computerName: data.computerName,
    groupId: parseNullableId(data.groupId),
    generation: data.generation,
    capturedAtUtc: data.capturedAtUtc,
    reason: data.reason,
    ticket: data.ticket,
    hasDetails: data.hasDetails
  };
}

function parseHistoryPageResponse(data: unknown): HistoryPageResponse {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid history page payload');
  }
  if (
    !Array.isArray(data.items) ||
    typeof data.totalCount !== 'number' ||
    !Number.isFinite(data.totalCount) ||
    typeof data.offset !== 'number' ||
    !Number.isFinite(data.offset) ||
    typeof data.limit !== 'number' ||
    !Number.isFinite(data.limit)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed history page fields');
  }
  return {
    items: data.items.map(parseHistorySnapshotRow),
    totalCount: data.totalCount,
    offset: data.offset,
    limit: data.limit,
    nextOffset: parseNullableNumber(data.nextOffset)
  };
}

function parseHistorySnapshotDetailResponse(data: unknown): HistorySnapshotDetailResponse {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid history detail payload');
  }
  const overview = parseOverview(data.overview);
  if (!overview) {
    throw new ApiError('invalid_response', 200, 'Missing history snapshot overview');
  }
  return {
    snapshot: parseHistorySnapshotRow(data.snapshot),
    overview,
    details: parseDiagnosticDetails(data.details),
    work: parseSessionWork(data.work)
  };
}

function parseHistorySettings(data: unknown): HistorySettingsDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid history settings payload');
  }
  if (
    typeof data.mode !== 'string' ||
    !VALID_HISTORY_MODES.includes(data.mode as HistoryRetentionMode) ||
    typeof data.overviewDays !== 'number' ||
    !Number.isFinite(data.overviewDays) ||
    typeof data.detailsDays !== 'number' ||
    !Number.isFinite(data.detailsDays) ||
    typeof data.auditDays !== 'number' ||
    !Number.isFinite(data.auditDays) ||
    typeof data.mcpDays !== 'number' ||
    !Number.isFinite(data.mcpDays) ||
    typeof data.cleanupHourUtc !== 'number' ||
    !Number.isFinite(data.cleanupHourUtc)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed history settings fields');
  }
  return {
    mode: data.mode as HistoryRetentionMode,
    overviewDays: data.overviewDays,
    detailsDays: data.detailsDays,
    auditDays: data.auditDays,
    mcpDays: data.mcpDays,
    cleanupHourUtc: data.cleanupHourUtc
  };
}

function parseHistoryUserGrant(data: unknown): HistoryUserGrantDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid history user grant payload');
  }
  if (
    typeof data.userId !== 'string' ||
    !data.userId ||
    typeof data.username !== 'string' ||
    typeof data.provider !== 'string' ||
    typeof data.canView !== 'boolean' ||
    typeof data.canSave !== 'boolean'
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed history user grant fields');
  }
  return {
    userId: data.userId,
    username: data.username,
    provider: data.provider,
    canView: data.canView,
    canSave: data.canSave
  };
}

function parseHistoryUsage(data: unknown): HistoryUsageDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid history usage payload');
  }
  if (
    typeof data.snapshotCount !== 'number' ||
    !Number.isFinite(data.snapshotCount) ||
    typeof data.snapshotBytes !== 'number' ||
    !Number.isFinite(data.snapshotBytes) ||
    typeof data.auditCount !== 'number' ||
    !Number.isFinite(data.auditCount)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed history usage fields');
  }
  return {
    snapshotCount: data.snapshotCount,
    snapshotBytes: data.snapshotBytes,
    auditCount: data.auditCount,
    lastCleanupAtUtc: parseNullableString(data.lastCleanupAtUtc)
  };
}

function parseAdminHistoryOverviewResponse(data: unknown): AdminHistoryOverviewResponse {
  if (!isRecord(data) || !Array.isArray(data.users)) {
    throw new ApiError('invalid_response', 200, 'Invalid admin history overview payload');
  }
  return {
    settings: parseHistorySettings(data.settings),
    users: data.users.map(parseHistoryUserGrant),
    usage: parseHistoryUsage(data.usage)
  };
}

function parseHistoryCleanupResult(data: unknown): HistoryCleanupResultDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid cleanup result payload');
  }
  if (
    typeof data.snapshotsDeleted !== 'number' ||
    !Number.isFinite(data.snapshotsDeleted) ||
    typeof data.detailsCleared !== 'number' ||
    !Number.isFinite(data.detailsCleared) ||
    typeof data.auditsDeleted !== 'number' ||
    !Number.isFinite(data.auditsDeleted) ||
    typeof data.workDeleted !== 'number' ||
    !Number.isFinite(data.workDeleted)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed cleanup result fields');
  }
  return {
    snapshotsDeleted: data.snapshotsDeleted,
    detailsCleared: data.detailsCleared,
    auditsDeleted: data.auditsDeleted,
    workDeleted: data.workDeleted
  };
}

function parseAuditLogRow(data: unknown): AuditLogRow {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid audit log row');
  }
  if (
    typeof data.id !== 'string' ||
    !data.id ||
    typeof data.atUtc !== 'string' ||
    typeof data.source !== 'string' ||
    !VALID_AUDIT_SOURCES.includes(data.source as AuditSource) ||
    typeof data.actor !== 'string' ||
    typeof data.action !== 'string' ||
    typeof data.outcome !== 'string'
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed audit log row fields');
  }
  return {
    id: data.id,
    atUtc: data.atUtc,
    source: data.source as AuditSource,
    actor: data.actor,
    action: data.action,
    target: parseNullableString(data.target),
    outcome: data.outcome
  };
}

function parseAdminAuditPageResponse(data: unknown): AdminAuditPageResponse {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid admin audit page payload');
  }
  if (
    !Array.isArray(data.items) ||
    typeof data.totalCount !== 'number' ||
    !Number.isFinite(data.totalCount) ||
    typeof data.offset !== 'number' ||
    !Number.isFinite(data.offset) ||
    typeof data.limit !== 'number' ||
    !Number.isFinite(data.limit)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed admin audit page fields');
  }
  return {
    items: data.items.map(parseAuditLogRow),
    totalCount: data.totalCount,
    offset: data.offset,
    limit: data.limit,
    nextOffset: parseNullableNumber(data.nextOffset)
  };
}

function parseSystemRuntimeSettings(data: unknown): SystemRuntimeSettingsDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid system runtime settings payload');
  }
  if (
    typeof data.sessionTimeoutMinutes !== 'number' ||
    !Number.isFinite(data.sessionTimeoutMinutes) ||
    typeof data.loginPermitLimit !== 'number' ||
    !Number.isFinite(data.loginPermitLimit) ||
    typeof data.loginWindowSeconds !== 'number' ||
    !Number.isFinite(data.loginWindowSeconds) ||
    typeof data.actionTimeoutSeconds !== 'number' ||
    !Number.isFinite(data.actionTimeoutSeconds) ||
    typeof data.actionCooldownMs !== 'number' ||
    !Number.isFinite(data.actionCooldownMs)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed system runtime settings fields');
  }
  return {
    sessionTimeoutMinutes: data.sessionTimeoutMinutes,
    loginPermitLimit: data.loginPermitLimit,
    loginWindowSeconds: data.loginWindowSeconds,
    actionTimeoutSeconds: data.actionTimeoutSeconds,
    actionCooldownMs: data.actionCooldownMs
  };
}

function parseSystemDeviceSettings(data: unknown): SystemDeviceSettingsDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid system device settings payload');
  }
  if (
    typeof data.enabled !== 'boolean' ||
    typeof data.approvalTimeoutSeconds !== 'number' ||
    !Number.isFinite(data.approvalTimeoutSeconds) ||
    typeof data.sessionLifetimeMinutes !== 'number' ||
    !Number.isFinite(data.sessionLifetimeMinutes) ||
    typeof data.disconnectGraceSeconds !== 'number' ||
    !Number.isFinite(data.disconnectGraceSeconds)
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed system device settings fields');
  }
  return {
    enabled: data.enabled,
    approvalTimeoutSeconds: data.approvalTimeoutSeconds,
    sessionLifetimeMinutes: data.sessionLifetimeMinutes,
    disconnectGraceSeconds: data.disconnectGraceSeconds
  };
}

function parseSystemLdapSettings(data: unknown): SystemLdapSettingsDto {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid system LDAP settings payload');
  }
  if (
    typeof data.enabled !== 'boolean' ||
    typeof data.serverUrl !== 'string' ||
    typeof data.searchBaseDn !== 'string' ||
    typeof data.bindDn !== 'string' ||
    typeof data.userPrincipalDomain !== 'string' ||
    typeof data.userFilterAttribute !== 'string' ||
    typeof data.timeoutSeconds !== 'number' ||
    !Number.isFinite(data.timeoutSeconds) ||
    typeof data.hasBindPassword !== 'boolean'
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed system LDAP settings fields');
  }
  return {
    enabled: data.enabled,
    serverUrl: data.serverUrl,
    searchBaseDn: data.searchBaseDn,
    bindDn: data.bindDn,
    userPrincipalDomain: data.userPrincipalDomain,
    userFilterAttribute: data.userFilterAttribute,
    timeoutSeconds: data.timeoutSeconds,
    adminGroups: parseStringArray(data.adminGroups, 'adminGroups'),
    leadGroups: parseStringArray(data.leadGroups, 'leadGroups'),
    engineerGroups: parseStringArray(data.engineerGroups, 'engineerGroups'),
    viewerGroups: parseStringArray(data.viewerGroups, 'viewerGroups'),
    hasBindPassword: data.hasBindPassword
  };
}

function parseAdminSystemSettingsResponse(data: unknown): AdminSystemSettingsResponse {
  if (!isRecord(data)) {
    throw new ApiError('invalid_response', 200, 'Invalid admin system settings payload');
  }
  if (
    typeof data.revision !== 'number' ||
    !Number.isFinite(data.revision) ||
    typeof data.canEditLdap !== 'boolean' ||
    typeof data.deviceRunning !== 'boolean' ||
    typeof data.deviceRestartRequired !== 'boolean'
  ) {
    throw new ApiError('invalid_response', 200, 'Malformed admin system settings fields');
  }
  return {
    revision: data.revision,
    canEditLdap: data.canEditLdap,
    deviceRunning: data.deviceRunning,
    deviceRestartRequired: data.deviceRestartRequired,
    runtime: parseSystemRuntimeSettings(data.runtime),
    device: parseSystemDeviceSettings(data.device),
    ldap: parseSystemLdapSettings(data.ldap)
  };
}

function classifyHttpError(status: number): ApiError {
  if (status === 400) {
    return new ApiError('bad_request', 400, 'Invalid request');
  }
  if (status === 401) {
    return new ApiError('unauthorized', 401, 'Authentication required');
  }
  if (status === 403) {
    return new ApiError('forbidden', 403, 'Permission denied');
  }
  if (status === 409) {
    return new ApiError('conflict', 409, 'Resource state conflict');
  }
  if (status === 429) {
    return new ApiError('busy', 429, 'Session is busy with another live request');
  }
  if (status === 504) {
    return new ApiError('timeout', 504, 'Diagnostic request timed out');
  }
  if (status === 502) {
    return new ApiError('upstream_error', 502, 'Device or upstream error');
  }
  return new ApiError('server', status, `Request failed with status ${status}`);
}

export function createApiClient(
  fetchImpl: typeof fetch = globalThis.fetch.bind(globalThis)
): DiagSpanApiClient {
  let csrfToken: string | null = null;

  async function request(
    url: string,
    options: {
      method: 'GET' | 'POST' | 'PUT' | 'DELETE';
      body?: unknown;
      includeDiagSpanHeader?: boolean;
      includeCsrfHeader?: boolean;
    }
  ): Promise<Response> {
    const headers: Record<string, string> = {
      Accept: 'application/json'
    };

    if (options.includeDiagSpanHeader) {
      headers['Content-Type'] = 'application/json';
      headers['X-DiagSpan'] = '1';
    }

    if (options.includeCsrfHeader && csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }

    const init: RequestInit = {
      method: options.method,
      credentials: 'same-origin',
      headers
    };

    if (options.body !== undefined) {
      init.body = JSON.stringify(options.body);
    }

    try {
      return await fetchImpl(url, init);
    } catch (err) {
      const isOffline =
        typeof navigator !== 'undefined' && navigator.onLine === false;
      throw new ApiError(
        isOffline ? 'offline' : 'network',
        null,
        err instanceof Error ? err.message : 'Network error'
      );
    }
  }

  async function parseJson(response: Response): Promise<unknown> {
    try {
      return await response.json();
    } catch {
      throw new ApiError('invalid_response', response.status, 'Invalid JSON response');
    }
  }

  function assertNoContent(response: Response, clearCsrfOnSuccess = false): void {
    if (response.status === 204) {
      if (clearCsrfOnSuccess) {
        csrfToken = null;
      }
      return;
    }
    if (response.status === 401) {
      csrfToken = null;
      throw classifyHttpError(401);
    }
    if (!response.ok) {
      throw classifyHttpError(response.status);
    }
    throw new ApiError(
      'invalid_response',
      response.status,
      `Expected 204 No Content, got ${response.status}`
    );
  }

  return {
    clearCsrfToken() {
      csrfToken = null;
    },

    async getMe(): Promise<UserProfile | null> {
      const response = await request('/api/me', { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
        return null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      const profile = parseUserProfile(await parseJson(response));
      csrfToken = profile.csrfToken;
      return profile;
    },

    async login(payload: LoginRequest): Promise<UserProfile> {
      const response = await request('/api/login', {
        method: 'POST',
        body: {
          username: payload.username,
          password: payload.password,
          provider: payload.provider
        },
        includeDiagSpanHeader: true,
        includeCsrfHeader: false
      });

      if (response.status === 401) {
        csrfToken = null;
        throw new ApiError('unauthorized', 401, 'Invalid credentials');
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }

      const profile = parseUserProfile(await parseJson(response));
      csrfToken = profile.csrfToken;
      return profile;
    },

    async logout(): Promise<void> {
      const response = await request('/api/logout', {
        method: 'POST',
        body: {},
        includeDiagSpanHeader: true,
        includeCsrfHeader: true
      });
      assertNoContent(response, true);
    },

    async updateLayout(layout: LayoutMode): Promise<LayoutUpdateResponse> {
      const response = await request('/api/me/layout', {
        method: 'PUT',
        body: { layout },
        includeDiagSpanHeader: true,
        includeCsrfHeader: true
      });

      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }

      const data = (await parseJson(response)) as Record<string, unknown>;
      if (!data || !isLayoutMode(data.layout)) {
        throw new ApiError('invalid_response', response.status, 'Invalid layout response');
      }
      return { layout: data.layout };
    },

    async getDashboard(): Promise<DashboardResponse> {
      const response = await request('/api/dashboard', { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseDashboardResponse(await parseJson(response));
    },

    async approveRequest(requestId: string): Promise<void> {
      const response = await request(
        `/api/approvals/${encodeURIComponent(requestId)}/approve`,
        {
          method: 'POST',
          body: {},
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async rejectRequest(requestId: string): Promise<void> {
      const response = await request(
        `/api/approvals/${encodeURIComponent(requestId)}/reject`,
        {
          method: 'POST',
          body: {},
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async claimSession(sessionId: string): Promise<void> {
      const response = await request(
        `/api/sessions/${encodeURIComponent(sessionId)}/claim`,
        {
          method: 'POST',
          body: {},
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async releaseSession(sessionId: string): Promise<void> {
      const response = await request(
        `/api/sessions/${encodeURIComponent(sessionId)}/release`,
        {
          method: 'POST',
          body: {},
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async getDeviceGroups(): Promise<DeviceGroup[]> {
      const response = await request('/api/device-groups', { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseDeviceGroups(await parseJson(response));
    },

    async createDeviceGroup(payload: DeviceGroupInput): Promise<DeviceGroup> {
      const response = await request('/api/device-groups', {
        method: 'POST',
        body: {
          name: payload.name,
          cidrs: payload.cidrs,
          adGroupDns: payload.adGroupDns
        },
        includeDiagSpanHeader: true,
        includeCsrfHeader: true
      });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseDeviceGroup(await parseJson(response));
    },

    async updateDeviceGroup(id: string, payload: DeviceGroupInput): Promise<DeviceGroup> {
      const response = await request(`/api/device-groups/${encodeURIComponent(id)}`, {
        method: 'PUT',
        body: {
          name: payload.name,
          cidrs: payload.cidrs,
          adGroupDns: payload.adGroupDns
        },
        includeDiagSpanHeader: true,
        includeCsrfHeader: true
      });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseDeviceGroup(await parseJson(response));
    },

    async deleteDeviceGroup(id: string): Promise<void> {
      const response = await request(`/api/device-groups/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        body: {},
        includeDiagSpanHeader: true,
        includeCsrfHeader: true
      });
      assertNoContent(response);
    },

    async getDevices(): Promise<ManagedDevice[]> {
      const response = await request('/api/devices', { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseManagedDevices(await parseJson(response));
    },

    async setDeviceGroup(deviceId: string, groupId: string | null): Promise<void> {
      const response = await request(
        `/api/devices/${encodeURIComponent(deviceId)}/group`,
        {
          method: 'PUT',
          body: { groupId },
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async setApprovalGroup(requestId: string, groupId: string | null): Promise<void> {
      const response = await request(
        `/api/approvals/${encodeURIComponent(requestId)}/group`,
        {
          method: 'PUT',
          body: { groupId },
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async revokeDevice(deviceId: string): Promise<void> {
      const response = await request(
        `/api/devices/${encodeURIComponent(deviceId)}/revoke`,
        {
          method: 'POST',
          body: { confirm: true },
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async getSessionDiagnostics(sessionId: string): Promise<SessionDiagnosticsDto> {
      const response = await request(
        `/api/sessions/${encodeURIComponent(sessionId)}/diagnostics`,
        { method: 'GET' }
      );
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseSessionDiagnostics(await parseJson(response));
    },

    async refreshSessionDiagnostics(
      sessionId: string,
      generation: number
    ): Promise<SessionDiagnosticsDto> {
      const response = await request(
        `/api/sessions/${encodeURIComponent(sessionId)}/diagnostics/refresh`,
        {
          method: 'POST',
          body: { generation },
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseSessionDiagnostics(await parseJson(response));
    },

    async runConnectivityCheck(
      sessionId: string,
      payload: ConnectivityCheckRequest
    ): Promise<ConnectivityCheckResult> {
      const response = await request(
        `/api/sessions/${encodeURIComponent(sessionId)}/diagnostics/connectivity`,
        {
          method: 'POST',
          body: {
            generation: payload.generation,
            alias: payload.alias,
            method: payload.method
          },
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseConnectivityResult(await parseJson(response));
    },

    async updateSessionWork(
      sessionId: string,
      payload: SessionWorkUpdateRequest
    ): Promise<SessionWork> {
      const response = await request(
        `/api/sessions/${encodeURIComponent(sessionId)}/diagnostics/work`,
        {
          method: 'PUT',
          body: {
            generation: payload.generation,
            ticket: payload.ticket,
            notes: payload.notes,
            revision: payload.revision
          },
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseSessionWork(await parseJson(response));
    },

    async getMcpTokens(): Promise<McpPersonalTokensResponse> {
      const response = await request('/api/mcp/tokens', { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseMcpPersonalTokensResponse(await parseJson(response));
    },

    async createMcpToken(payload: CreateMcpTokenRequest): Promise<CreateMcpTokenResponse> {
      const response = await request('/api/mcp/tokens', {
        method: 'POST',
        body: {
          name: payload.name,
          expiresInDays: payload.expiresInDays,
          scopes: payload.scopes
        },
        includeDiagSpanHeader: true,
        includeCsrfHeader: true
      });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (response.status !== 201) {
        if (!response.ok) {
          throw classifyHttpError(response.status);
        }
        throw new ApiError(
          'invalid_response',
          response.status,
          `Expected 201 Created, got ${response.status}`
        );
      }
      return parseCreateMcpTokenResponse(await parseJson(response));
    },

    async revokeMcpToken(tokenId: string): Promise<void> {
      const response = await request(
        `/api/mcp/tokens/${encodeURIComponent(tokenId)}/revoke`,
        {
          method: 'POST',
          body: {},
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async getAdminMcp(): Promise<McpAdminOverviewResponse> {
      const response = await request('/api/admin/mcp', { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseMcpAdminOverviewResponse(await parseJson(response));
    },

    async updateAdminMcpSettings(payload: UpdateAdminMcpSettingsRequest): Promise<void> {
      const response = await request('/api/admin/mcp/settings', {
        method: 'PUT',
        body: {
          enabled: payload.enabled,
          requestsPerMinute: payload.requestsPerMinute
        },
        includeDiagSpanHeader: true,
        includeCsrfHeader: true
      });
      assertNoContent(response);
    },

    async updateAdminMcpUser(
      userId: string,
      payload: UpdateAdminMcpUserRequest
    ): Promise<void> {
      const response = await request(
        `/api/admin/mcp/users/${encodeURIComponent(userId)}`,
        {
          method: 'PUT',
          body: {
            enabled: payload.enabled,
            allowHistory: payload.allowHistory
          },
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async revokeAdminMcpToken(tokenId: string): Promise<void> {
      const response = await request(
        `/api/admin/mcp/tokens/${encodeURIComponent(tokenId)}/revoke`,
        {
          method: 'POST',
          body: {},
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async getHistory(params: HistoryQueryParams = {}): Promise<HistoryPageResponse> {
      const search = new URLSearchParams();
      const deviceId = params.deviceId?.trim() ?? '';
      const sessionId = params.sessionId?.trim() ?? '';
      const ticket = params.ticket?.trim() ?? '';
      const offset = Math.max(0, Math.floor(params.offset ?? 0));
      const limit = Math.min(100, Math.max(1, Math.floor(params.limit ?? 25)));
      if (deviceId) search.set('deviceId', deviceId);
      if (sessionId) search.set('sessionId', sessionId);
      if (ticket) search.set('ticket', ticket);
      search.set('offset', String(offset));
      search.set('limit', String(limit));

      const response = await request(`/api/history?${search.toString()}`, { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseHistoryPageResponse(await parseJson(response));
    },

    async getHistorySnapshot(id: string): Promise<HistorySnapshotDetailResponse> {
      const response = await request(`/api/history/${encodeURIComponent(id)}`, { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseHistorySnapshotDetailResponse(await parseJson(response));
    },

    async saveSessionHistorySnapshot(
      sessionId: string,
      generation: number
    ): Promise<HistorySnapshotRow> {
      const response = await request(
        `/api/sessions/${encodeURIComponent(sessionId)}/history`,
        {
          method: 'POST',
          body: { generation, confirm: true },
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      if (response.status === 401) {
        csrfToken = null;
      }
      if (response.status !== 201) {
        if (!response.ok) {
          throw classifyHttpError(response.status);
        }
        throw new ApiError(
          'invalid_response',
          response.status,
          `Expected 201 Created, got ${response.status}`
        );
      }
      return parseHistorySnapshotRow(await parseJson(response));
    },

    async getAdminHistory(): Promise<AdminHistoryOverviewResponse> {
      const response = await request('/api/admin/history', { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseAdminHistoryOverviewResponse(await parseJson(response));
    },

    async updateAdminHistorySettings(payload: HistorySettingsDto): Promise<void> {
      const response = await request('/api/admin/history/settings', {
        method: 'PUT',
        body: {
          mode: payload.mode,
          overviewDays: payload.overviewDays,
          detailsDays: payload.detailsDays,
          auditDays: payload.auditDays,
          mcpDays: payload.mcpDays,
          cleanupHourUtc: payload.cleanupHourUtc
        },
        includeDiagSpanHeader: true,
        includeCsrfHeader: true
      });
      assertNoContent(response);
    },

    async updateAdminHistoryUser(
      userId: string,
      payload: UpdateAdminHistoryUserRequest
    ): Promise<void> {
      const response = await request(
        `/api/admin/history/users/${encodeURIComponent(userId)}`,
        {
          method: 'PUT',
          body: {
            canView: payload.canView,
            canSave: payload.canSave
          },
          includeDiagSpanHeader: true,
          includeCsrfHeader: true
        }
      );
      assertNoContent(response);
    },

    async runAdminHistoryCleanup(): Promise<HistoryCleanupResultDto> {
      const response = await request('/api/admin/history/cleanup', {
        method: 'POST',
        body: { confirm: true },
        includeDiagSpanHeader: true,
        includeCsrfHeader: true
      });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseHistoryCleanupResult(await parseJson(response));
    },

    async getAdminAudit(params: AdminAuditQueryParams = {}): Promise<AdminAuditPageResponse> {
      const search = new URLSearchParams();
      const source = params.source?.trim() ?? '';
      const action = params.action?.trim() ?? '';
      const offset = Math.max(0, Math.floor(params.offset ?? 0));
      const limit = Math.min(100, Math.max(1, Math.floor(params.limit ?? 25)));
      if (source) search.set('source', source);
      if (action) search.set('action', action);
      search.set('offset', String(offset));
      search.set('limit', String(limit));

      const response = await request(`/api/admin/audit?${search.toString()}`, { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseAdminAuditPageResponse(await parseJson(response));
    },

    async getAdminSystemSettings(): Promise<AdminSystemSettingsResponse> {
      const response = await request('/api/admin/system-settings', { method: 'GET' });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseAdminSystemSettingsResponse(await parseJson(response));
    },

    async updateAdminSystemSettings(
      payload: UpdateAdminSystemSettingsRequest
    ): Promise<AdminSystemSettingsResponse> {
      let body: Record<string, unknown>;
      if ('reset' in payload && payload.reset === true) {
        body = { revision: payload.revision, reset: true };
      } else {
        const update = payload as Extract<
          UpdateAdminSystemSettingsRequest,
          { runtime?: unknown; device?: unknown; ldap?: unknown }
        >;
        body = { revision: update.revision };
        if (update.runtime !== undefined) {
          body.runtime = {
            sessionTimeoutMinutes: update.runtime.sessionTimeoutMinutes,
            loginPermitLimit: update.runtime.loginPermitLimit,
            loginWindowSeconds: update.runtime.loginWindowSeconds,
            actionTimeoutSeconds: update.runtime.actionTimeoutSeconds,
            actionCooldownMs: update.runtime.actionCooldownMs
          };
        }
        if (update.device !== undefined) {
          body.device = {
            enabled: update.device.enabled,
            approvalTimeoutSeconds: update.device.approvalTimeoutSeconds,
            sessionLifetimeMinutes: update.device.sessionLifetimeMinutes,
            disconnectGraceSeconds: update.device.disconnectGraceSeconds
          };
        }
        if (update.ldap !== undefined) {
          const ldapBody: Record<string, unknown> = {
            enabled: update.ldap.enabled,
            serverUrl: update.ldap.serverUrl ?? '',
            searchBaseDn: update.ldap.searchBaseDn ?? '',
            bindDn: update.ldap.bindDn ?? '',
            userPrincipalDomain: update.ldap.userPrincipalDomain ?? '',
            userFilterAttribute: update.ldap.userFilterAttribute ?? '',
            timeoutSeconds: update.ldap.timeoutSeconds,
            adminGroups: update.ldap.adminGroups ?? [],
            leadGroups: update.ldap.leadGroups ?? [],
            engineerGroups: update.ldap.engineerGroups ?? [],
            viewerGroups: update.ldap.viewerGroups ?? []
          };
          if (update.ldap.clearBindPassword === true) {
            ldapBody.clearBindPassword = true;
          } else if (
            typeof update.ldap.bindPassword === 'string' &&
            update.ldap.bindPassword.trim().length > 0
          ) {
            ldapBody.bindPassword = update.ldap.bindPassword;
          }
          body.ldap = ldapBody;
        }
      }

      const response = await request('/api/admin/system-settings', {
        method: 'PUT',
        body,
        includeDiagSpanHeader: true,
        includeCsrfHeader: true
      });
      if (response.status === 401) {
        csrfToken = null;
      }
      if (!response.ok) {
        throw classifyHttpError(response.status);
      }
      return parseAdminSystemSettingsResponse(await parseJson(response));
    }
  };
}
