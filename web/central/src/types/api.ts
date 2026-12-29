export type UserRole = 'admin' | 'lead' | 'engineer' | 'viewer';

export type LayoutMode = 'table' | 'board';

export type LoginProvider = 'local' | 'ldap';

export type WorkspaceSection =
  | 'workspace'
  | 'devices'
  | 'groups'
  | 'diagnostics'
  | 'history'
  | 'mcp'
  | 'admin-mcp'
  | 'admin-history'
  | 'admin-audit'
  | 'admin-settings';

export type HistoryRetentionMode = 'off' | 'latest' | 'timeline';

export type AuditSource = 'web' | 'mcp' | 'system';

export type McpScope = 'read' | 'refresh' | 'connectivity' | 'history';

export type DiagnosticScope =
  | 'identity'
  | 'systemInfo'
  | 'network'
  | 'events'
  | 'refresh'
  | 'connectivity';

export type ConnectivityMethod = 'dns' | 'tcp' | 'icmp';

export interface UserProfile {
  username: string;
  role: UserRole;
  layout: LayoutMode | null;
  csrfToken: string;
}

export interface LoginRequest {
  username: string;
  password: string;
  provider: LoginProvider;
}

export interface LayoutUpdateResponse {
  layout: LayoutMode;
}

export interface PendingApproval {
  requestId: string;
  remoteAddress: string;
  clientVersion: string;
  fingerprint: string;
  expiresAtUtc: string;
  groupId?: string | null;
  suggestedGroupId?: string | null;
}

export interface DeviceSession {
  sessionId: string;
  computerName: string;
  remoteAddress: string;
  clientVersion: string;
  owner: string | null;
  connectedAtUtc: string;
  groupId?: string | null;
  deviceId?: string | null;
}

export interface DashboardResponse {
  managedCount: number;
  onlineCount: number;
  pending: PendingApproval[];
  sessions: DeviceSession[];
}

export interface DeviceGroup {
  id: string;
  name: string;
  cidrs: string[];
  adGroupDns: string[];
}

export interface DeviceGroupInput {
  name: string;
  cidrs: string[];
  adGroupDns: string[];
}

export interface ManagedDevice {
  deviceId: string;
  computerName: string;
  lastIp: string;
  clientVersion: string;
  lastSeenAtUtc: string;
  online: boolean;
  groupId: string | null;
  suggestedGroupId: string | null;
  sessionId?: string | null;
}

export interface OverviewSummaryDto {
  cpuPercent: number | null;
  memoryTotalBytes: number | null;
  memoryAvailableBytes: number | null;
  systemDriveTotalBytes: number | null;
  systemDriveFreeBytes: number | null;
  processCount: number | null;
  serviceCount: number | null;
  runningServiceCount: number | null;
  adapterCount: number | null;
  upAdapterCount: number | null;
  systemErrorCount: number | null;
  applicationErrorCount: number | null;
}

export interface DiagnosticOverviewDto {
  windowsVersion: string | null;
  windowsBuild: string | null;
  osArchitecture: string | null;
  uptimeSeconds: number | null;
  collectedAtUtc: string;
  summary: OverviewSummaryDto;
}

export interface DiagnosticEventDto {
  logName: string;
  eventRecordId: number;
  timeCreated: string;
  providerName: string;
  level: string;
  eventId: number;
  message: string | null;
  taskCategory: string | null;
}

export interface NetworkAdapterDetailDto {
  name: string | null;
  interfaceIndex: number | null;
  status: string | null;
  linkSpeedMbps: number | null;
  macAddress: string | null;
  ipv4Address: string | null;
  subnetMask: string | null;
  defaultGateway: string | null;
  dnsServers: string[];
  dhcpEnabled: boolean | null;
  mtu: number | null;
}

export interface NetworkAdapterStatisticsDetailDto {
  interfaceIndex: number | null;
  bytesReceivedPerSec: number | null;
  bytesSentPerSec: number | null;
  packetsReceivedErrors: number | null;
  packetsOutboundErrors: number | null;
  packetsReceivedDiscards: number | null;
  packetsOutboundDiscards: number | null;
}

export interface NetworkRouteDetailDto {
  destinationPrefix: string | null;
  nextHop: string | null;
  interfaceIndex: number | null;
  routeMetric: number | null;
}

export interface TcpConnectionDetailDto {
  localAddress: string | null;
  localPort: number | null;
  remoteAddress: string | null;
  remotePort: number | null;
  state: string | null;
  owningPid: number | null;
}

export interface TcpListenerDetailDto {
  localAddress: string | null;
  localPort: number | null;
  owningPid: number | null;
}

export interface FirewallProfileDetailDto {
  name: string | null;
  enabled: boolean | null;
  defaultInboundAction: string | null;
}

export interface WifiDetailsDto {
  ssid: string | null;
  signalQualityPercent: number | null;
  band: string | null;
  channel: number | null;
}

export interface NetworkDetailsDto {
  adapters: NetworkAdapterDetailDto[];
  adapterStatistics: NetworkAdapterStatisticsDetailDto[];
  routes: NetworkRouteDetailDto[];
  tcpConnections: TcpConnectionDetailDto[];
  listeners: TcpListenerDetailDto[];
  firewallProfiles: FirewallProfileDetailDto[];
  wifi: WifiDetailsDto | null;
  truncated: boolean;
}

export interface ProcessDetailDto {
  pid: number | null;
  name: string | null;
  cpuPercent: number | null;
  workingSetBytes: number | null;
  startTime: string | null;
}

export interface ServiceDetailDto {
  name: string | null;
  displayName: string | null;
  status: string | null;
  startType: string | null;
}

export interface CpuDetailsDto {
  usagePercent: number | null;
  logicalProcessorCount: number | null;
  perCoreUsagePercent: number[];
}

export interface MemoryDetailsDto {
  totalBytes: number | null;
  availableBytes: number | null;
  committedBytes: number | null;
  pagesPerSec: number | null;
}

export interface DiskDetailDto {
  driveLetter: string | null;
  totalBytes: number | null;
  freeBytes: number | null;
  readBytesPerSec: number | null;
  writeBytesPerSec: number | null;
  avgDiskSecPerTransfer: number | null;
}

export interface HotfixDetailDto {
  kbId: string | null;
  installedOn: string | null;
}

export interface OsDetailsDto {
  installDate: string | null;
  lastBootTime: string | null;
  pendingReboot: boolean | null;
  recentHotfixes: HotfixDetailDto[];
}

export interface BugCheckDetailsDto {
  lastBugCheckCode: string | null;
  lastBugCheckTime: string | null;
  dumpFilePresent: boolean | null;
}

export interface SystemDetailsDto {
  processes: ProcessDetailDto[];
  services: ServiceDetailDto[];
  cpu: CpuDetailsDto | null;
  memory: MemoryDetailsDto | null;
  disks: DiskDetailDto[];
  os: OsDetailsDto | null;
  bugCheck: BugCheckDetailsDto | null;
  truncated: boolean;
}

export interface DiagnosticDetailsDto {
  domainName: string | null;
  lastBootTime: string | null;
  systemInfo: SystemDetailsDto | null;
  network: NetworkDetailsDto | null;
  events: DiagnosticEventDto[] | null;
  eventsTruncated: boolean;
}

export interface SessionWork {
  ticket: string;
  notes: string;
  revision: number;
  updatedAtUtc: string | null;
  updatedBy: string | null;
}

export interface SessionDiagnosticsDto {
  sessionId: string;
  computerName: string;
  remoteAddress: string;
  clientVersion: string;
  connectedAtUtc: string;
  groupId: string | null;
  owner: string | null;
  isOwner: boolean;
  generation: number;
  canEdit: boolean;
  canRefresh: boolean;
  canCheck: boolean;
  scopes: DiagnosticScope[];
  probeAliases: string[];
  overview: DiagnosticOverviewDto | null;
  details: DiagnosticDetailsDto | null;
  work: SessionWork;
}

export interface ConnectivityCheckRequest {
  generation: number;
  alias: string;
  method: ConnectivityMethod;
}

export interface ConnectivityCheckResult {
  alias: string;
  method: ConnectivityMethod;
  success: boolean;
  latencyMs: number | null;
  errorCode: string | null;
  checkedAtUtc: string;
}

export interface SessionWorkUpdateRequest {
  generation: number;
  ticket: string;
  notes: string;
  revision: number;
}

export interface McpTokenDto {
  id: string;
  name: string;
  userId: string;
  username: string;
  provider: string;
  scopes: McpScope[];
  createdAtUtc: string;
  expiresAtUtc: string;
  lastUsedAtUtc: string | null;
  revokedAtUtc: string | null;
}

export interface McpPersonalTokensResponse {
  enabled: boolean;
  userEnabled: boolean;
  allowHistory: boolean;
  tokens: McpTokenDto[];
}

export interface CreateMcpTokenRequest {
  name: string;
  expiresInDays: number;
  scopes: McpScope[];
}

export interface CreateMcpTokenResponse {
  token: McpTokenDto;
  secret: string;
}

export interface McpAdminUserDto {
  userId: string;
  username: string;
  provider: string;
  enabled: boolean;
  allowHistory: boolean;
}

export interface McpCallDto {
  atUtc: string;
  username: string;
  tokenId: string;
  tool: string;
  outcome: string;
}

export interface McpAdminOverviewResponse {
  enabled: boolean;
  requestsPerMinute: number;
  users: McpAdminUserDto[];
  tokens: McpTokenDto[];
  calls: McpCallDto[];
}

export interface UpdateAdminMcpSettingsRequest {
  enabled: boolean;
  requestsPerMinute: number;
}

export interface UpdateAdminMcpUserRequest {
  enabled: boolean;
  allowHistory: boolean;
}

export interface HistoryQueryParams {
  deviceId?: string;
  sessionId?: string;
  ticket?: string;
  offset?: number;
  limit?: number;
}

export interface HistorySnapshotRow {
  id: string;
  sessionId: string;
  deviceId: string;
  computerName: string;
  groupId: string | null;
  generation: number;
  capturedAtUtc: string;
  reason: string;
  ticket: string;
  hasDetails: boolean;
}

export interface HistoryPageResponse {
  items: HistorySnapshotRow[];
  totalCount: number;
  offset: number;
  limit: number;
  nextOffset: number | null;
}

export interface HistorySnapshotDetailResponse {
  snapshot: HistorySnapshotRow;
  overview: DiagnosticOverviewDto;
  details: DiagnosticDetailsDto | null;
  work: SessionWork;
}

export interface HistorySettingsDto {
  mode: HistoryRetentionMode;
  overviewDays: number;
  detailsDays: number;
  auditDays: number;
  mcpDays: number;
  cleanupHourUtc: number;
}

export interface HistoryUserGrantDto {
  userId: string;
  username: string;
  provider: string;
  canView: boolean;
  canSave: boolean;
}

export interface HistoryUsageDto {
  snapshotCount: number;
  snapshotBytes: number;
  auditCount: number;
  lastCleanupAtUtc: string | null;
}

export interface AdminHistoryOverviewResponse {
  settings: HistorySettingsDto;
  users: HistoryUserGrantDto[];
  usage: HistoryUsageDto;
}

export interface UpdateAdminHistoryUserRequest {
  canView: boolean;
  canSave: boolean;
}

export interface HistoryCleanupResultDto {
  snapshotsDeleted: number;
  detailsCleared: number;
  auditsDeleted: number;
  workDeleted: number;
}

export interface AdminAuditQueryParams {
  source?: AuditSource | '';
  action?: string;
  offset?: number;
  limit?: number;
}

export interface AuditLogRow {
  id: string;
  atUtc: string;
  source: AuditSource;
  actor: string;
  action: string;
  target: string | null;
  outcome: string;
}

export interface AdminAuditPageResponse {
  items: AuditLogRow[];
  totalCount: number;
  offset: number;
  limit: number;
  nextOffset: number | null;
}

export interface SystemRuntimeSettingsDto {
  sessionTimeoutMinutes: number;
  loginPermitLimit: number;
  loginWindowSeconds: number;
  actionTimeoutSeconds: number;
  actionCooldownMs: number;
}

export interface SystemDeviceSettingsDto {
  enabled: boolean;
  approvalTimeoutSeconds: number;
  sessionLifetimeMinutes: number;
  disconnectGraceSeconds: number;
}

export interface SystemLdapSettingsDto {
  enabled: boolean;
  serverUrl: string;
  searchBaseDn: string;
  bindDn: string;
  userPrincipalDomain: string;
  userFilterAttribute: string;
  timeoutSeconds: number;
  adminGroups: string[];
  leadGroups: string[];
  engineerGroups: string[];
  viewerGroups: string[];
  hasBindPassword: boolean;
}

export interface AdminSystemSettingsResponse {
  revision: number;
  canEditLdap: boolean;
  deviceRunning: boolean;
  deviceRestartRequired: boolean;
  runtime: SystemRuntimeSettingsDto;
  device: SystemDeviceSettingsDto;
  ldap: SystemLdapSettingsDto;
}

export interface SystemLdapSettingsUpdateInput {
  enabled: boolean;
  serverUrl: string;
  searchBaseDn: string;
  bindDn: string;
  userPrincipalDomain: string;
  userFilterAttribute: string;
  timeoutSeconds: number;
  adminGroups: string[];
  leadGroups: string[];
  engineerGroups: string[];
  viewerGroups: string[];
  bindPassword?: string;
  clearBindPassword?: boolean;
}

export type UpdateAdminSystemSettingsRequest =
  | {
      revision: number;
      reset: true;
    }
  | {
      revision: number;
      runtime?: SystemRuntimeSettingsDto;
      device?: SystemDeviceSettingsDto;
      ldap?: SystemLdapSettingsUpdateInput;
    };

export type ApiErrorCode =
  | 'bad_request'
  | 'unauthorized'
  | 'forbidden'
  | 'conflict'
  | 'busy'
  | 'timeout'
  | 'upstream_error'
  | 'network'
  | 'offline'
  | 'server'
  | 'invalid_response';

export class ApiError extends Error {
  readonly status: number | null;
  readonly code: ApiErrorCode;

  constructor(code: ApiErrorCode, status: number | null, message: string) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
  }
}

export interface DiagSpanApiClient {
  getMe(): Promise<UserProfile | null>;
  login(payload: LoginRequest): Promise<UserProfile>;
  logout(): Promise<void>;
  updateLayout(layout: LayoutMode): Promise<LayoutUpdateResponse>;
  getDashboard(): Promise<DashboardResponse>;
  approveRequest(requestId: string): Promise<void>;
  rejectRequest(requestId: string): Promise<void>;
  claimSession(sessionId: string): Promise<void>;
  releaseSession(sessionId: string): Promise<void>;
  getDeviceGroups(): Promise<DeviceGroup[]>;
  createDeviceGroup(payload: DeviceGroupInput): Promise<DeviceGroup>;
  updateDeviceGroup(id: string, payload: DeviceGroupInput): Promise<DeviceGroup>;
  deleteDeviceGroup(id: string): Promise<void>;
  getDevices(): Promise<ManagedDevice[]>;
  setDeviceGroup(deviceId: string, groupId: string | null): Promise<void>;
  setApprovalGroup(requestId: string, groupId: string | null): Promise<void>;
  revokeDevice(deviceId: string): Promise<void>;
  getSessionDiagnostics(sessionId: string): Promise<SessionDiagnosticsDto>;
  refreshSessionDiagnostics(sessionId: string, generation: number): Promise<SessionDiagnosticsDto>;
  runConnectivityCheck(
    sessionId: string,
    payload: ConnectivityCheckRequest
  ): Promise<ConnectivityCheckResult>;
  updateSessionWork(
    sessionId: string,
    payload: SessionWorkUpdateRequest
  ): Promise<SessionWork>;
  getMcpTokens(): Promise<McpPersonalTokensResponse>;
  createMcpToken(payload: CreateMcpTokenRequest): Promise<CreateMcpTokenResponse>;
  revokeMcpToken(tokenId: string): Promise<void>;
  getAdminMcp(): Promise<McpAdminOverviewResponse>;
  updateAdminMcpSettings(payload: UpdateAdminMcpSettingsRequest): Promise<void>;
  updateAdminMcpUser(userId: string, payload: UpdateAdminMcpUserRequest): Promise<void>;
  revokeAdminMcpToken(tokenId: string): Promise<void>;
  getHistory(params?: HistoryQueryParams): Promise<HistoryPageResponse>;
  getHistorySnapshot(id: string): Promise<HistorySnapshotDetailResponse>;
  saveSessionHistorySnapshot(sessionId: string, generation: number): Promise<HistorySnapshotRow>;
  getAdminHistory(): Promise<AdminHistoryOverviewResponse>;
  updateAdminHistorySettings(payload: HistorySettingsDto): Promise<void>;
  updateAdminHistoryUser(userId: string, payload: UpdateAdminHistoryUserRequest): Promise<void>;
  runAdminHistoryCleanup(): Promise<HistoryCleanupResultDto>;
  getAdminAudit(params?: AdminAuditQueryParams): Promise<AdminAuditPageResponse>;
  getAdminSystemSettings(): Promise<AdminSystemSettingsResponse>;
  updateAdminSystemSettings(
    payload: UpdateAdminSystemSettingsRequest
  ): Promise<AdminSystemSettingsResponse>;
  clearCsrfToken(): void;
}
