import { computed, ref } from 'vue';
import { resolveLayoutForAccount } from '../api/client';
import type { MessageKey } from '../i18n/messages';
import { getMcpTokenStatus, isAdminRole } from '../utils/format';
import {
  ApiError,
  type AdminAuditQueryParams,
  type AdminHistoryOverviewResponse,
  type AdminSystemSettingsResponse,
  type AuditLogRow,
  type AuditSource,
  type ConnectivityCheckResult,
  type ConnectivityMethod,
  type CreateMcpTokenRequest,
  type DashboardResponse,
  type DeviceGroup,
  type DeviceGroupInput,
  type DiagSpanApiClient,
  type HistoryCleanupResultDto,
  type HistoryQueryParams,
  type HistorySettingsDto,
  type HistorySnapshotDetailResponse,
  type HistorySnapshotRow,
  type LayoutMode,
  type LoginProvider,
  type ManagedDevice,
  type McpAdminOverviewResponse,
  type McpPersonalTokensResponse,
  type SessionDiagnosticsDto,
  type UpdateAdminHistoryUserRequest,
  type UpdateAdminMcpSettingsRequest,
  type UpdateAdminMcpUserRequest,
  type UpdateAdminSystemSettingsRequest,
  type UserProfile,
  type WorkspaceSection
} from '../types/api';

export type AuthPhase = 'booting' | 'boot_error' | 'unauthenticated' | 'authenticated';

export interface ActionResult {
  ok: boolean;
  errorKey?: MessageKey;
}

function mapActionErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'bad_request') return 'diagErrorBadRequest';
    if (err.code === 'forbidden') return 'actionErrorForbidden';
    if (err.code === 'conflict') return 'actionErrorConflict';
    if (err.code === 'busy') return 'diagErrorBusy';
    if (err.code === 'timeout') return 'diagErrorTimeout';
    if (err.code === 'upstream_error') return 'diagErrorUpstream';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'actionErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'actionErrorServer';
}

function mapDiagnosticsErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'bad_request') return 'diagErrorBadRequest';
    if (err.code === 'forbidden') return 'diagErrorForbidden';
    if (err.code === 'conflict') return 'diagErrorConflict';
    if (err.code === 'busy') return 'diagErrorBusy';
    if (err.code === 'timeout') return 'diagErrorTimeout';
    if (err.code === 'upstream_error') return 'diagErrorUpstream';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'actionErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'diagErrorLoad';
}

function mapDashboardErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'forbidden') return 'dashboardErrorForbidden';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'dashboardErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'dashboardErrorServer';
}

function mapDevicesErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'forbidden') return 'devicesErrorForbidden';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'devicesErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'devicesErrorServer';
}

function mapGroupsErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'forbidden') return 'groupsErrorForbidden';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'groupsErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'groupsErrorServer';
}

function mapMcpPersonalErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'forbidden') return 'mcpErrorForbidden';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'actionErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'mcpErrorLoad';
}

function mapMcpAdminErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'forbidden') return 'adminMcpErrorForbidden';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'actionErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'adminMcpErrorLoad';
}

function mapHistoryErrorKey(err: unknown, fallback: MessageKey = 'historyErrorLoad'): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'forbidden') return 'historyErrorForbidden';
    if (err.status === 404) return 'historyErrorNotFound';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'actionErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return fallback;
}

function mapAdminHistoryErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'forbidden') return 'adminHistoryErrorForbidden';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'actionErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'adminHistoryErrorLoad';
}

function mapAdminAuditErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'forbidden') return 'adminAuditErrorForbidden';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'actionErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'adminAuditErrorLoad';
}

function mapAdminSystemSettingsErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'bad_request') return 'adminSettingsErrorInvalid';
    if (err.code === 'forbidden') return 'adminSettingsErrorForbidden';
    if (err.code === 'conflict') return 'adminSettingsErrorConflict';
    if (err.code === 'offline') return 'dashboardErrorOffline';
    if (err.code === 'network') return 'actionErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'adminSettingsErrorLoad';
}

function mapLoginErrorKey(err: unknown): MessageKey {
  if (err instanceof ApiError) {
    if (err.code === 'unauthorized') return 'loginErrorInvalid';
    if (err.code === 'offline') return 'loginErrorOffline';
    if (err.code === 'network') return 'loginErrorNetwork';
    if (err.code === 'invalid_response') return 'actionErrorInvalidResponse';
  }
  return 'loginErrorServer';
}

export function createCentralStore(api: DiagSpanApiClient) {
  let sessionEpoch = 0;
  let dashboardRequestSeq = 0;
  let devicesRequestSeq = 0;
  let groupsRequestSeq = 0;
  let diagnosticsRequestSeq = 0;
  let diagnosticsReloadSeq = 0;
  let diagnosticsRefreshSeq = 0;
  let diagnosticsCheckSeq = 0;
  let diagnosticsWorkSeq = 0;
  let mcpPersonalRequestSeq = 0;
  let mcpAdminRequestSeq = 0;
  let mcpSecretContextVersion = 0;
  let historyListRequestSeq = 0;
  let historyDetailRequestSeq = 0;
  let historyCompareRequestSeq = 0;
  let adminHistoryRequestSeq = 0;
  let adminAuditRequestSeq = 0;
  let adminSystemSettingsRequestSeq = 0;
  let adminSystemSettingsSaveSeq = 0;

  const phase = ref<AuthPhase>('booting');
  const bootErrorKey = ref<MessageKey | null>(null);
  const user = ref<UserProfile | null>(null);
  const layout = ref<LayoutMode>('table');
  const activeSection = ref<WorkspaceSection>('workspace');
  const previousSection = ref<
    | 'workspace'
    | 'devices'
    | 'groups'
    | 'history'
    | 'mcp'
    | 'admin-mcp'
    | 'admin-history'
    | 'admin-audit'
    | 'admin-settings'
  >('workspace');
  const sessionVersion = ref(0);
  const scopeInvalidatedVersion = ref(0);

  const loginPending = ref(false);
  const loginErrorKey = ref<MessageKey | null>(null);
  const logoutPending = ref(false);

  const layoutSaving = ref(false);
  const layoutErrorKey = ref<MessageKey | null>(null);

  const dashboard = ref<DashboardResponse | null>(null);
  const dashboardLoading = ref(false);
  const dashboardErrorKey = ref<MessageKey | null>(null);
  const lastSyncedAtUtc = ref<string | null>(null);

  const devices = ref<ManagedDevice[]>([]);
  const devicesLoading = ref(false);
  const devicesLoaded = ref(false);
  const devicesErrorKey = ref<MessageKey | null>(null);

  const deviceGroups = ref<DeviceGroup[]>([]);
  const groupsLoading = ref(false);
  const groupsLoaded = ref(false);
  const groupsErrorKey = ref<MessageKey | null>(null);

  const activeDiagnosticsSessionId = ref<string | null>(null);
  const diagnostics = ref<SessionDiagnosticsDto | null>(null);
  const diagnosticsLoading = ref(false);
  const diagnosticsRefreshing = ref(false);
  const diagnosticsErrorKey = ref<MessageKey | null>(null);
  const connectivityChecking = ref(false);
  const connectivityResults = ref<ConnectivityCheckResult[]>([]);
  const connectivityErrorKey = ref<MessageKey | null>(null);
  const workSaving = ref(false);
  const workErrorKey = ref<MessageKey | null>(null);
  const workConflict = ref(false);
  const workNoticeKey = ref<MessageKey | null>(null);
  const diagnosticsResetVersion = ref(0);

  const mcpPersonal = ref<McpPersonalTokensResponse | null>(null);
  const mcpPersonalLoading = ref(false);
  const mcpPersonalLoaded = ref(false);
  const mcpPersonalErrorKey = ref<MessageKey | null>(null);
  const mcpCreatedSecret = ref<{ tokenId: string; tokenName: string; secret: string } | null>(null);

  const mcpAdmin = ref<McpAdminOverviewResponse | null>(null);
  const mcpAdminLoading = ref(false);
  const mcpAdminLoaded = ref(false);
  const mcpAdminErrorKey = ref<MessageKey | null>(null);

  const historyFilters = ref<{
    deviceId: string;
    sessionId: string;
    ticket: string;
    offset: number;
    limit: number;
  }>({
    deviceId: '',
    sessionId: '',
    ticket: '',
    offset: 0,
    limit: 25
  });
  const historyItems = ref<HistorySnapshotRow[]>([]);
  const historyTotalCount = ref(0);
  const historyOffset = ref(0);
  const historyLimit = ref(25);
  const historyNextOffset = ref<number | null>(null);
  const historyLoading = ref(false);
  const historyLoaded = ref(false);
  const historyErrorKey = ref<MessageKey | null>(null);

  const activeHistoryDetail = ref<HistorySnapshotDetailResponse | null>(null);
  const historyDetailLoading = ref(false);
  const historyDetailErrorKey = ref<MessageKey | null>(null);

  const historyComparePair = ref<
    [HistorySnapshotDetailResponse, HistorySnapshotDetailResponse] | null
  >(null);
  const historyCompareLoading = ref(false);
  const historyCompareErrorKey = ref<MessageKey | null>(null);

  const adminHistory = ref<AdminHistoryOverviewResponse | null>(null);
  const adminHistoryLoading = ref(false);
  const adminHistoryLoaded = ref(false);
  const adminHistoryErrorKey = ref<MessageKey | null>(null);
  const lastHistoryCleanupResult = ref<HistoryCleanupResultDto | null>(null);

  const adminAuditFilters = ref<{
    source: AuditSource | '';
    action: string;
    offset: number;
    limit: number;
  }>({
    source: '',
    action: '',
    offset: 0,
    limit: 25
  });
  const adminAuditItems = ref<AuditLogRow[]>([]);
  const adminAuditTotalCount = ref(0);
  const adminAuditOffset = ref(0);
  const adminAuditLimit = ref(25);
  const adminAuditNextOffset = ref<number | null>(null);
  const adminAuditLoading = ref(false);
  const adminAuditLoaded = ref(false);
  const adminAuditErrorKey = ref<MessageKey | null>(null);

  const adminSystemSettings = ref<AdminSystemSettingsResponse | null>(null);
  const adminSystemSettingsLoading = ref(false);
  const adminSystemSettingsLoaded = ref(false);
  const adminSystemSettingsSaving = ref(false);
  const adminSystemSettingsErrorKey = ref<MessageKey | null>(null);
  const adminSystemSettingsConflict = ref(false);
  const adminSystemSettingsNoticeKey = ref<MessageKey | null>(null);
  const adminSystemSettingsRevisionVersion = ref(0);

  const inFlightActions = ref<Record<string, boolean>>({});
  const actionErrorKey = ref<MessageKey | null>(null);
  const actionNoticeKey = ref<MessageKey | null>(null);
  const isOffline = ref<boolean>(
    typeof navigator !== 'undefined' ? navigator.onLine === false : false
  );

  function setOnlineStatus(online: boolean) {
    isOffline.value = !online;
  }

  function clearDiagnosticsState(clearSessionId = true) {
    diagnosticsRequestSeq += 1;
    diagnosticsReloadSeq += 1;
    diagnosticsRefreshSeq += 1;
    diagnosticsCheckSeq += 1;
    diagnosticsWorkSeq += 1;
    if (clearSessionId) {
      activeDiagnosticsSessionId.value = null;
    }
    diagnostics.value = null;
    diagnosticsLoading.value = false;
    diagnosticsRefreshing.value = false;
    diagnosticsErrorKey.value = null;
    connectivityChecking.value = false;
    connectivityResults.value = [];
    connectivityErrorKey.value = null;
    workSaving.value = false;
    workErrorKey.value = null;
    workConflict.value = false;
    workNoticeKey.value = null;
    diagnosticsResetVersion.value += 1;
  }

  function resetDiagnosticsContextForSwitch() {
    diagnosticsCheckSeq += 1;
    diagnosticsWorkSeq += 1;
    connectivityChecking.value = false;
    connectivityResults.value = [];
    connectivityErrorKey.value = null;
    workSaving.value = false;
    workErrorKey.value = null;
    workConflict.value = false;
    workNoticeKey.value = null;
    diagnosticsResetVersion.value += 1;
  }

  function clearDiagnosticsOnConflictOrOffline() {
    diagnosticsRequestSeq += 1;
    diagnosticsCheckSeq += 1;
    diagnosticsWorkSeq += 1;
    diagnostics.value = null;
    connectivityChecking.value = false;
    connectivityResults.value = [];
    connectivityErrorKey.value = null;
    workSaving.value = false;
    workErrorKey.value = null;
    workConflict.value = false;
    workNoticeKey.value = null;
    diagnosticsResetVersion.value += 1;
  }

  function clearWorkNotice() {
    workNoticeKey.value = null;
  }

  function invalidateMcpSecretContext() {
    mcpSecretContextVersion += 1;
    mcpCreatedSecret.value = null;
  }

  function dismissMcpCreatedSecret() {
    invalidateMcpSecretContext();
  }

  function clearMcpState() {
    mcpPersonalRequestSeq += 1;
    mcpAdminRequestSeq += 1;
    historyListRequestSeq += 1;
    historyDetailRequestSeq += 1;
    historyCompareRequestSeq += 1;
    adminHistoryRequestSeq += 1;
    adminAuditRequestSeq += 1;
    adminSystemSettingsRequestSeq += 1;
    adminSystemSettingsSaveSeq += 1;
    invalidateMcpSecretContext();
    mcpPersonal.value = null;
    mcpPersonalLoading.value = false;
    mcpPersonalLoaded.value = false;
    mcpPersonalErrorKey.value = null;
    mcpAdmin.value = null;
    mcpAdminLoading.value = false;
    mcpAdminLoaded.value = false;
    mcpAdminErrorKey.value = null;
  }

  function clearHistoryState(resetFilters = false) {
    historyListRequestSeq += 1;
    historyDetailRequestSeq += 1;
    historyCompareRequestSeq += 1;
    historyItems.value = [];
    historyTotalCount.value = 0;
    historyOffset.value = 0;
    historyNextOffset.value = null;
    historyLoading.value = false;
    historyLoaded.value = false;
    historyErrorKey.value = null;
    activeHistoryDetail.value = null;
    historyDetailLoading.value = false;
    historyDetailErrorKey.value = null;
    historyComparePair.value = null;
    historyCompareLoading.value = false;
    historyCompareErrorKey.value = null;
    if (resetFilters) {
      historyFilters.value = { deviceId: '', sessionId: '', ticket: '', offset: 0, limit: 25 };
      historyLimit.value = 25;
    }
  }

  function clearAdminHistoryAndAuditState(resetFilters = false) {
    adminHistoryRequestSeq += 1;
    adminAuditRequestSeq += 1;
    adminHistory.value = null;
    adminHistoryLoading.value = false;
    adminHistoryLoaded.value = false;
    adminHistoryErrorKey.value = null;
    lastHistoryCleanupResult.value = null;
    adminAuditItems.value = [];
    adminAuditTotalCount.value = 0;
    adminAuditOffset.value = 0;
    adminAuditNextOffset.value = null;
    adminAuditLoading.value = false;
    adminAuditLoaded.value = false;
    adminAuditErrorKey.value = null;
    if (resetFilters) {
      adminAuditFilters.value = { source: '', action: '', offset: 0, limit: 25 };
      adminAuditLimit.value = 25;
    }
  }

  function clearAdminSystemSettingsState() {
    adminSystemSettingsRequestSeq += 1;
    adminSystemSettingsSaveSeq += 1;
    adminSystemSettings.value = null;
    adminSystemSettingsLoading.value = false;
    adminSystemSettingsLoaded.value = false;
    adminSystemSettingsSaving.value = false;
    adminSystemSettingsErrorKey.value = null;
    adminSystemSettingsConflict.value = false;
    adminSystemSettingsNoticeKey.value = null;
  }

  function clearSensitiveData() {
    dashboard.value = null;
    dashboardLoading.value = false;
    dashboardErrorKey.value = null;
    lastSyncedAtUtc.value = null;

    devices.value = [];
    devicesLoading.value = false;
    devicesLoaded.value = false;
    devicesErrorKey.value = null;

    deviceGroups.value = [];
    groupsLoading.value = false;
    groupsLoaded.value = false;
    groupsErrorKey.value = null;

    clearDiagnosticsState(true);
    clearMcpState();
    clearHistoryState(true);
    clearAdminHistoryAndAuditState(true);
    clearAdminSystemSettingsState();

    layoutSaving.value = false;
    layoutErrorKey.value = null;
    inFlightActions.value = {};
    actionErrorKey.value = null;
    actionNoticeKey.value = null;
  }

  function invalidateScopedData() {
    dashboardRequestSeq += 1;
    devicesRequestSeq += 1;
    groupsRequestSeq += 1;
    diagnosticsRequestSeq += 1;
    diagnosticsCheckSeq += 1;
    diagnosticsWorkSeq += 1;
    mcpPersonalRequestSeq += 1;
    mcpAdminRequestSeq += 1;

    dashboard.value = null;
    dashboardLoading.value = false;
    lastSyncedAtUtc.value = null;

    devices.value = [];
    devicesLoading.value = false;
    devicesLoaded.value = false;

    deviceGroups.value = [];
    groupsLoading.value = false;
    groupsLoaded.value = false;

    diagnostics.value = null;
    diagnosticsLoading.value = false;
    diagnosticsRefreshing.value = false;
    connectivityChecking.value = false;
    connectivityResults.value = [];
    workSaving.value = false;
    workConflict.value = false;
    diagnosticsResetVersion.value += 1;

    mcpPersonal.value = null;
    mcpPersonalLoading.value = false;
    mcpPersonalLoaded.value = false;
    invalidateMcpSecretContext();
    mcpAdmin.value = null;
    mcpAdminLoading.value = false;
    mcpAdminLoaded.value = false;

    clearHistoryState(false);
    clearAdminHistoryAndAuditState(false);
    clearAdminSystemSettingsState();

    scopeInvalidatedVersion.value += 1;
  }

  function clearSessionState(nextLoginError: MessageKey | null) {
    sessionEpoch += 1;
    sessionVersion.value += 1;
    dashboardRequestSeq += 1;
    devicesRequestSeq += 1;
    groupsRequestSeq += 1;
    api.clearCsrfToken();
    user.value = null;
    activeSection.value = 'workspace';
    previousSection.value = 'workspace';
    clearSensitiveData();
    loginErrorKey.value = nextLoginError;
    phase.value = 'unauthenticated';
  }

  function handleSessionExpired() {
    clearSessionState('sessionExpired');
  }

  function dashboardMentionsGroup(data: DashboardResponse): boolean {
    return (
      data.pending.some((p) => Boolean(p.groupId) || Boolean(p.suggestedGroupId)) ||
      data.sessions.some((s) => Boolean(s.groupId))
    );
  }

  async function refreshGroups(): Promise<boolean> {
    if (phase.value !== 'authenticated') {
      return false;
    }
    const epoch = sessionEpoch;
    const seq = ++groupsRequestSeq;
    groupsLoading.value = true;
    groupsErrorKey.value = null;
    try {
      const list = await api.getDeviceGroups();
      if (epoch !== sessionEpoch || seq !== groupsRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      deviceGroups.value = list;
      groupsLoaded.value = true;
      return true;
    } catch (err) {
      if (epoch !== sessionEpoch || seq !== groupsRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      }
      groupsErrorKey.value = mapGroupsErrorKey(err);
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === groupsRequestSeq) {
        groupsLoading.value = false;
      }
    }
  }

  async function refreshDevices(): Promise<boolean> {
    if (phase.value !== 'authenticated') {
      return false;
    }
    const epoch = sessionEpoch;
    const seq = ++devicesRequestSeq;
    devicesLoading.value = true;
    devicesErrorKey.value = null;
    try {
      const list = await api.getDevices();
      if (epoch !== sessionEpoch || seq !== devicesRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      devices.value = list;
      devicesLoaded.value = true;
      return true;
    } catch (err) {
      if (epoch !== sessionEpoch || seq !== devicesRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      }
      devicesErrorKey.value = mapDevicesErrorKey(err);
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === devicesRequestSeq) {
        devicesLoading.value = false;
      }
    }
  }

  async function refreshDashboard(): Promise<boolean> {
    if (phase.value !== 'authenticated') {
      return false;
    }
    const epoch = sessionEpoch;
    const seq = ++dashboardRequestSeq;
    dashboardLoading.value = true;
    dashboardErrorKey.value = null;
    try {
      const data = await api.getDashboard();
      if (epoch !== sessionEpoch || seq !== dashboardRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      dashboard.value = data;
      lastSyncedAtUtc.value = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      if (!groupsLoaded.value && !groupsLoading.value && dashboardMentionsGroup(data)) {
        void refreshGroups();
      }
      return true;
    } catch (err) {
      if (epoch !== sessionEpoch || seq !== dashboardRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      }
      dashboardErrorKey.value = mapDashboardErrorKey(err);
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === dashboardRequestSeq) {
        dashboardLoading.value = false;
      }
    }
  }

  async function reloadDiagnosticsCache(): Promise<boolean> {
    const sessionId = activeDiagnosticsSessionId.value;
    if (
      phase.value !== 'authenticated' ||
      !sessionId ||
      diagnosticsLoading.value ||
      diagnosticsRefreshing.value
    ) {
      return false;
    }
    const epoch = sessionEpoch;
    const seq = ++diagnosticsRequestSeq;
    const reloadSeq = ++diagnosticsReloadSeq;
    diagnosticsLoading.value = true;
    diagnosticsErrorKey.value = null;
    try {
      const dto = await api.getSessionDiagnostics(sessionId);
      if (
        epoch !== sessionEpoch ||
        seq !== diagnosticsRequestSeq ||
        activeDiagnosticsSessionId.value !== sessionId ||
        activeSection.value !== 'diagnostics' ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      const prev = diagnostics.value;
      const contextChanged =
        prev !== null &&
        (prev.generation !== dto.generation || prev.groupId !== dto.groupId);
      diagnostics.value = dto;
      if (contextChanged) {
        resetDiagnosticsContextForSwitch();
      }
      if (dto.groupId && !groupsLoaded.value && !groupsLoading.value) {
        void refreshGroups();
      }
      return true;
    } catch (err) {
      if (
        epoch !== sessionEpoch ||
        seq !== diagnosticsRequestSeq ||
        activeDiagnosticsSessionId.value !== sessionId ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      } else if (err instanceof ApiError && err.code === 'conflict') {
        clearDiagnosticsOnConflictOrOffline();
      }
      diagnosticsErrorKey.value = mapDiagnosticsErrorKey(err);
      return false;
    } finally {
      if (epoch === sessionEpoch && reloadSeq === diagnosticsReloadSeq) {
        diagnosticsLoading.value = false;
      }
    }
  }

  async function openDiagnostics(sessionId: string): Promise<boolean> {
    if (phase.value !== 'authenticated' || !sessionId) {
      return false;
    }
    if (activeSection.value !== 'diagnostics') {
      previousSection.value = activeSection.value;
    }
    if (activeSection.value === 'history') {
      clearHistoryState(false);
    }
    invalidateMcpSecretContext();
    clearDiagnosticsState(false);
    activeDiagnosticsSessionId.value = sessionId;
    activeSection.value = 'diagnostics';
    return await reloadDiagnosticsCache();
  }

  function closeDiagnostics() {
    clearDiagnosticsState(true);
    activeSection.value = previousSection.value;
  }

  async function refreshLiveDiagnostics(): Promise<boolean> {
    const current = diagnostics.value;
    const sessionId = activeDiagnosticsSessionId.value;
    if (
      phase.value !== 'authenticated' ||
      !current ||
      !sessionId ||
      !current.canRefresh ||
      diagnosticsLoading.value ||
      diagnosticsRefreshing.value
    ) {
      return false;
    }
    const epoch = sessionEpoch;
    const seq = ++diagnosticsRequestSeq;
    const refreshSeq = ++diagnosticsRefreshSeq;
    diagnosticsRefreshing.value = true;
    diagnosticsErrorKey.value = null;
    try {
      const updated = await api.refreshSessionDiagnostics(sessionId, current.generation);
      if (
        epoch !== sessionEpoch ||
        seq !== diagnosticsRequestSeq ||
        activeDiagnosticsSessionId.value !== sessionId ||
        activeSection.value !== 'diagnostics' ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      const contextChanged =
        current.generation !== updated.generation || current.groupId !== updated.groupId;
      diagnostics.value = updated;
      if (contextChanged) {
        resetDiagnosticsContextForSwitch();
      }
      return true;
    } catch (err) {
      if (
        epoch !== sessionEpoch ||
        seq !== diagnosticsRequestSeq ||
        activeDiagnosticsSessionId.value !== sessionId ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      } else if (err instanceof ApiError && err.code === 'conflict') {
        clearDiagnosticsOnConflictOrOffline();
      }
      diagnosticsErrorKey.value = mapDiagnosticsErrorKey(err);
      return false;
    } finally {
      if (epoch === sessionEpoch && refreshSeq === diagnosticsRefreshSeq) {
        diagnosticsRefreshing.value = false;
      }
    }
  }

  async function runConnectivityCheck(
    alias: string,
    method: ConnectivityMethod
  ): Promise<boolean> {
    const current = diagnostics.value;
    const sessionId = activeDiagnosticsSessionId.value;
    if (
      phase.value !== 'authenticated' ||
      !current ||
      !sessionId ||
      !current.canCheck ||
      !current.probeAliases.includes(alias) ||
      connectivityChecking.value
    ) {
      return false;
    }
    const epoch = sessionEpoch;
    const seq = ++diagnosticsCheckSeq;
    const expectedGeneration = current.generation;
    const expectedGroupId = current.groupId;
    connectivityChecking.value = true;
    connectivityErrorKey.value = null;
    try {
      const result = await api.runConnectivityCheck(sessionId, {
        generation: expectedGeneration,
        alias,
        method
      });
      if (
        epoch !== sessionEpoch ||
        seq !== diagnosticsCheckSeq ||
        activeDiagnosticsSessionId.value !== sessionId ||
        activeSection.value !== 'diagnostics' ||
        phase.value !== 'authenticated' ||
        !diagnostics.value ||
        diagnostics.value.generation !== expectedGeneration ||
        diagnostics.value.groupId !== expectedGroupId
      ) {
        return false;
      }
      connectivityResults.value = [result, ...connectivityResults.value].slice(0, 20);
      return true;
    } catch (err) {
      if (
        epoch !== sessionEpoch ||
        seq !== diagnosticsCheckSeq ||
        activeDiagnosticsSessionId.value !== sessionId ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
        diagnosticsErrorKey.value = 'diagErrorForbidden';
      } else if (err instanceof ApiError && err.code === 'conflict') {
        clearDiagnosticsOnConflictOrOffline();
        diagnosticsErrorKey.value = 'diagErrorConflict';
      } else {
        connectivityErrorKey.value = mapDiagnosticsErrorKey(err);
      }
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === diagnosticsCheckSeq) {
        connectivityChecking.value = false;
      }
    }
  }

  async function saveSessionWork(
    ticket: string,
    notes: string,
    expectedRevision?: number
  ): Promise<ActionResult> {
    const current = diagnostics.value;
    const sessionId = activeDiagnosticsSessionId.value;
    if (
      phase.value !== 'authenticated' ||
      !current ||
      !sessionId ||
      !current.canEdit ||
      workSaving.value
    ) {
      return { ok: false };
    }
    const epoch = sessionEpoch;
    const seq = ++diagnosticsWorkSeq;
    const expectedGeneration = current.generation;
    const expectedGroupId = current.groupId;
    const revisionToSend = expectedRevision ?? current.work.revision;
    workSaving.value = true;
    workErrorKey.value = null;
    workConflict.value = false;
    workNoticeKey.value = null;
    try {
      const updatedWork = await api.updateSessionWork(sessionId, {
        generation: expectedGeneration,
        ticket,
        notes,
        revision: revisionToSend
      });
      if (
        epoch !== sessionEpoch ||
        seq !== diagnosticsWorkSeq ||
        activeDiagnosticsSessionId.value !== sessionId ||
        activeSection.value !== 'diagnostics' ||
        phase.value !== 'authenticated' ||
        !diagnostics.value ||
        diagnostics.value.generation !== expectedGeneration ||
        diagnostics.value.groupId !== expectedGroupId
      ) {
        return { ok: false };
      }
      diagnostics.value = {
        ...diagnostics.value,
        work: updatedWork
      };
      workNoticeKey.value = 'diagWorkSavedNotice';
      return { ok: true };
    } catch (err) {
      if (
        epoch !== sessionEpoch ||
        seq !== diagnosticsWorkSeq ||
        activeDiagnosticsSessionId.value !== sessionId ||
        phase.value !== 'authenticated'
      ) {
        return { ok: false };
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return { ok: false, errorKey: 'sessionExpired' };
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
        diagnosticsErrorKey.value = 'diagErrorForbidden';
      }
      if (err instanceof ApiError && err.code === 'conflict') {
        workConflict.value = true;
      }
      const errKey = mapDiagnosticsErrorKey(err);
      workErrorKey.value = errKey;
      return { ok: false, errorKey: errKey };
    } finally {
      if (epoch === sessionEpoch && seq === diagnosticsWorkSeq) {
        workSaving.value = false;
      }
    }
  }

  async function refreshMcpTokens(options: { force?: boolean } = {}): Promise<boolean> {
    if (phase.value !== 'authenticated' || (!options.force && mcpPersonalLoading.value)) {
      return false;
    }
    const epoch = sessionEpoch;
    const seq = ++mcpPersonalRequestSeq;
    mcpPersonalLoading.value = true;
    mcpPersonalErrorKey.value = null;
    try {
      const data = await api.getMcpTokens();
      if (epoch !== sessionEpoch || seq !== mcpPersonalRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      mcpPersonal.value = data;
      mcpPersonalLoaded.value = true;
      if (mcpCreatedSecret.value) {
        const match = data.tokens.find((t) => t.id === mcpCreatedSecret.value?.tokenId);
        if (!match || match.revokedAtUtc !== null || getMcpTokenStatus(match) !== 'active') {
          mcpCreatedSecret.value = null;
        }
      }
      return true;
    } catch (err) {
      if (epoch !== sessionEpoch || seq !== mcpPersonalRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      }
      mcpPersonalErrorKey.value = mapMcpPersonalErrorKey(err);
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === mcpPersonalRequestSeq) {
        mcpPersonalLoading.value = false;
      }
    }
  }

  async function refreshAdminMcp(options: { force?: boolean } = {}): Promise<boolean> {
    if (phase.value !== 'authenticated' || (!options.force && mcpAdminLoading.value)) {
      return false;
    }
    const epoch = sessionEpoch;
    const seq = ++mcpAdminRequestSeq;
    mcpAdminLoading.value = true;
    mcpAdminErrorKey.value = null;
    try {
      const data = await api.getAdminMcp();
      if (epoch !== sessionEpoch || seq !== mcpAdminRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      mcpAdmin.value = data;
      mcpAdminLoaded.value = true;
      return true;
    } catch (err) {
      if (epoch !== sessionEpoch || seq !== mcpAdminRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      }
      mcpAdminErrorKey.value = mapMcpAdminErrorKey(err);
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === mcpAdminRequestSeq) {
        mcpAdminLoading.value = false;
      }
    }
  }

  function resetHistoryPanels() {
    closeHistorySnapshotDetail();
    closeHistoryCompare();
  }

  async function refreshHistory(
    overrideParams?: Partial<HistoryQueryParams>
  ): Promise<boolean> {
    if (phase.value !== 'authenticated') {
      return false;
    }
    resetHistoryPanels();
    if (overrideParams) {
      historyFilters.value = {
        deviceId: overrideParams.deviceId ?? historyFilters.value.deviceId,
        sessionId: overrideParams.sessionId ?? historyFilters.value.sessionId,
        ticket: overrideParams.ticket ?? historyFilters.value.ticket,
        offset: overrideParams.offset ?? historyFilters.value.offset,
        limit: overrideParams.limit ?? historyFilters.value.limit
      };
    }
    const epoch = sessionEpoch;
    const seq = ++historyListRequestSeq;
    historyLoading.value = true;
    historyErrorKey.value = null;
    try {
      const page = await api.getHistory({ ...historyFilters.value });
      if (
        epoch !== sessionEpoch ||
        seq !== historyListRequestSeq ||
        activeSection.value !== 'history' ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      historyItems.value = page.items;
      historyTotalCount.value = page.totalCount;
      historyOffset.value = page.offset;
      historyLimit.value = page.limit;
      historyNextOffset.value = page.nextOffset;
      historyLoaded.value = true;
      return true;
    } catch (err) {
      if (
        epoch !== sessionEpoch ||
        seq !== historyListRequestSeq ||
        activeSection.value !== 'history' ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        clearHistoryState(false);
      }
      historyErrorKey.value = mapHistoryErrorKey(err, 'historyErrorLoad');
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === historyListRequestSeq) {
        historyLoading.value = false;
      }
    }
  }

  async function openHistorySnapshot(id: string): Promise<boolean> {
    if (phase.value !== 'authenticated' || !id) {
      return false;
    }
    resetHistoryPanels();
    const epoch = sessionEpoch;
    const seq = ++historyDetailRequestSeq;
    historyDetailLoading.value = true;
    historyDetailErrorKey.value = null;
    try {
      const detail = await api.getHistorySnapshot(id);
      if (
        epoch !== sessionEpoch ||
        seq !== historyDetailRequestSeq ||
        activeSection.value !== 'history' ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      activeHistoryDetail.value = detail;
      return true;
    } catch (err) {
      if (
        epoch !== sessionEpoch ||
        seq !== historyDetailRequestSeq ||
        activeSection.value !== 'history' ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        clearHistoryState(false);
        historyErrorKey.value = 'historyErrorForbidden';
        return false;
      }
      activeHistoryDetail.value = null;
      historyComparePair.value = null;
      historyDetailErrorKey.value = mapHistoryErrorKey(err, 'historyDetailErrorLoad');
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === historyDetailRequestSeq) {
        historyDetailLoading.value = false;
      }
    }
  }

  function closeHistorySnapshotDetail() {
    historyDetailRequestSeq += 1;
    activeHistoryDetail.value = null;
    historyDetailLoading.value = false;
    historyDetailErrorKey.value = null;
  }

  async function compareHistorySnapshots(idA: string, idB: string): Promise<boolean> {
    if (phase.value !== 'authenticated' || !idA || !idB || idA === idB) {
      return false;
    }
    resetHistoryPanels();
    const epoch = sessionEpoch;
    const seq = ++historyCompareRequestSeq;
    historyCompareLoading.value = true;
    historyCompareErrorKey.value = null;
    try {
      const [detailA, detailB] = await Promise.all([
        api.getHistorySnapshot(idA),
        api.getHistorySnapshot(idB)
      ]);
      if (
        epoch !== sessionEpoch ||
        seq !== historyCompareRequestSeq ||
        activeSection.value !== 'history' ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      if (detailA.snapshot.deviceId !== detailB.snapshot.deviceId) {
        historyComparePair.value = null;
        historyCompareErrorKey.value = 'historyCompareErrorLoad';
        return false;
      }
      historyComparePair.value = [detailA, detailB];
      return true;
    } catch (err) {
      if (
        epoch !== sessionEpoch ||
        seq !== historyCompareRequestSeq ||
        activeSection.value !== 'history' ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        clearHistoryState(false);
        historyErrorKey.value = 'historyErrorForbidden';
        return false;
      }
      activeHistoryDetail.value = null;
      historyComparePair.value = null;
      historyCompareErrorKey.value = mapHistoryErrorKey(err, 'historyCompareErrorLoad');
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === historyCompareRequestSeq) {
        historyCompareLoading.value = false;
      }
    }
  }

  function closeHistoryCompare() {
    historyCompareRequestSeq += 1;
    historyComparePair.value = null;
    historyCompareLoading.value = false;
    historyCompareErrorKey.value = null;
  }

  async function saveSessionHistorySnapshot(
    sessionId: string,
    generation: number
  ): Promise<ActionResult> {
    const key = `history:save:${sessionId}`;
    if (phase.value !== 'authenticated' || inFlightActions.value[key]) {
      return { ok: false };
    }
    const epoch = sessionEpoch;
    inFlightActions.value = { ...inFlightActions.value, [key]: true };
    actionErrorKey.value = null;
    actionNoticeKey.value = null;
    try {
      await api.saveSessionHistorySnapshot(sessionId, generation);
      if (epoch !== sessionEpoch || phase.value !== 'authenticated') {
        return { ok: false };
      }
      actionNoticeKey.value = 'saveSnapshotSuccessNotice';
      return { ok: true };
    } catch (err) {
      if (epoch !== sessionEpoch) {
        return { ok: false };
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return { ok: false, errorKey: 'sessionExpired' };
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        return { ok: false, errorKey: 'saveSnapshotErrorForbidden' };
      }
      if (err instanceof ApiError && err.code === 'conflict') {
        if (activeSection.value === 'diagnostics' && activeDiagnosticsSessionId.value === sessionId) {
          void reloadDiagnosticsCache();
        }
        return { ok: false, errorKey: 'saveSnapshotErrorConflict' };
      }
      return { ok: false, errorKey: mapActionErrorKey(err) };
    } finally {
      if (epoch === sessionEpoch) {
        const next = { ...inFlightActions.value };
        delete next[key];
        inFlightActions.value = next;
      }
    }
  }

  async function refreshAdminHistory(options: { force?: boolean } = {}): Promise<boolean> {
    if (phase.value !== 'authenticated' || (!options.force && adminHistoryLoading.value)) {
      return false;
    }
    const epoch = sessionEpoch;
    const seq = ++adminHistoryRequestSeq;
    adminHistoryLoading.value = true;
    adminHistoryErrorKey.value = null;
    try {
      const data = await api.getAdminHistory();
      if (epoch !== sessionEpoch || seq !== adminHistoryRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      adminHistory.value = data;
      adminHistoryLoaded.value = true;
      return true;
    } catch (err) {
      if (epoch !== sessionEpoch || seq !== adminHistoryRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      }
      adminHistoryErrorKey.value = mapAdminHistoryErrorKey(err);
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === adminHistoryRequestSeq) {
        adminHistoryLoading.value = false;
      }
    }
  }

  async function refreshAdminAudit(
    overrideParams?: Partial<AdminAuditQueryParams>
  ): Promise<boolean> {
    if (phase.value !== 'authenticated') {
      return false;
    }
    if (overrideParams) {
      adminAuditFilters.value = {
        source: overrideParams.source ?? adminAuditFilters.value.source,
        action: overrideParams.action ?? adminAuditFilters.value.action,
        offset: overrideParams.offset ?? adminAuditFilters.value.offset,
        limit: overrideParams.limit ?? adminAuditFilters.value.limit
      };
    }
    const epoch = sessionEpoch;
    const seq = ++adminAuditRequestSeq;
    adminAuditLoading.value = true;
    adminAuditErrorKey.value = null;
    try {
      const page = await api.getAdminAudit({ ...adminAuditFilters.value });
      if (epoch !== sessionEpoch || seq !== adminAuditRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      adminAuditItems.value = page.items;
      adminAuditTotalCount.value = page.totalCount;
      adminAuditOffset.value = page.offset;
      adminAuditLimit.value = page.limit;
      adminAuditNextOffset.value = page.nextOffset;
      adminAuditLoaded.value = true;
      return true;
    } catch (err) {
      if (epoch !== sessionEpoch || seq !== adminAuditRequestSeq || phase.value !== 'authenticated') {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      }
      adminAuditErrorKey.value = mapAdminAuditErrorKey(err);
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === adminAuditRequestSeq) {
        adminAuditLoading.value = false;
      }
    }
  }

  async function openDeviceHistory(deviceId: string): Promise<void> {
    if (phase.value !== 'authenticated') return;
    if (activeSection.value === 'diagnostics') {
      clearDiagnosticsState(true);
    }
    invalidateMcpSecretContext();
    clearHistoryState(false);
    previousSection.value = 'history';
    activeSection.value = 'history';
    await refreshHistory({ deviceId, sessionId: '', ticket: '', offset: 0, limit: 25 });
  }

  async function openSessionHistory(sessionId: string): Promise<void> {
    if (phase.value !== 'authenticated') return;
    if (activeSection.value === 'diagnostics') {
      clearDiagnosticsState(true);
    }
    invalidateMcpSecretContext();
    clearHistoryState(false);
    previousSection.value = 'history';
    activeSection.value = 'history';
    await refreshHistory({ deviceId: '', sessionId, ticket: '', offset: 0, limit: 25 });
  }

  async function refreshAdminSystemSettings(options: { force?: boolean } = {}): Promise<boolean> {
    if (phase.value !== 'authenticated' || (!options.force && adminSystemSettingsLoading.value)) {
      return false;
    }
    const epoch = sessionEpoch;
    const seq = ++adminSystemSettingsRequestSeq;
    adminSystemSettingsLoading.value = true;
    adminSystemSettingsErrorKey.value = null;
    adminSystemSettingsConflict.value = false;
    adminSystemSettingsNoticeKey.value = null;
    try {
      const data = await api.getAdminSystemSettings();
      if (
        epoch !== sessionEpoch ||
        seq !== adminSystemSettingsRequestSeq ||
        activeSection.value !== 'admin-settings' ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      adminSystemSettings.value = data;
      adminSystemSettingsLoaded.value = true;
      adminSystemSettingsConflict.value = false;
      adminSystemSettingsRevisionVersion.value += 1;
      return true;
    } catch (err) {
      if (
        epoch !== sessionEpoch ||
        seq !== adminSystemSettingsRequestSeq ||
        phase.value !== 'authenticated'
      ) {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      }
      adminSystemSettingsErrorKey.value = mapAdminSystemSettingsErrorKey(err);
      return false;
    } finally {
      if (epoch === sessionEpoch && seq === adminSystemSettingsRequestSeq) {
        adminSystemSettingsLoading.value = false;
      }
    }
  }

  async function saveAdminSystemSettings(
    payload: UpdateAdminSystemSettingsRequest
  ): Promise<ActionResult> {
    if (phase.value !== 'authenticated' || adminSystemSettingsSaving.value) {
      return { ok: false };
    }
    const epoch = sessionEpoch;
    adminSystemSettingsRequestSeq += 1;
    adminSystemSettingsLoading.value = false;
    const seq = ++adminSystemSettingsSaveSeq;
    adminSystemSettingsSaving.value = true;
    adminSystemSettingsErrorKey.value = null;
    adminSystemSettingsConflict.value = false;
    adminSystemSettingsNoticeKey.value = null;
    actionErrorKey.value = null;
    actionNoticeKey.value = null;
    const isReset = 'reset' in payload && payload.reset === true;
    try {
      const updated = await api.updateAdminSystemSettings(payload);
      if (
        epoch !== sessionEpoch ||
        seq !== adminSystemSettingsSaveSeq ||
        activeSection.value !== 'admin-settings' ||
        phase.value !== 'authenticated'
      ) {
        return { ok: false };
      }
      adminSystemSettings.value = updated;
      adminSystemSettingsLoaded.value = true;
      adminSystemSettingsConflict.value = false;
      adminSystemSettingsRevisionVersion.value += 1;
      adminSystemSettingsNoticeKey.value = isReset
        ? 'adminSettingsResetSuccess'
        : 'adminSettingsSavedSuccess';
      return { ok: true };
    } catch (err) {
      if (epoch !== sessionEpoch || seq !== adminSystemSettingsSaveSeq) {
        return { ok: false };
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return { ok: false, errorKey: 'sessionExpired' };
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
        adminSystemSettingsErrorKey.value = 'adminSettingsErrorForbidden';
        return { ok: false, errorKey: 'adminSettingsErrorForbidden' };
      }
      if (err instanceof ApiError && err.code === 'conflict') {
        adminSystemSettingsConflict.value = true;
        adminSystemSettingsErrorKey.value = 'adminSettingsErrorConflict';
        return { ok: false, errorKey: 'adminSettingsErrorConflict' };
      }
      const errKey = mapAdminSystemSettingsErrorKey(err);
      adminSystemSettingsErrorKey.value = errKey;
      return { ok: false, errorKey: errKey };
    } finally {
      if (epoch === sessionEpoch && seq === adminSystemSettingsSaveSeq) {
        adminSystemSettingsSaving.value = false;
      }
    }
  }

  function dismissAdminSystemSettingsFeedback() {
    adminSystemSettingsNoticeKey.value = null;
    if (!adminSystemSettingsConflict.value) {
      adminSystemSettingsErrorKey.value = null;
    }
  }

  async function selectSection(section: WorkspaceSection): Promise<void> {
    if (section === 'admin-settings' && (!user.value || !isAdminRole(user.value.role))) {
      return;
    }
    if (section !== 'diagnostics' && activeSection.value === 'diagnostics') {
      clearDiagnosticsState(true);
    }
    if (section !== 'mcp') {
      invalidateMcpSecretContext();
    }
    if (section !== 'history' && activeSection.value === 'history') {
      clearHistoryState(false);
    }
    if (section !== 'admin-history' && activeSection.value === 'admin-history') {
      adminHistoryRequestSeq += 1;
      lastHistoryCleanupResult.value = null;
    }
    if (section !== 'admin-audit' && activeSection.value === 'admin-audit') {
      adminAuditRequestSeq += 1;
      adminAuditItems.value = [];
      adminAuditLoaded.value = false;
    }
    if (section !== 'admin-settings' && activeSection.value === 'admin-settings') {
      clearAdminSystemSettingsState();
    }
    if (section !== 'diagnostics') {
      previousSection.value = section;
    }
    activeSection.value = section;
    if (phase.value !== 'authenticated') {
      return;
    }
    if (section === 'devices') {
      const tasks: Array<Promise<boolean>> = [refreshDevices()];
      if (!groupsLoaded.value) {
        tasks.push(refreshGroups());
      }
      await Promise.all(tasks);
    } else if (section === 'groups') {
      await refreshGroups();
    } else if (section === 'history') {
      await refreshHistory();
    } else if (section === 'mcp') {
      await refreshMcpTokens();
    } else if (section === 'admin-mcp') {
      await refreshAdminMcp();
    } else if (section === 'admin-history') {
      await refreshAdminHistory();
    } else if (section === 'admin-audit') {
      await refreshAdminAudit();
    } else if (section === 'admin-settings') {
      await refreshAdminSystemSettings();
    }
  }

  async function ensureGroupsLoaded(): Promise<void> {
    if (phase.value === 'authenticated' && !groupsLoaded.value && !groupsLoading.value) {
      await refreshGroups();
    }
  }

  async function restoreSession(): Promise<void> {
    const epoch = ++sessionEpoch;
    sessionVersion.value += 1;
    dashboardRequestSeq += 1;
    devicesRequestSeq += 1;
    groupsRequestSeq += 1;
    diagnosticsRequestSeq += 1;
    diagnosticsCheckSeq += 1;
    diagnosticsWorkSeq += 1;
    mcpPersonalRequestSeq += 1;
    mcpAdminRequestSeq += 1;
    historyListRequestSeq += 1;
    historyDetailRequestSeq += 1;
    historyCompareRequestSeq += 1;
    adminHistoryRequestSeq += 1;
    adminAuditRequestSeq += 1;
    adminSystemSettingsRequestSeq += 1;
    adminSystemSettingsSaveSeq += 1;
    invalidateMcpSecretContext();
    phase.value = 'booting';
    bootErrorKey.value = null;
    try {
      const profile = await api.getMe();
      if (epoch !== sessionEpoch) {
        return;
      }
      if (!profile) {
        clearSessionState(null);
        return;
      }
      user.value = profile;
      layout.value = resolveLayoutForAccount(profile.role, profile.layout);
      activeSection.value = 'workspace';
      previousSection.value = 'workspace';
      phase.value = 'authenticated';
      await refreshDashboard();
    } catch (err) {
      if (epoch !== sessionEpoch) {
        return;
      }
      bootErrorKey.value = mapDashboardErrorKey(err);
      phase.value = 'boot_error';
    }
  }

  async function signIn(
    username: string,
    password: string,
    provider: LoginProvider
  ): Promise<boolean> {
    loginPending.value = true;
    loginErrorKey.value = null;
    try {
      const profile = await api.login({ username, password, provider });
      sessionEpoch += 1;
      sessionVersion.value += 1;
      dashboardRequestSeq += 1;
      devicesRequestSeq += 1;
      groupsRequestSeq += 1;
      clearSensitiveData();
      user.value = profile;
      layout.value = resolveLayoutForAccount(profile.role, profile.layout);
      activeSection.value = 'workspace';
      previousSection.value = 'workspace';
      phase.value = 'authenticated';
      await refreshDashboard();
      return true;
    } catch (err) {
      loginErrorKey.value = mapLoginErrorKey(err);
      return false;
    } finally {
      loginPending.value = false;
    }
  }

  async function signOut(): Promise<boolean> {
    if (phase.value !== 'authenticated' || logoutPending.value) {
      return false;
    }
    const epoch = sessionEpoch;
    logoutPending.value = true;
    actionErrorKey.value = null;
    actionNoticeKey.value = null;
    try {
      await api.logout();
      if (epoch === sessionEpoch) {
        clearSessionState(null);
      }
      return true;
    } catch (err) {
      if (epoch !== sessionEpoch) {
        return false;
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        clearSessionState(null);
        return true;
      }
      actionErrorKey.value = 'logoutErrorFailed';
      return false;
    } finally {
      logoutPending.value = false;
    }
  }

  async function switchLayout(target: LayoutMode): Promise<boolean> {
    if (phase.value !== 'authenticated' || layoutSaving.value || layout.value === target) {
      return false;
    }
    const epoch = sessionEpoch;
    const previous = layout.value;
    layoutSaving.value = true;
    layoutErrorKey.value = null;
    try {
      const result = await api.updateLayout(target);
      if (epoch !== sessionEpoch || phase.value !== 'authenticated') {
        return false;
      }
      layout.value = result.layout;
      if (user.value) {
        user.value = { ...user.value, layout: result.layout };
      }
      return true;
    } catch (err) {
      if (epoch !== sessionEpoch) {
        return false;
      }
      layout.value = previous;
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return false;
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      }
      layoutErrorKey.value = 'layoutSaveFailed';
      return false;
    } finally {
      if (epoch === sessionEpoch) {
        layoutSaving.value = false;
      }
    }
  }

  async function runMutation(
    key: string,
    fn: () => Promise<void>,
    successKey: MessageKey,
    options: {
      refreshAfter?: Array<
        | 'dashboard'
        | 'devices'
        | 'groups'
        | 'diagnostics'
        | 'mcp'
        | 'admin-mcp'
        | 'admin-history'
      >;
      conflictErrorKey?: MessageKey;
    } = {}
  ): Promise<ActionResult> {
    if (phase.value !== 'authenticated' || inFlightActions.value[key]) {
      return { ok: false };
    }
    const refreshTargets = options.refreshAfter ?? ['dashboard'];
    const epoch = sessionEpoch;
    inFlightActions.value = { ...inFlightActions.value, [key]: true };
    actionErrorKey.value = null;
    actionNoticeKey.value = null;
    if (refreshTargets.includes('mcp')) {
      mcpPersonalRequestSeq += 1;
      mcpPersonalLoading.value = false;
    }
    if (refreshTargets.includes('admin-mcp')) {
      mcpAdminRequestSeq += 1;
      mcpAdminLoading.value = false;
    }
    if (refreshTargets.includes('admin-history')) {
      adminHistoryRequestSeq += 1;
      adminHistoryLoading.value = false;
    }
    try {
      await fn();
      if (epoch !== sessionEpoch || phase.value !== 'authenticated') {
        return { ok: false };
      }
      actionNoticeKey.value = successKey;
      for (const target of refreshTargets) {
        if (target === 'dashboard') await refreshDashboard();
        if (target === 'devices') await refreshDevices();
        if (target === 'groups') await refreshGroups();
        if (target === 'diagnostics') await reloadDiagnosticsCache();
        if (target === 'mcp') await refreshMcpTokens({ force: true });
        if (target === 'admin-mcp') await refreshAdminMcp({ force: true });
        if (target === 'admin-history') await refreshAdminHistory({ force: true });
      }
      return { ok: true };
    } catch (err) {
      if (epoch !== sessionEpoch) {
        return { ok: false };
      }
      if (err instanceof ApiError && err.code === 'unauthorized') {
        handleSessionExpired();
        return { ok: false, errorKey: 'sessionExpired' };
      }
      if (err instanceof ApiError && err.code === 'forbidden') {
        invalidateScopedData();
      }
      const errKey =
        err instanceof ApiError && err.code === 'conflict' && options.conflictErrorKey
          ? options.conflictErrorKey
          : mapActionErrorKey(err);
      actionErrorKey.value = errKey;
      if (err instanceof ApiError && err.code === 'conflict') {
        for (const target of refreshTargets) {
          if (target === 'dashboard') await refreshDashboard();
          if (target === 'devices') await refreshDevices();
          if (target === 'groups') await refreshGroups();
          if (target === 'diagnostics') await reloadDiagnosticsCache();
          if (target === 'mcp') await refreshMcpTokens({ force: true });
          if (target === 'admin-mcp') await refreshAdminMcp({ force: true });
          if (target === 'admin-history') await refreshAdminHistory({ force: true });
        }
      }
      return { ok: false, errorKey: errKey };
    } finally {
      if (epoch === sessionEpoch) {
        const next = { ...inFlightActions.value };
        delete next[key];
        inFlightActions.value = next;
      }
    }
  }

  function approveRequest(requestId: string): Promise<ActionResult> {
    return runMutation(
      `approval:${requestId}`,
      () => api.approveRequest(requestId),
      'actionSuccessApproved',
      { refreshAfter: devicesLoaded.value ? ['dashboard', 'devices'] : ['dashboard'] }
    );
  }

  function rejectRequest(requestId: string): Promise<ActionResult> {
    return runMutation(
      `approval:${requestId}`,
      () => api.rejectRequest(requestId),
      'actionSuccessRejected',
      { refreshAfter: ['dashboard'] }
    );
  }

  function routeApprovalGroup(
    requestId: string,
    groupId: string | null
  ): Promise<ActionResult> {
    return runMutation(
      `approval-group:${requestId}`,
      () => api.setApprovalGroup(requestId, groupId),
      'actionSuccessApprovalRouted',
      { refreshAfter: ['dashboard'] }
    );
  }

  function claimSession(sessionId: string): Promise<ActionResult> {
    const refreshAfter: Array<'dashboard' | 'diagnostics'> =
      activeSection.value === 'diagnostics' && activeDiagnosticsSessionId.value === sessionId
        ? ['dashboard', 'diagnostics']
        : ['dashboard'];
    return runMutation(
      `session:${sessionId}`,
      () => api.claimSession(sessionId),
      'actionSuccessClaimed',
      { refreshAfter }
    );
  }

  function releaseSession(sessionId: string): Promise<ActionResult> {
    const refreshAfter: Array<'dashboard' | 'diagnostics'> =
      activeSection.value === 'diagnostics' && activeDiagnosticsSessionId.value === sessionId
        ? ['dashboard', 'diagnostics']
        : ['dashboard'];
    return runMutation(
      `session:${sessionId}`,
      () => api.releaseSession(sessionId),
      'actionSuccessReleased',
      { refreshAfter }
    );
  }

  function assignDeviceGroup(
    deviceId: string,
    groupId: string | null
  ): Promise<ActionResult> {
    return runMutation(
      `device-group:${deviceId}`,
      () => api.setDeviceGroup(deviceId, groupId),
      'actionSuccessDeviceMoved',
      { refreshAfter: ['devices', 'dashboard'] }
    );
  }

  function revokeDevice(deviceId: string): Promise<ActionResult> {
    return runMutation(
      `device-revoke:${deviceId}`,
      () => api.revokeDevice(deviceId),
      'actionSuccessDeviceRevoked',
      { refreshAfter: ['devices', 'dashboard'] }
    );
  }

  function createDeviceGroup(payload: DeviceGroupInput): Promise<ActionResult> {
    return runMutation(
      'group:create',
      async () => {
        await api.createDeviceGroup(payload);
      },
      'actionSuccessGroupCreated',
      { refreshAfter: ['groups'] }
    );
  }

  function updateDeviceGroup(id: string, payload: DeviceGroupInput): Promise<ActionResult> {
    return runMutation(
      `group:update:${id}`,
      async () => {
        await api.updateDeviceGroup(id, payload);
      },
      'actionSuccessGroupUpdated',
      { refreshAfter: ['groups'] }
    );
  }

  function deleteDeviceGroup(id: string): Promise<ActionResult> {
    return runMutation(
      `group:delete:${id}`,
      () => api.deleteDeviceGroup(id),
      'actionSuccessGroupDeleted',
      {
        refreshAfter: ['groups'],
        conflictErrorKey: 'groupDeleteConflict'
      }
    );
  }

  async function createMcpToken(payload: CreateMcpTokenRequest): Promise<ActionResult> {
    const epoch = sessionEpoch;
    const secretCtx = mcpSecretContextVersion;
    let created: { tokenId: string; tokenName: string; secret: string } | null = null;
    const result = await runMutation(
      'mcp:create',
      async () => {
        const res = await api.createMcpToken(payload);
        if (
          epoch === sessionEpoch &&
          secretCtx === mcpSecretContextVersion &&
          phase.value === 'authenticated'
        ) {
          created = {
            tokenId: res.token.id,
            tokenName: res.token.name,
            secret: res.secret
          };
        }
      },
      'mcpSuccessCreated',
      { refreshAfter: ['mcp'] }
    );
    if (
      result.ok &&
      created &&
      epoch === sessionEpoch &&
      secretCtx === mcpSecretContextVersion &&
      activeSection.value === 'mcp' &&
      phase.value === 'authenticated'
    ) {
      const match = mcpPersonal.value?.tokens.find((t) => t.id === created!.tokenId);
      const isRevokedOrExpired =
        match !== undefined && (match.revokedAtUtc !== null || getMcpTokenStatus(match) !== 'active');
      if (!isRevokedOrExpired) {
        mcpCreatedSecret.value = created;
      }
    }
    return result;
  }

  function revokeMcpToken(tokenId: string): Promise<ActionResult> {
    return runMutation(
      `mcp:revoke:${tokenId}`,
      async () => {
        await api.revokeMcpToken(tokenId);
        if (mcpCreatedSecret.value?.tokenId === tokenId) {
          invalidateMcpSecretContext();
        }
      },
      'mcpSuccessRevoked',
      { refreshAfter: ['mcp'] }
    );
  }

  function updateAdminMcpSettings(payload: UpdateAdminMcpSettingsRequest): Promise<ActionResult> {
    return runMutation(
      'admin-mcp:settings',
      () => api.updateAdminMcpSettings(payload),
      'adminMcpSettingsSaved',
      { refreshAfter: ['admin-mcp'] }
    );
  }

  function updateAdminMcpUser(
    userId: string,
    payload: UpdateAdminMcpUserRequest
  ): Promise<ActionResult> {
    return runMutation(
      `admin-mcp:user:${userId}`,
      () => api.updateAdminMcpUser(userId, payload),
      'adminMcpUserSaved',
      { refreshAfter: ['admin-mcp'] }
    );
  }

  function revokeAdminMcpToken(tokenId: string): Promise<ActionResult> {
    return runMutation(
      `admin-mcp:revoke:${tokenId}`,
      async () => {
        await api.revokeAdminMcpToken(tokenId);
        if (mcpCreatedSecret.value?.tokenId === tokenId) {
          invalidateMcpSecretContext();
        }
      },
      'mcpSuccessRevoked',
      { refreshAfter: ['admin-mcp'] }
    );
  }

  function updateAdminHistorySettings(payload: HistorySettingsDto): Promise<ActionResult> {
    return runMutation(
      'admin-history:settings',
      () => api.updateAdminHistorySettings(payload),
      'adminHistorySettingsSaved',
      { refreshAfter: ['admin-history'] }
    );
  }

  function updateAdminHistoryUser(
    userId: string,
    payload: UpdateAdminHistoryUserRequest
  ): Promise<ActionResult> {
    return runMutation(
      `admin-history:user:${userId}`,
      () => api.updateAdminHistoryUser(userId, payload),
      'adminHistoryUserSaved',
      { refreshAfter: ['admin-history'] }
    );
  }

  async function runAdminHistoryCleanup(): Promise<ActionResult> {
    const epoch = sessionEpoch;
    let cleanupRes: HistoryCleanupResultDto | null = null;
    const result = await runMutation(
      'admin-history:cleanup',
      async () => {
        cleanupRes = await api.runAdminHistoryCleanup();
      },
      'adminHistoryCleanupSuccess',
      { refreshAfter: ['admin-history'] }
    );
    if (
      result.ok &&
      cleanupRes &&
      epoch === sessionEpoch &&
      activeSection.value === 'admin-history' &&
      phase.value === 'authenticated'
    ) {
      lastHistoryCleanupResult.value = cleanupRes;
    }
    return result;
  }

  function dismissActionFeedback() {
    actionErrorKey.value = null;
    actionNoticeKey.value = null;
  }

  function dismissLayoutError() {
    layoutErrorKey.value = null;
  }

  const groupNameById = computed<Record<string, string>>(() => {
    const map: Record<string, string> = {};
    for (const g of deviceGroups.value) {
      map[g.id] = g.name;
    }
    return map;
  });

  function resolveGroupName(groupId: string | null | undefined): string | null {
    if (!groupId) return null;
    return groupNameById.value[groupId] ?? groupId;
  }

  const pendingList = computed(() => dashboard.value?.pending ?? []);
  const sessionsList = computed(() => dashboard.value?.sessions ?? []);
  const mineSessions = computed(() =>
    user.value ? sessionsList.value.filter((s) => s.owner === user.value?.username) : []
  );
  const unclaimedSessions = computed(() =>
    sessionsList.value.filter((s) => s.owner === null)
  );
  const otherOwnedSessions = computed(() =>
    user.value
      ? sessionsList.value.filter((s) => s.owner !== null && s.owner !== user.value?.username)
      : []
  );

  return {
    phase,
    bootErrorKey,
    user,
    layout,
    activeSection,
    sessionVersion,
    scopeInvalidatedVersion,
    loginPending,
    loginErrorKey,
    logoutPending,
    layoutSaving,
    layoutErrorKey,
    dashboard,
    dashboardLoading,
    dashboardErrorKey,
    lastSyncedAtUtc,
    devices,
    devicesLoading,
    devicesLoaded,
    devicesErrorKey,
    deviceGroups,
    groupsLoading,
    groupsLoaded,
    groupsErrorKey,
    activeDiagnosticsSessionId,
    diagnostics,
    diagnosticsLoading,
    diagnosticsRefreshing,
    diagnosticsErrorKey,
    connectivityChecking,
    connectivityResults,
    connectivityErrorKey,
    workSaving,
    workErrorKey,
    workConflict,
    workNoticeKey,
    diagnosticsResetVersion,
    mcpPersonal,
    mcpPersonalLoading,
    mcpPersonalLoaded,
    mcpPersonalErrorKey,
    mcpCreatedSecret,
    mcpAdmin,
    mcpAdminLoading,
    mcpAdminLoaded,
    mcpAdminErrorKey,
    historyFilters,
    historyItems,
    historyTotalCount,
    historyOffset,
    historyLimit,
    historyNextOffset,
    historyLoading,
    historyLoaded,
    historyErrorKey,
    activeHistoryDetail,
    historyDetailLoading,
    historyDetailErrorKey,
    historyComparePair,
    historyCompareLoading,
    historyCompareErrorKey,
    adminHistory,
    adminHistoryLoading,
    adminHistoryLoaded,
    adminHistoryErrorKey,
    lastHistoryCleanupResult,
    adminAuditFilters,
    adminAuditItems,
    adminAuditTotalCount,
    adminAuditOffset,
    adminAuditLimit,
    adminAuditNextOffset,
    adminAuditLoading,
    adminAuditLoaded,
    adminAuditErrorKey,
    adminSystemSettings,
    adminSystemSettingsLoading,
    adminSystemSettingsLoaded,
    adminSystemSettingsSaving,
    adminSystemSettingsErrorKey,
    adminSystemSettingsConflict,
    adminSystemSettingsNoticeKey,
    adminSystemSettingsRevisionVersion,
    inFlightActions,
    actionErrorKey,
    actionNoticeKey,
    isOffline,
    pendingList,
    sessionsList,
    mineSessions,
    unclaimedSessions,
    otherOwnedSessions,
    groupNameById,
    resolveGroupName,
    setOnlineStatus,
    restoreSession,
    signIn,
    signOut,
    switchLayout,
    selectSection,
    ensureGroupsLoaded,
    refreshDashboard,
    refreshDevices,
    refreshGroups,
    refreshMcpTokens,
    refreshAdminMcp,
    dismissMcpCreatedSecret,
    refreshHistory,
    openHistorySnapshot,
    closeHistorySnapshotDetail,
    compareHistorySnapshots,
    closeHistoryCompare,
    openDeviceHistory,
    openSessionHistory,
    saveSessionHistorySnapshot,
    refreshAdminHistory,
    updateAdminHistorySettings,
    updateAdminHistoryUser,
    runAdminHistoryCleanup,
    refreshAdminAudit,
    refreshAdminSystemSettings,
    saveAdminSystemSettings,
    dismissAdminSystemSettingsFeedback,
    openDiagnostics,
    closeDiagnostics,
    reloadDiagnosticsCache,
    refreshLiveDiagnostics,
    runConnectivityCheck,
    saveSessionWork,
    clearWorkNotice,
    approveRequest,
    rejectRequest,
    routeApprovalGroup,
    claimSession,
    releaseSession,
    assignDeviceGroup,
    revokeDevice,
    createDeviceGroup,
    updateDeviceGroup,
    deleteDeviceGroup,
    createMcpToken,
    revokeMcpToken,
    updateAdminMcpSettings,
    updateAdminMcpUser,
    revokeAdminMcpToken,
    dismissActionFeedback,
    dismissLayoutError
  };
}

export type CentralStore = ReturnType<typeof createCentralStore>;
