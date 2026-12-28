<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import { ElAlert } from 'element-plus';
import AdminAuditPanel from './AdminAuditPanel.vue';
import AdminHistoryPanel from './AdminHistoryPanel.vue';
import AdminMcpPanel from './AdminMcpPanel.vue';
import AdminSystemSettingsPanel from './AdminSystemSettingsPanel.vue';
import BrandMark from './BrandMark.vue';
import DevicesPanel from './DevicesPanel.vue';
import DiagnosticsPanel from './DiagnosticsPanel.vue';
import GroupsPanel from './GroupsPanel.vue';
import HistoryPanel from './HistoryPanel.vue';
import IconSvg from './IconSvg.vue';
import McpTokensPanel from './McpTokensPanel.vue';
import type { I18nInstance } from '../i18n/messages';
import type { CentralStore } from '../state/useCentralStore';
import type {
  DeviceGroup,
  LayoutMode,
  ManagedDevice,
  McpTokenDto,
  PendingApproval,
  WorkspaceSection
} from '../types/api';
import {
  canMutateRole,
  canReleaseSession,
  formatCountdown,
  formatUtcIso,
  getRemainingSeconds,
  getUserInitials,
  isAdminRole,
  truncateFingerprint
} from '../utils/format';

type LaneFocus = 'all' | 'pending' | 'unclaimed' | 'mine';

const props = defineProps<{
  store: CentralStore;
  i18n: I18nInstance;
  isDark: boolean;
}>();

const emit = defineEmits<{
  (e: 'switch-layout', target: LayoutMode): void;
  (e: 'review', request: PendingApproval): void;
  (e: 'revoke-device', device: ManagedDevice): void;
  (e: 'create-group'): void;
  (e: 'edit-group', group: DeviceGroup): void;
  (e: 'delete-group', group: DeviceGroup): void;
  (e: 'create-mcp-token'): void;
  (e: 'revoke-mcp-token', payload: { token: McpTokenDto; isAdminAction: boolean }): void;
  (e: 'save-snapshot'): void;
  (e: 'cleanup-history'): void;
  (e: 'reset-system-settings'): void;
  (e: 'toggle-locale'): void;
  (e: 'toggle-theme'): void;
}>();

const searchQuery = ref('');
const laneFocus = ref<LaneFocus>('all');
const nowMs = ref(Date.now());
let clockTimer: ReturnType<typeof setInterval> | null = null;

onMounted(() => {
  clockTimer = setInterval(() => {
    nowMs.value = Date.now();
  }, 1000);
});

onBeforeUnmount(() => {
  if (clockTimer !== null) {
    clearInterval(clockTimer);
    clockTimer = null;
  }
});

const currentUser = computed(() => props.store.user.value);
const isAdmin = computed(() =>
  currentUser.value ? isAdminRole(currentUser.value.role) : false
);
const canMutate = computed(() =>
  currentUser.value ? canMutateRole(currentUser.value.role) : false
);
const normalizedQuery = computed(() => searchQuery.value.trim().toLowerCase());

function matchesQuery(parts: Array<string | null | undefined>): boolean {
  if (!normalizedQuery.value) return true;
  return parts
    .filter(Boolean)
    .join(' ')
    .toLowerCase()
    .includes(normalizedQuery.value);
}

const filteredPending = computed(() =>
  props.store.pendingList.value.filter((req) =>
    matchesQuery([
      req.requestId,
      req.remoteAddress,
      req.clientVersion,
      req.fingerprint,
      props.store.resolveGroupName(req.groupId),
      props.store.resolveGroupName(req.suggestedGroupId)
    ])
  )
);

const filteredUnclaimed = computed(() =>
  props.store.unclaimedSessions.value.filter((s) =>
    matchesQuery([
      s.computerName,
      s.remoteAddress,
      s.clientVersion,
      s.sessionId,
      props.store.resolveGroupName(s.groupId)
    ])
  )
);

const filteredMine = computed(() =>
  props.store.mineSessions.value.filter((s) =>
    matchesQuery([
      s.computerName,
      s.remoteAddress,
      s.clientVersion,
      s.sessionId,
      s.owner,
      props.store.resolveGroupName(s.groupId)
    ])
  )
);

const filteredOthers = computed(() =>
  props.store.otherOwnedSessions.value.filter((s) =>
    matchesQuery([
      s.computerName,
      s.remoteAddress,
      s.clientVersion,
      s.sessionId,
      s.owner,
      props.store.resolveGroupName(s.groupId)
    ])
  )
);

const activeSectionTitle = computed(() => {
  if (props.store.activeSection.value === 'diagnostics') return props.i18n.t('diagHeading');
  if (props.store.activeSection.value === 'devices') return props.i18n.t('navDevices');
  if (props.store.activeSection.value === 'groups') return props.i18n.t('navGroups');
  if (props.store.activeSection.value === 'history') return props.i18n.t('historyHeading');
  if (props.store.activeSection.value === 'mcp') return props.i18n.t('mcpTokensHeading');
  if (props.store.activeSection.value === 'admin-mcp') return props.i18n.t('adminMcpHeading');
  if (props.store.activeSection.value === 'admin-history') return props.i18n.t('adminHistoryHeading');
  if (props.store.activeSection.value === 'admin-audit') return props.i18n.t('adminAuditHeading');
  if (props.store.activeSection.value === 'admin-settings') return props.i18n.t('adminSettingsHeading');
  return props.i18n.t('workspaceTitleBoard');
});

function selectSection(section: WorkspaceSection) {
  void props.store.selectSection(section);
}

function isSessionBusy(sessionId: string): boolean {
  return Boolean(props.store.inFlightActions.value[`session:${sessionId}`]);
}

function canRelease(owner: string | null): boolean {
  if (!currentUser.value) return false;
  return canReleaseSession(currentUser.value.role, currentUser.value.username, owner);
}

const isHeaderRefreshBusy = computed(() => {
  if (props.store.activeSection.value === 'diagnostics') {
    return props.store.diagnosticsLoading.value || props.store.diagnosticsRefreshing.value;
  }
  if (props.store.activeSection.value === 'devices') {
    return props.store.devicesLoading.value;
  }
  if (props.store.activeSection.value === 'groups') {
    return props.store.groupsLoading.value;
  }
  if (props.store.activeSection.value === 'history') {
    return props.store.historyLoading.value;
  }
  if (props.store.activeSection.value === 'mcp') {
    return props.store.mcpPersonalLoading.value;
  }
  if (props.store.activeSection.value === 'admin-mcp') {
    return props.store.mcpAdminLoading.value;
  }
  if (props.store.activeSection.value === 'admin-history') {
    return props.store.adminHistoryLoading.value;
  }
  if (props.store.activeSection.value === 'admin-audit') {
    return props.store.adminAuditLoading.value;
  }
  if (props.store.activeSection.value === 'admin-settings') {
    return (
      props.store.adminSystemSettingsLoading.value ||
      props.store.adminSystemSettingsSaving.value
    );
  }
  return props.store.dashboardLoading.value;
});

function handleTopRefresh() {
  if (props.store.activeSection.value === 'diagnostics') {
    void props.store.reloadDiagnosticsCache();
    return;
  }
  if (props.store.activeSection.value === 'devices') {
    void props.store.refreshDevices();
    return;
  }
  if (props.store.activeSection.value === 'groups') {
    void props.store.refreshGroups();
    return;
  }
  if (props.store.activeSection.value === 'history') {
    void props.store.refreshHistory();
    return;
  }
  if (props.store.activeSection.value === 'mcp') {
    void props.store.refreshMcpTokens();
    return;
  }
  if (props.store.activeSection.value === 'admin-mcp') {
    void props.store.refreshAdminMcp();
    return;
  }
  if (props.store.activeSection.value === 'admin-history') {
    void props.store.refreshAdminHistory();
    return;
  }
  if (props.store.activeSection.value === 'admin-audit') {
    void props.store.refreshAdminAudit();
    return;
  }
  if (props.store.activeSection.value === 'admin-settings') {
    void props.store.refreshAdminSystemSettings({ force: true });
    return;
  }
  void props.store.refreshDashboard();
}
</script>

<template>
  <div class="app-b" data-testid="layout-board">
    <header class="top-dark">
      <BrandMark :i18n="i18n" />

      <nav class="topnav" aria-label="Primary navigation">
        <button
          type="button"
          :class="{ on: store.activeSection.value === 'workspace' }"
          :aria-current="store.activeSection.value === 'workspace' ? 'page' : undefined"
          data-testid="nav-section-workspace"
          @click="selectSection('workspace')"
        >
          {{ i18n.t('navWorkspace') }}
        </button>
        <button
          type="button"
          :class="{ on: store.activeSection.value === 'devices' }"
          :aria-current="store.activeSection.value === 'devices' ? 'page' : undefined"
          data-testid="nav-section-devices"
          @click="selectSection('devices')"
        >
          {{ i18n.t('navDevices') }}
        </button>
        <button
          type="button"
          :class="{ on: store.activeSection.value === 'groups' }"
          :aria-current="store.activeSection.value === 'groups' ? 'page' : undefined"
          data-testid="nav-section-groups"
          @click="selectSection('groups')"
        >
          {{ i18n.t('navGroups') }}
        </button>
        <button
          type="button"
          :class="{ on: store.activeSection.value === 'history' }"
          :aria-current="store.activeSection.value === 'history' ? 'page' : undefined"
          data-testid="nav-section-history"
          @click="selectSection('history')"
        >
          {{ i18n.t('navHistory') }}
        </button>
        <button
          type="button"
          :class="{ on: store.activeSection.value === 'mcp' }"
          :aria-current="store.activeSection.value === 'mcp' ? 'page' : undefined"
          data-testid="nav-section-mcp"
          @click="selectSection('mcp')"
        >
          {{ i18n.t('navMcpTokens') }}
        </button>
        <button
          v-if="isAdmin"
          type="button"
          :class="{ on: store.activeSection.value === 'admin-mcp' }"
          :aria-current="store.activeSection.value === 'admin-mcp' ? 'page' : undefined"
          data-testid="nav-section-admin-mcp"
          @click="selectSection('admin-mcp')"
        >
          {{ i18n.t('navAdminMcp') }}
        </button>
        <button
          v-if="isAdmin"
          type="button"
          :class="{ on: store.activeSection.value === 'admin-history' }"
          :aria-current="store.activeSection.value === 'admin-history' ? 'page' : undefined"
          data-testid="nav-section-admin-history"
          @click="selectSection('admin-history')"
        >
          {{ i18n.t('navAdminHistory') }}
        </button>
        <button
          v-if="isAdmin"
          type="button"
          :class="{ on: store.activeSection.value === 'admin-audit' }"
          :aria-current="store.activeSection.value === 'admin-audit' ? 'page' : undefined"
          data-testid="nav-section-admin-audit"
          @click="selectSection('admin-audit')"
        >
          {{ i18n.t('navAdminAudit') }}
        </button>
        <button
          v-if="isAdmin"
          type="button"
          :class="{ on: store.activeSection.value === 'admin-settings' }"
          :aria-current="store.activeSection.value === 'admin-settings' ? 'page' : undefined"
          data-testid="nav-section-admin-settings"
          @click="selectSection('admin-settings')"
        >
          {{ i18n.t('navAdminSettings') }}
        </button>
      </nav>

      <div class="tools">
        <label v-if="store.activeSection.value === 'workspace'" class="search-box">
          <IconSvg name="search" :size="15" />
          <input
            v-model="searchQuery"
            type="search"
            autocomplete="off"
            :aria-label="i18n.t('searchAria')"
            :placeholder="i18n.t('searchPlaceholder')"
            data-testid="session-search"
          />
        </label>

        <button
          type="button"
          class="ds-icon-btn"
          data-testid="refresh-dashboard-btn"
          :disabled="isHeaderRefreshBusy"
          :aria-label="i18n.t('refresh')"
          :title="i18n.t('refresh')"
          @click="handleTopRefresh"
        >
          <IconSvg name="refresh" :size="17" />
        </button>

        <button
          type="button"
          class="ds-icon-btn"
          data-testid="toggle-lang-btn"
          :aria-label="i18n.t('switchLanguageAria')"
          :title="i18n.t('switchLanguageAria')"
          @click="emit('toggle-locale')"
        >
          <IconSvg name="globe" :size="17" />
          <span class="btn-label">{{ i18n.t('switchLanguage') }}</span>
        </button>

        <button
          type="button"
          class="ds-icon-btn"
          data-testid="toggle-theme-btn"
          :aria-label="i18n.t('toggleTheme')"
          :title="i18n.t('toggleTheme')"
          @click="emit('toggle-theme')"
        >
          <IconSvg :name="isDark ? 'sun' : 'moon'" :size="17" />
        </button>

        <div v-if="currentUser" class="profile-box">
          <span class="avatar" aria-hidden="true">{{ getUserInitials(currentUser.username) }}</span>
          <div class="profile-meta">
            <b>{{ currentUser.username }}</b>
            <small>{{ i18n.roleLabel(currentUser.role) }}</small>
          </div>
          <button
            type="button"
            class="ds-icon-btn"
            :disabled="store.logoutPending.value"
            data-testid="sign-out-btn"
            :aria-label="i18n.t('signOut')"
            :title="i18n.t('signOut')"
            @click="store.signOut()"
          >
            <IconSvg name="logout" :size="16" />
            <span class="btn-label">{{ i18n.t('signOut') }}</span>
          </button>
        </div>
      </div>
    </header>

    <main class="main">
      <div class="title-bar">
        <div>
          <h1>{{ activeSectionTitle }}</h1>
          <div class="sub">
            {{ i18n.t('lastSynced') }}:
            <span class="mono">{{ store.lastSyncedAtUtc.value ?? i18n.t('notSyncedYet') }}</span>
          </div>
        </div>

        <div class="seg" role="group" :aria-label="i18n.t('layoutSwitchLabel')">
          <button
            type="button"
            :disabled="store.layoutSaving.value"
            data-testid="switch-layout-table"
            @click="emit('switch-layout', 'table')"
          >
            <IconSvg name="grid" :size="15" />
            <span>{{ i18n.t('layoutTable') }}</span>
          </button>
          <button
            type="button"
            class="on"
            :disabled="store.layoutSaving.value"
            data-testid="switch-layout-board"
            @click="emit('switch-layout', 'board')"
          >
            <IconSvg name="board" :size="15" />
            <span>{{ i18n.t('layoutBoard') }}</span>
          </button>
        </div>
      </div>

      <div class="stack">
        <ElAlert
          v-if="store.isOffline.value"
          type="warning"
          :title="i18n.t('dashboardErrorOffline')"
          show-icon
          :closable="false"
          role="status"
          data-testid="offline-banner"
        />

        <ElAlert
          v-if="store.layoutErrorKey.value"
          type="error"
          :title="i18n.t(store.layoutErrorKey.value)"
          show-icon
          data-testid="layout-error"
          @close="store.dismissLayoutError()"
        />

        <ElAlert
          v-if="store.actionErrorKey.value"
          type="error"
          :title="i18n.t(store.actionErrorKey.value)"
          show-icon
          data-testid="action-error"
          @close="store.dismissActionFeedback()"
        />

        <ElAlert
          v-if="store.actionNoticeKey.value"
          type="success"
          :title="i18n.t(store.actionNoticeKey.value)"
          show-icon
          data-testid="action-notice"
          @close="store.dismissActionFeedback()"
        />

        <ElAlert
          v-if="currentUser && !canMutate"
          type="info"
          :title="i18n.t('viewerReadOnlyNotice')"
          show-icon
          :closable="false"
          data-testid="viewer-readonly-notice"
        />

        <!-- Live Diagnostics Section -->
        <DiagnosticsPanel
          v-if="store.activeSection.value === 'diagnostics'"
          :store="store"
          :i18n="i18n"
          @save-snapshot="emit('save-snapshot')"
        />

        <!-- Managed Devices Section -->
        <DevicesPanel
          v-else-if="store.activeSection.value === 'devices'"
          :store="store"
          :i18n="i18n"
          @revoke="emit('revoke-device', $event)"
        />

        <!-- Device Groups Section -->
        <GroupsPanel
          v-else-if="store.activeSection.value === 'groups'"
          :store="store"
          :i18n="i18n"
          @create="emit('create-group')"
          @edit="emit('edit-group', $event)"
          @delete="emit('delete-group', $event)"
        />

        <!-- Diagnostic History Section -->
        <HistoryPanel
          v-else-if="store.activeSection.value === 'history'"
          :store="store"
          :i18n="i18n"
        />

        <!-- Personal MCP Tokens Section -->
        <McpTokensPanel
          v-else-if="store.activeSection.value === 'mcp'"
          :store="store"
          :i18n="i18n"
          @create="emit('create-mcp-token')"
          @revoke="emit('revoke-mcp-token', { token: $event, isAdminAction: false })"
        />

        <!-- Admin MCP Management Section -->
        <AdminMcpPanel
          v-else-if="store.activeSection.value === 'admin-mcp' && isAdmin"
          :store="store"
          :i18n="i18n"
          @revoke="emit('revoke-mcp-token', { token: $event, isAdminAction: true })"
        />

        <!-- Admin History Management Section -->
        <AdminHistoryPanel
          v-else-if="store.activeSection.value === 'admin-history' && isAdmin"
          :store="store"
          :i18n="i18n"
          @cleanup="emit('cleanup-history')"
        />

        <!-- Admin Audit Log Section -->
        <AdminAuditPanel
          v-else-if="store.activeSection.value === 'admin-audit' && isAdmin"
          :store="store"
          :i18n="i18n"
        />

        <!-- Admin System Settings Section -->
        <AdminSystemSettingsPanel
          v-else-if="store.activeSection.value === 'admin-settings' && isAdmin"
          :store="store"
          :i18n="i18n"
          @reset-system-settings="emit('reset-system-settings')"
        />

        <!-- Triage Board Workspace -->
        <template v-else>
          <ElAlert
            v-if="store.dashboardErrorKey.value"
            type="error"
            :title="i18n.t(store.dashboardErrorKey.value)"
            show-icon
            :closable="false"
            data-testid="dashboard-error"
          >
            <template #default>
              <button
                type="button"
                class="ds-btn sm"
                style="margin-top: 8px"
                @click="store.refreshDashboard()"
              >
                {{ i18n.t('retry') }}
              </button>
            </template>
          </ElAlert>

          <!-- Summary bar -->
          <section class="box board-top" aria-label="Triage summary">
            <div class="board-summary">
              <span data-testid="metric-managed">
                {{ i18n.t('metricManaged') }}
                <b>{{ (store.dashboard.value?.managedCount ?? 0).toLocaleString('en-US') }}</b>
              </span>
              <span data-testid="metric-online">
                {{ i18n.t('metricOnline') }}
                <b>{{ (store.dashboard.value?.onlineCount ?? 0).toLocaleString('en-US') }}</b>
              </span>
              <span data-testid="metric-pending">
                {{ i18n.t('metricPending') }}
                <b>{{ store.pendingList.value.length.toLocaleString('en-US') }}</b>
              </span>
              <span data-testid="metric-mine">
                {{ i18n.t('metricMine') }}
                <b>{{ store.mineSessions.value.length.toLocaleString('en-US') }}</b>
              </span>
            </div>

            <div class="row wrap">
              <div class="seg" role="tablist" aria-label="Triage lane filter">
                <button
                  type="button"
                  :class="{ on: laneFocus === 'all' }"
                  @click="laneFocus = 'all'"
                >
                  {{ i18n.t('filterAll') }}
                </button>
                <button
                  type="button"
                  :class="{ on: laneFocus === 'pending' }"
                  @click="laneFocus = 'pending'"
                >
                  {{ i18n.t('lanePending') }}
                </button>
                <button
                  type="button"
                  :class="{ on: laneFocus === 'unclaimed' }"
                  @click="laneFocus = 'unclaimed'"
                >
                  {{ i18n.t('laneUnclaimed') }}
                </button>
                <button
                  type="button"
                  :class="{ on: laneFocus === 'mine' }"
                  @click="laneFocus = 'mine'"
                >
                  {{ i18n.t('laneMine') }}
                </button>
              </div>

              <label class="search-box mobile-board-search">
                <IconSvg name="search" :size="15" />
                <input
                  v-model="searchQuery"
                  type="search"
                  autocomplete="off"
                  :aria-label="i18n.t('searchAria')"
                  :placeholder="i18n.t('searchPlaceholder')"
                />
              </label>

              <button
                v-if="searchQuery || laneFocus !== 'all'"
                type="button"
                class="ds-btn sm"
                @click="
                  searchQuery = '';
                  laneFocus = 'all';
                "
              >
                {{ i18n.t('clearFilters') }}
              </button>
              <button
                type="button"
                class="ds-btn sm"
                :disabled="store.dashboardLoading.value"
                @click="store.refreshDashboard()"
              >
                <IconSvg name="refresh" :size="14" />
                <span>{{ store.dashboardLoading.value ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
              </button>
            </div>
          </section>

          <!-- Three-column triage board -->
          <section class="board" aria-label="Triage board lanes">
            <!-- Lane 1: Pending approvals -->
            <div
              v-if="laneFocus === 'all' || laneFocus === 'pending'"
              class="lane"
              data-testid="board-lane-pending"
            >
              <div class="lane-head">
                <IconSvg name="claim" :size="19" style="color: var(--amber)" />
                <b>{{ i18n.t('lanePending') }}</b>
                <span class="count">{{ filteredPending.length }}</span>
              </div>

              <article
                v-for="req in filteredPending"
                :key="req.requestId"
                class="box card"
                :data-testid="`pending-item-${req.requestId}`"
              >
                <div class="between wrap">
                  <div class="device">
                    <span class="tile"><IconSvg name="shield" :size="17" /></span>
                    <span>
                      <b class="mono">{{ req.remoteAddress }}</b>
                      <small class="mono">{{ req.requestId }} · {{ req.clientVersion }}</small>
                    </span>
                  </div>
                  <span
                    class="chip"
                    :class="getRemainingSeconds(req.expiresAtUtc, nowMs) <= 0 ? 'fail' : 'warn'"
                  >
                    <IconSvg name="clock" :size="13" />
                    {{
                      getRemainingSeconds(req.expiresAtUtc, nowMs) <= 0
                        ? i18n.t('expiredBadge')
                        : formatCountdown(getRemainingSeconds(req.expiresAtUtc, nowMs))
                    }}
                  </span>
                </div>

                <div class="row wrap" style="gap: 6px">
                  <span class="chip" :class="req.groupId ? 'info' : ''">
                    {{ store.resolveGroupName(req.groupId) ?? i18n.t('unassignedLabel') }}
                  </span>
                  <span
                    v-if="req.suggestedGroupId && req.suggestedGroupId !== req.groupId"
                    class="chip sand"
                  >
                    {{ i18n.t('suggestionHintPrefix') }}:
                    {{ store.resolveGroupName(req.suggestedGroupId) }}
                  </span>
                </div>

                <div>
                  <small>{{ i18n.t('fingerprintLabel') }}</small>
                  <div class="mono">{{ truncateFingerprint(req.fingerprint) }}</div>
                </div>

                <div class="card-foot">
                  <small class="mono">{{ formatUtcIso(req.expiresAtUtc) }}</small>
                  <button
                    v-if="canMutate"
                    type="button"
                    class="ds-btn sm"
                    :data-testid="`review-approval-${req.requestId}`"
                    @click="emit('review', req)"
                  >
                    {{ i18n.t('review') }}
                  </button>
                  <span v-else class="chip">{{ i18n.t('readOnly') }}</span>
                </div>
              </article>

              <div v-if="filteredPending.length === 0" class="box empty-state">
                <IconSvg name="shield" :size="22" />
                <strong>{{ i18n.t('noPendingTitle') }}</strong>
              </div>
            </div>

            <!-- Lane 2: Unclaimed sessions -->
            <div
              v-if="laneFocus === 'all' || laneFocus === 'unclaimed'"
              class="lane"
              data-testid="board-lane-unclaimed"
            >
              <div class="lane-head">
                <IconSvg name="pulse" :size="19" style="color: var(--primary)" />
                <b>{{ i18n.t('laneUnclaimed') }}</b>
                <span class="count">{{ filteredUnclaimed.length }}</span>
              </div>

              <article
                v-for="session in filteredUnclaimed"
                :key="session.sessionId"
                class="box card"
                data-testid="session-card"
              >
                <div class="between wrap">
                  <div class="device">
                    <span class="tile">
                      <IconSvg name="pc" :size="17" />
                      <i aria-hidden="true" />
                    </span>
                    <span>
                      <b>{{ session.computerName }}</b>
                      <small class="mono">{{ session.remoteAddress }}</small>
                    </span>
                  </div>
                  <span class="chip info mono">{{ session.clientVersion }}</span>
                </div>

                <div>
                  <span
                    class="chip"
                    :class="session.groupId ? 'info' : ''"
                    :data-testid="`session-group-${session.sessionId}`"
                  >
                    {{ store.resolveGroupName(session.groupId) ?? i18n.t('unassignedLabel') }}
                  </span>
                </div>

                <div class="card-foot">
                  <small class="mono">{{ formatUtcIso(session.connectedAtUtc) }}</small>
                  <div class="row wrap" style="gap: 6px">
                    <button
                      type="button"
                      class="ds-btn sm"
                      :data-testid="`inspect-session-${session.sessionId}`"
                      @click="store.openDiagnostics(session.sessionId)"
                    >
                      {{ i18n.t('inspectAction') }}
                    </button>
                    <button
                      v-if="canMutate"
                      type="button"
                      class="ds-btn primary sm"
                      :disabled="isSessionBusy(session.sessionId)"
                      :data-testid="`claim-session-${session.sessionId}`"
                      @click="store.claimSession(session.sessionId)"
                    >
                      {{ i18n.t('claim') }}
                    </button>
                    <span v-else class="chip">{{ i18n.t('readOnly') }}</span>
                  </div>
                </div>
              </article>

              <div v-if="filteredUnclaimed.length === 0" class="box empty-state">
                <IconSvg name="info" :size="22" />
                <strong>{{ i18n.t('boardEmptyLane') }}</strong>
              </div>
            </div>

            <!-- Lane 3: My sessions -->
            <div
              v-if="laneFocus === 'all' || laneFocus === 'mine'"
              class="lane"
              data-testid="board-lane-mine"
            >
              <div class="lane-head">
                <IconSvg name="person" :size="19" style="color: var(--teal)" />
                <b>{{ i18n.t('laneMine') }}</b>
                <span class="count">{{ filteredMine.length }}</span>
              </div>

              <article
                v-for="session in filteredMine"
                :key="session.sessionId"
                class="box card"
                data-testid="session-card"
              >
                <div class="between wrap">
                  <div class="device">
                    <span class="tile">
                      <IconSvg name="pc" :size="17" />
                      <i aria-hidden="true" />
                    </span>
                    <span>
                      <b>{{ session.computerName }}</b>
                      <small class="mono">{{ session.remoteAddress }}</small>
                    </span>
                  </div>
                  <span class="chip ok mono">{{ session.clientVersion }}</span>
                </div>

                <div>
                  <span
                    class="chip"
                    :class="session.groupId ? 'info' : ''"
                    :data-testid="`session-group-${session.sessionId}`"
                  >
                    {{ store.resolveGroupName(session.groupId) ?? i18n.t('unassignedLabel') }}
                  </span>
                </div>

                <div class="card-foot">
                  <small class="mono">{{ formatUtcIso(session.connectedAtUtc) }}</small>
                  <div class="row wrap" style="gap: 6px">
                    <button
                      type="button"
                      class="ds-btn sm"
                      :data-testid="`inspect-session-${session.sessionId}`"
                      @click="store.openDiagnostics(session.sessionId)"
                    >
                      {{ i18n.t('inspectAction') }}
                    </button>
                    <button
                      v-if="canRelease(session.owner)"
                      type="button"
                      class="ds-btn sm"
                      :disabled="isSessionBusy(session.sessionId)"
                      :data-testid="`release-session-${session.sessionId}`"
                      @click="store.releaseSession(session.sessionId)"
                    >
                      {{ i18n.t('release') }}
                    </button>
                  </div>
                </div>
              </article>

              <div v-if="filteredMine.length === 0" class="box empty-state">
                <IconSvg name="info" :size="22" />
                <strong>{{ i18n.t('boardEmptyLane') }}</strong>
              </div>
            </div>
          </section>

          <!-- Secondary team-owned strip when other engineers own active sessions -->
          <section
            v-if="laneFocus === 'all' && filteredOthers.length > 0"
            class="box"
            aria-label="Sessions assigned to other team members"
          >
            <div class="head">
              <h2>{{ i18n.t('laneTeamOther') }}</h2>
              <span class="chip">{{ filteredOthers.length }}</span>
            </div>
            <div class="table-scroll no-mobile-scroll">
              <table class="ds-table responsive-cards">
                <thead>
                  <tr>
                    <th>{{ i18n.t('colDevice') }}</th>
                    <th>{{ i18n.t('colGroup') }}</th>
                    <th>{{ i18n.t('colVersion') }}</th>
                    <th>{{ i18n.t('colOwner') }}</th>
                    <th>{{ i18n.t('colConnected') }}</th>
                    <th>{{ i18n.t('colAction') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="session in filteredOthers" :key="session.sessionId">
                    <td class="cell-primary">
                      <div class="device">
                        <span>
                          <b>{{ session.computerName }}</b>
                          <small class="mono">{{ session.remoteAddress }}</small>
                        </span>
                      </div>
                    </td>
                    <td :data-label="i18n.t('colGroup')">
                      <span
                        class="chip"
                        :class="session.groupId ? 'info' : ''"
                        :data-testid="`session-group-${session.sessionId}`"
                      >
                        {{ store.resolveGroupName(session.groupId) ?? i18n.t('unassignedLabel') }}
                      </span>
                    </td>
                    <td class="mono" :data-label="i18n.t('colVersion')">
                      {{ session.clientVersion }}
                    </td>
                    <td :data-label="i18n.t('colOwner')">{{ session.owner }}</td>
                    <td class="mono" :data-label="i18n.t('colConnected')">
                      {{ formatUtcIso(session.connectedAtUtc) }}
                    </td>
                    <td class="cell-actions" :data-label="i18n.t('colAction')">
                      <div class="row wrap device-actions-row">
                        <button
                          type="button"
                          class="ds-btn sm"
                          :data-testid="`inspect-session-${session.sessionId}`"
                          @click="store.openDiagnostics(session.sessionId)"
                        >
                          {{ i18n.t('inspectAction') }}
                        </button>
                        <button
                          v-if="canRelease(session.owner)"
                          type="button"
                          class="ds-btn sm"
                          :disabled="isSessionBusy(session.sessionId)"
                          :data-testid="`release-session-${session.sessionId}`"
                          @click="store.releaseSession(session.sessionId)"
                        >
                          {{ i18n.t('release') }}
                        </button>
                        <span v-else class="chip">{{ i18n.t('ownedByOther') }}</span>
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
        </template>
      </div>
    </main>
  </div>
</template>
