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

type SessionFilter = 'all' | 'unclaimed' | 'mine';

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

const activeFilter = ref<SessionFilter>('all');
const searchQuery = ref('');
const mobileMenuOpen = ref(false);
const approvalsHeadingEl = ref<HTMLElement | null>(null);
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

const filteredSessions = computed(() => {
  const username = currentUser.value?.username ?? '';
  return props.store.sessionsList.value.filter((session) => {
    if (activeFilter.value === 'unclaimed' && session.owner !== null) {
      return false;
    }
    if (activeFilter.value === 'mine' && session.owner !== username) {
      return false;
    }
    if (!normalizedQuery.value) {
      return true;
    }
    const groupName = props.store.resolveGroupName(session.groupId) ?? '';
    const haystack = [
      session.computerName,
      session.remoteAddress,
      session.clientVersion,
      session.sessionId,
      session.owner ?? '',
      groupName
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(normalizedQuery.value);
  });
});

const hasActiveFilter = computed(
  () => activeFilter.value !== 'all' || normalizedQuery.value.length > 0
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
  return props.i18n.t('workspaceTitleTable');
});

const breadcrumbLabel = computed(() => {
  if (props.store.activeSection.value === 'diagnostics') {
    return props.store.diagnostics.value?.computerName ?? props.i18n.t('diagHeading');
  }
  if (props.store.activeSection.value === 'devices') return props.i18n.t('navDevices');
  if (props.store.activeSection.value === 'groups') return props.i18n.t('navGroups');
  if (props.store.activeSection.value === 'history') return props.i18n.t('navHistory');
  if (props.store.activeSection.value === 'mcp') return props.i18n.t('navMcpTokens');
  if (props.store.activeSection.value === 'admin-mcp') return props.i18n.t('navAdminMcp');
  if (props.store.activeSection.value === 'admin-history') return props.i18n.t('navAdminHistory');
  if (props.store.activeSection.value === 'admin-audit') return props.i18n.t('navAdminAudit');
  if (props.store.activeSection.value === 'admin-settings') return props.i18n.t('navAdminSettings');
  return props.i18n.t('breadcrumbWorkspace');
});

function selectSection(section: WorkspaceSection) {
  mobileMenuOpen.value = false;
  void props.store.selectSection(section);
}

function selectFilter(next: SessionFilter) {
  activeFilter.value = next;
  mobileMenuOpen.value = false;
  if (props.store.activeSection.value !== 'workspace') {
    void props.store.selectSection('workspace');
  }
}

function focusApprovals() {
  mobileMenuOpen.value = false;
  if (props.store.activeSection.value !== 'workspace') {
    void props.store.selectSection('workspace');
  }
  approvalsHeadingEl.value?.focus();
}

function clearFilters() {
  activeFilter.value = 'all';
  searchQuery.value = '';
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
  <div :class="{ 'mobile-open': mobileMenuOpen }" data-testid="layout-table">
    <div
      class="mobile-backdrop"
      aria-hidden="true"
      @click="mobileMenuOpen = false"
    />

    <aside class="side" aria-label="Workspace navigation">
      <div class="between">
        <BrandMark :i18n="i18n" :subtitle="i18n.t('brandSubtitle')" />
        <button
          type="button"
          class="ds-icon-btn drawer-close"
          :aria-label="i18n.t('closeMenu')"
          @click="mobileMenuOpen = false"
        >
          <IconSvg name="x" :size="18" />
        </button>
      </div>

      <nav>
        <div class="section-label">{{ i18n.t('workspaceSection') }}</div>
        <button
          type="button"
          class="railbutton"
          :class="{ active: store.activeSection.value === 'workspace' && activeFilter === 'all' }"
          :aria-current="
            store.activeSection.value === 'workspace' && activeFilter === 'all'
              ? 'page'
              : undefined
          "
          data-testid="nav-section-workspace"
          @click="selectFilter('all')"
        >
          <IconSvg name="grid" :size="17" />
          <span>{{ i18n.t('navOverview') }}</span>
          <span class="count">{{ store.sessionsList.value.length }}</span>
        </button>

        <button
          type="button"
          class="railbutton"
          :class="{
            active: store.activeSection.value === 'workspace' && activeFilter === 'unclaimed'
          }"
          :aria-current="
            store.activeSection.value === 'workspace' && activeFilter === 'unclaimed'
              ? 'page'
              : undefined
          "
          @click="selectFilter('unclaimed')"
        >
          <IconSvg name="pulse" :size="17" />
          <span>{{ i18n.t('navUnclaimed') }}</span>
          <span class="count">{{ store.unclaimedSessions.value.length }}</span>
        </button>

        <button
          type="button"
          class="railbutton"
          :class="{ active: store.activeSection.value === 'workspace' && activeFilter === 'mine' }"
          :aria-current="
            store.activeSection.value === 'workspace' && activeFilter === 'mine'
              ? 'page'
              : undefined
          "
          @click="selectFilter('mine')"
        >
          <IconSvg name="person" :size="17" />
          <span>{{ i18n.t('navMine') }}</span>
          <span class="count">{{ store.mineSessions.value.length }}</span>
        </button>

        <button
          type="button"
          class="railbutton"
          @click="focusApprovals"
        >
          <IconSvg name="claim" :size="17" />
          <span>{{ i18n.t('navApprovals') }}</span>
          <span class="count warn">{{ store.pendingList.value.length }}</span>
        </button>

        <div class="section-label">{{ i18n.t('managementSection') }}</div>
        <button
          type="button"
          class="railbutton"
          :class="{ active: store.activeSection.value === 'devices' }"
          :aria-current="store.activeSection.value === 'devices' ? 'page' : undefined"
          data-testid="nav-section-devices"
          @click="selectSection('devices')"
        >
          <IconSvg name="pc" :size="17" />
          <span>{{ i18n.t('navDevices') }}</span>
          <span class="count">{{ store.dashboard.value?.managedCount ?? store.devices.value.length }}</span>
        </button>

        <button
          type="button"
          class="railbutton"
          :class="{ active: store.activeSection.value === 'groups' }"
          :aria-current="store.activeSection.value === 'groups' ? 'page' : undefined"
          data-testid="nav-section-groups"
          @click="selectSection('groups')"
        >
          <IconSvg name="group" :size="17" />
          <span>{{ i18n.t('navGroups') }}</span>
          <span v-if="store.groupsLoaded.value" class="count">
            {{ store.deviceGroups.value.length }}
          </span>
        </button>

        <button
          type="button"
          class="railbutton"
          :class="{ active: store.activeSection.value === 'history' }"
          :aria-current="store.activeSection.value === 'history' ? 'page' : undefined"
          data-testid="nav-section-history"
          @click="selectSection('history')"
        >
          <IconSvg name="history" :size="17" />
          <span>{{ i18n.t('navHistory') }}</span>
        </button>

        <button
          type="button"
          class="railbutton"
          :class="{ active: store.activeSection.value === 'mcp' }"
          :aria-current="store.activeSection.value === 'mcp' ? 'page' : undefined"
          data-testid="nav-section-mcp"
          @click="selectSection('mcp')"
        >
          <IconSvg name="key" :size="17" />
          <span>{{ i18n.t('navMcpTokens') }}</span>
        </button>

        <button
          v-if="isAdmin"
          type="button"
          class="railbutton"
          :class="{ active: store.activeSection.value === 'admin-mcp' }"
          :aria-current="store.activeSection.value === 'admin-mcp' ? 'page' : undefined"
          data-testid="nav-section-admin-mcp"
          @click="selectSection('admin-mcp')"
        >
          <IconSvg name="bot" :size="17" />
          <span>{{ i18n.t('navAdminMcp') }}</span>
        </button>

        <button
          v-if="isAdmin"
          type="button"
          class="railbutton"
          :class="{ active: store.activeSection.value === 'admin-history' }"
          :aria-current="store.activeSection.value === 'admin-history' ? 'page' : undefined"
          data-testid="nav-section-admin-history"
          @click="selectSection('admin-history')"
        >
          <IconSvg name="save" :size="17" />
          <span>{{ i18n.t('navAdminHistory') }}</span>
        </button>

        <button
          v-if="isAdmin"
          type="button"
          class="railbutton"
          :class="{ active: store.activeSection.value === 'admin-audit' }"
          :aria-current="store.activeSection.value === 'admin-audit' ? 'page' : undefined"
          data-testid="nav-section-admin-audit"
          @click="selectSection('admin-audit')"
        >
          <IconSvg name="audit" :size="17" />
          <span>{{ i18n.t('navAdminAudit') }}</span>
        </button>

        <button
          v-if="isAdmin"
          type="button"
          class="railbutton"
          :class="{ active: store.activeSection.value === 'admin-settings' }"
          :aria-current="store.activeSection.value === 'admin-settings' ? 'page' : undefined"
          data-testid="nav-section-admin-settings"
          @click="selectSection('admin-settings')"
        >
          <IconSvg name="settings" :size="17" />
          <span>{{ i18n.t('navAdminSettings') }}</span>
        </button>
      </nav>

      <div class="foot">
        <div class="row">
          <i
            class="dot"
            :class="
              store.isOffline.value
                ? 'amber'
                : store.dashboardErrorKey.value
                  ? 'red'
                  : 'green'
            "
          />
          <b>
            {{
              store.isOffline.value
                ? i18n.t('serviceOffline')
                : store.dashboardErrorKey.value
                  ? i18n.t('serviceError')
                  : i18n.t('serviceOnline')
            }}
          </b>
        </div>
        <small class="mono">
          {{ store.lastSyncedAtUtc.value ?? i18n.t('notSyncedYet') }}
        </small>
        <button
          type="button"
          class="ds-btn sm"
          :disabled="isHeaderRefreshBusy"
          @click="handleTopRefresh"
        >
          <IconSvg name="refresh" :size="14" />
          <span>{{ isHeaderRefreshBusy ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
        </button>
      </div>
    </aside>

    <div class="app-a">
      <header class="top">
        <button
          type="button"
          class="ds-icon-btn burger-btn"
          :aria-label="i18n.t('openMenu')"
          @click="mobileMenuOpen = true"
        >
          <IconSvg name="menu" :size="20" />
        </button>

        <div class="mobile-brand">
          <BrandMark :i18n="i18n" />
        </div>

        <div class="crumb row">
          <span>DiagSpan</span>
          <IconSvg name="right" :size="14" />
          <b>{{ breadcrumbLabel }}</b>
        </div>

        <div class="tools">
          <button
            type="button"
            class="ds-btn sm header-action-btn"
            data-testid="refresh-dashboard-btn"
            :aria-label="i18n.t('refresh')"
            :title="i18n.t('refresh')"
            :disabled="isHeaderRefreshBusy"
            @click="handleTopRefresh"
          >
            <IconSvg name="refresh" :size="15" />
            <span class="btn-label">{{ isHeaderRefreshBusy ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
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
              class="ds-btn sm header-action-btn"
              :disabled="store.logoutPending.value"
              :aria-label="i18n.t('signOut')"
              :title="i18n.t('signOut')"
              data-testid="sign-out-btn"
              @click="store.signOut()"
            >
              <IconSvg name="logout" :size="14" />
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
              class="on"
              :disabled="store.layoutSaving.value"
              data-testid="switch-layout-table"
              @click="emit('switch-layout', 'table')"
            >
              <IconSvg name="grid" :size="15" />
              <span>{{ i18n.t('layoutTable') }}</span>
            </button>
            <button
              type="button"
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

          <!-- Live Workspace Section -->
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

            <!-- KPI metrics bar -->
            <section class="box metrics" aria-label="Workspace metrics">
              <button
                type="button"
                class="metric"
                data-testid="metric-managed"
                @click="selectSection('devices')"
              >
                <span class="tile pale"><IconSvg name="pc" :size="22" /></span>
                <span>
                  <span class="sub">{{ i18n.t('metricManaged') }}</span>
                  <strong>{{ (store.dashboard.value?.managedCount ?? 0).toLocaleString('en-US') }}</strong>
                </span>
              </button>

              <button
                type="button"
                class="metric"
                data-testid="metric-online"
                @click="selectFilter('all')"
              >
                <span class="tile mint"><IconSvg name="pulse" :size="22" /></span>
                <span>
                  <span class="sub">{{ i18n.t('metricOnline') }}</span>
                  <strong>{{ (store.dashboard.value?.onlineCount ?? 0).toLocaleString('en-US') }}</strong>
                </span>
              </button>

              <button
                type="button"
                class="metric"
                data-testid="metric-pending"
                @click="focusApprovals"
              >
                <span class="tile sand"><IconSvg name="claim" :size="22" /></span>
                <span>
                  <span class="sub">{{ i18n.t('metricPending') }}</span>
                  <strong>{{ store.pendingList.value.length.toLocaleString('en-US') }}</strong>
                </span>
              </button>

              <button
                type="button"
                class="metric"
                data-testid="metric-mine"
                @click="selectFilter('mine')"
              >
                <span class="tile pale"><IconSvg name="person" :size="22" /></span>
                <span>
                  <span class="sub">{{ i18n.t('metricMine') }}</span>
                  <strong>{{ store.mineSessions.value.length.toLocaleString('en-US') }}</strong>
                </span>
              </button>
            </section>

            <!-- Main Table + Right Approval Panel -->
            <section class="dash">
              <div class="box">
                <div class="head">
                  <h2>{{ i18n.t('sessionsHeading') }}</h2>
                  <span class="chip info">{{ filteredSessions.length }}</span>
                </div>

                <div class="tabs" role="tablist" aria-label="Session filters">
                  <button
                    type="button"
                    role="tab"
                    :aria-selected="activeFilter === 'all'"
                    :class="{ on: activeFilter === 'all' }"
                    data-testid="filter-all"
                    @click="activeFilter = 'all'"
                  >
                    {{ i18n.t('filterAll') }}
                    <span class="count">{{ store.sessionsList.value.length }}</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    :aria-selected="activeFilter === 'unclaimed'"
                    :class="{ on: activeFilter === 'unclaimed' }"
                    data-testid="filter-unclaimed"
                    @click="activeFilter = 'unclaimed'"
                  >
                    {{ i18n.t('filterUnclaimed') }}
                    <span class="count">{{ store.unclaimedSessions.value.length }}</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    :aria-selected="activeFilter === 'mine'"
                    :class="{ on: activeFilter === 'mine' }"
                    data-testid="filter-mine"
                    @click="activeFilter = 'mine'"
                  >
                    {{ i18n.t('filterMine') }}
                    <span class="count">{{ store.mineSessions.value.length }}</span>
                  </button>
                </div>

                <div class="filter-bar">
                  <label class="search-box">
                    <IconSvg name="search" :size="16" />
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
                    v-if="hasActiveFilter"
                    type="button"
                    class="ds-btn sm"
                    data-testid="clear-filters-btn"
                    @click="clearFilters"
                  >
                    {{ i18n.t('clearFilters') }}
                  </button>
                </div>

                <div v-if="filteredSessions.length > 0" class="table-scroll no-mobile-scroll">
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
                      <tr
                        v-for="session in filteredSessions"
                        :key="session.sessionId"
                        data-testid="session-row"
                      >
                        <td class="cell-primary">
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
                        <td :data-label="i18n.t('colOwner')">
                          <span v-if="session.owner" class="person">
                            <span class="avatar sm" aria-hidden="true">
                              {{ getUserInitials(session.owner) }}
                            </span>
                            <span>{{ session.owner }}</span>
                          </span>
                          <span v-else class="chip warn">{{ i18n.t('unclaimedLabel') }}</span>
                        </td>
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
                              v-if="session.owner === null && canMutate"
                              type="button"
                              class="ds-btn primary sm"
                              :disabled="isSessionBusy(session.sessionId)"
                              :data-testid="`claim-session-${session.sessionId}`"
                              @click="store.claimSession(session.sessionId)"
                            >
                              {{ i18n.t('claim') }}
                            </button>
                            <button
                              v-else-if="canRelease(session.owner)"
                              type="button"
                              class="ds-btn sm"
                              :disabled="isSessionBusy(session.sessionId)"
                              :data-testid="`release-session-${session.sessionId}`"
                              @click="store.releaseSession(session.sessionId)"
                            >
                              {{ i18n.t('release') }}
                            </button>
                            <span v-else class="chip">
                              {{ canMutate ? i18n.t('ownedByOther') : i18n.t('readOnly') }}
                            </span>
                          </div>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                <div v-else class="empty-state" data-testid="sessions-empty">
                  <IconSvg name="info" :size="24" />
                  <strong>
                    {{
                      store.sessionsList.value.length === 0
                        ? i18n.t('noSessionsTitle')
                        : i18n.t('noMatchingTitle')
                    }}
                  </strong>
                  <span class="sub">
                    {{
                      store.sessionsList.value.length === 0
                        ? i18n.t('noSessionsSub')
                        : i18n.t('noMatchingSub')
                    }}
                  </span>
                  <button
                    v-if="hasActiveFilter"
                    type="button"
                    class="ds-btn sm"
                    @click="clearFilters"
                  >
                    {{ i18n.t('clearFilters') }}
                  </button>
                </div>
              </div>

              <!-- Right Approval Panel -->
              <aside class="box" aria-label="Pending connection approvals">
                <div class="head">
                  <h2 ref="approvalsHeadingEl" tabindex="-1">
                    <IconSvg name="claim" :size="17" />
                    <span>{{ i18n.t('approvalsHeading') }}</span>
                  </h2>
                  <span class="chip warn">{{ store.pendingList.value.length }}</span>
                </div>

                <div v-if="store.pendingList.value.length > 0">
                  <div
                    v-for="req in store.pendingList.value"
                    :key="req.requestId"
                    class="request-item"
                    :data-testid="`pending-item-${req.requestId}`"
                  >
                    <div class="between wrap">
                      <div>
                        <b class="mono">{{ req.remoteAddress }}</b>
                        <div class="tiny mono">{{ req.requestId }} · {{ req.clientVersion }}</div>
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

                    <div class="tiny mono">{{ truncateFingerprint(req.fingerprint) }}</div>

                    <div class="between wrap">
                      <span class="tiny mono">{{ formatUtcIso(req.expiresAtUtc) }}</span>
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
                  </div>
                </div>

                <div v-else class="empty-state" data-testid="approvals-empty">
                  <IconSvg name="shield" :size="24" />
                  <strong>{{ i18n.t('noPendingTitle') }}</strong>
                  <span class="sub">{{ i18n.t('noPendingSub') }}</span>
                </div>
              </aside>
            </section>
          </template>
        </div>
      </main>
    </div>
  </div>
</template>
