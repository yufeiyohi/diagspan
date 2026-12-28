<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { ElButton, ElConfigProvider } from 'element-plus';
import enLocale from 'element-plus/es/locale/lang/en';
import zhCnLocale from 'element-plus/es/locale/lang/zh-cn';
import { createApiClient } from './api/client';
import ApprovalDialog from './components/ApprovalDialog.vue';
import BoardWorkspace from './components/BoardWorkspace.vue';
import BrandMark from './components/BrandMark.vue';
import CleanupHistoryDialog from './components/CleanupHistoryDialog.vue';
import CreateMcpTokenDialog from './components/CreateMcpTokenDialog.vue';
import DeleteGroupDialog from './components/DeleteGroupDialog.vue';
import GroupFormDialog from './components/GroupFormDialog.vue';
import LoginView from './components/LoginView.vue';
import ResetSystemSettingsDialog from './components/ResetSystemSettingsDialog.vue';
import RevokeDeviceDialog from './components/RevokeDeviceDialog.vue';
import RevokeMcpTokenDialog from './components/RevokeMcpTokenDialog.vue';
import SaveSnapshotDialog from './components/SaveSnapshotDialog.vue';
import TableWorkspace from './components/TableWorkspace.vue';
import { createTheme } from './composables/useTheme';
import { createI18n, type MessageKey } from './i18n/messages';
import { createCentralStore } from './state/useCentralStore';
import type {
  CreateMcpTokenRequest,
  DeviceGroup,
  DeviceGroupInput,
  DiagSpanApiClient,
  LayoutMode,
  LoginProvider,
  ManagedDevice,
  McpTokenDto,
  PendingApproval
} from './types/api';
import { isAdminRole } from './utils/format';

const props = defineProps<{
  apiClient?: DiagSpanApiClient;
}>();

const api = props.apiClient ?? createApiClient();
const store = createCentralStore(api);
const i18n = createI18n();
const theme = createTheme();

const activeApprovalId = ref<string | null>(null);
const activeApprovalSnapshot = ref<PendingApproval | null>(null);
const approvalSubmitting = ref(false);
const approvalRoutingSubmitting = ref(false);
const approvalErrorKey = ref<MessageKey | null>(null);

const revokeTarget = ref<ManagedDevice | null>(null);
const revokeSubmitting = ref(false);
const revokeErrorKey = ref<MessageKey | null>(null);

const groupFormOpen = ref(false);
const editingGroup = ref<DeviceGroup | null>(null);
const groupFormSubmitting = ref(false);
const groupFormErrorKey = ref<MessageKey | null>(null);

const deleteGroupTarget = ref<DeviceGroup | null>(null);
const deleteGroupSubmitting = ref(false);
const deleteGroupErrorKey = ref<MessageKey | null>(null);

const createMcpOpen = ref(false);
const createMcpSubmitting = ref(false);
const createMcpErrorKey = ref<MessageKey | null>(null);

const revokeMcpTarget = ref<McpTokenDto | null>(null);
const revokeMcpIsAdmin = ref(false);
const revokeMcpSubmitting = ref(false);
const revokeMcpErrorKey = ref<MessageKey | null>(null);

const saveSnapshotOpen = ref(false);
const saveSnapshotSubmitting = ref(false);
const saveSnapshotErrorKey = ref<MessageKey | null>(null);

const cleanupHistoryOpen = ref(false);
const cleanupHistorySubmitting = ref(false);
const cleanupHistoryErrorKey = ref<MessageKey | null>(null);

const resetSystemSettingsOpen = ref(false);
const resetSystemSettingsSubmitting = ref(false);
const resetSystemSettingsErrorKey = ref<MessageKey | null>(null);

const elementLocale = computed(() => (i18n.isZh.value ? zhCnLocale : enLocale));
const isAdmin = computed(() =>
  store.user.value ? isAdminRole(store.user.value.role) : false
);

const activeApproval = computed<PendingApproval | null>(() => {
  if (!activeApprovalId.value) return null;
  return (
    store.pendingList.value.find((p) => p.requestId === activeApprovalId.value) ??
    activeApprovalSnapshot.value
  );
});

function resetAllDialogs() {
  activeApprovalId.value = null;
  activeApprovalSnapshot.value = null;
  approvalSubmitting.value = false;
  approvalRoutingSubmitting.value = false;
  approvalErrorKey.value = null;

  revokeTarget.value = null;
  revokeSubmitting.value = false;
  revokeErrorKey.value = null;

  groupFormOpen.value = false;
  editingGroup.value = null;
  groupFormSubmitting.value = false;
  groupFormErrorKey.value = null;

  deleteGroupTarget.value = null;
  deleteGroupSubmitting.value = false;
  deleteGroupErrorKey.value = null;

  createMcpOpen.value = false;
  createMcpSubmitting.value = false;
  createMcpErrorKey.value = null;

  revokeMcpTarget.value = null;
  revokeMcpIsAdmin.value = false;
  revokeMcpSubmitting.value = false;
  revokeMcpErrorKey.value = null;

  saveSnapshotOpen.value = false;
  saveSnapshotSubmitting.value = false;
  saveSnapshotErrorKey.value = null;

  cleanupHistoryOpen.value = false;
  cleanupHistorySubmitting.value = false;
  cleanupHistoryErrorKey.value = null;

  resetSystemSettingsOpen.value = false;
  resetSystemSettingsSubmitting.value = false;
  resetSystemSettingsErrorKey.value = null;
}

watch(
  [
    () => store.phase.value,
    () => store.user.value?.username ?? null,
    () => store.user.value?.role ?? null,
    () => store.sessionVersion.value,
    () => store.scopeInvalidatedVersion.value
  ],
  () => {
    resetAllDialogs();
  }
);

function handleOnline() {
  store.setOnlineStatus(true);
}

function handleOffline() {
  store.setOnlineStatus(false);
}

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
  }
  void store.restoreSession();
});

onBeforeUnmount(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('online', handleOnline);
    window.removeEventListener('offline', handleOffline);
  }
});

async function handleLoginSubmit(payload: {
  username: string;
  password: string;
  provider: LoginProvider;
}) {
  await store.signIn(payload.username, payload.password, payload.provider);
}

async function handleLayoutSwitch(target: LayoutMode) {
  await store.switchLayout(target);
}

function openApprovalReview(request: PendingApproval) {
  approvalErrorKey.value = null;
  activeApprovalId.value = request.requestId;
  activeApprovalSnapshot.value = request;
  if (isAdmin.value || request.groupId || request.suggestedGroupId) {
    void store.ensureGroupsLoaded();
  }
}

function closeApprovalDialog() {
  if (approvalSubmitting.value || approvalRoutingSubmitting.value) return;
  activeApprovalId.value = null;
  activeApprovalSnapshot.value = null;
  approvalErrorKey.value = null;
}

async function handleApprove(requestId: string) {
  approvalSubmitting.value = true;
  approvalErrorKey.value = null;
  const result = await store.approveRequest(requestId);
  approvalSubmitting.value = false;
  if (
    result.ok ||
    store.phase.value !== 'authenticated' ||
    result.errorKey === 'actionErrorForbidden' ||
    activeApprovalId.value !== requestId
  ) {
    activeApprovalId.value = null;
    activeApprovalSnapshot.value = null;
    approvalErrorKey.value = null;
  } else {
    approvalErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}

async function handleReject(requestId: string) {
  approvalSubmitting.value = true;
  approvalErrorKey.value = null;
  const result = await store.rejectRequest(requestId);
  approvalSubmitting.value = false;
  if (
    result.ok ||
    store.phase.value !== 'authenticated' ||
    result.errorKey === 'actionErrorForbidden' ||
    activeApprovalId.value !== requestId
  ) {
    activeApprovalId.value = null;
    activeApprovalSnapshot.value = null;
    approvalErrorKey.value = null;
  } else {
    approvalErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}

async function handleRouteApproval(payload: { requestId: string; groupId: string | null }) {
  approvalRoutingSubmitting.value = true;
  approvalErrorKey.value = null;
  const result = await store.routeApprovalGroup(payload.requestId, payload.groupId);
  approvalRoutingSubmitting.value = false;
  if (
    store.phase.value !== 'authenticated' ||
    result.errorKey === 'actionErrorForbidden' ||
    activeApprovalId.value !== payload.requestId
  ) {
    activeApprovalId.value = null;
    activeApprovalSnapshot.value = null;
    approvalErrorKey.value = null;
  } else if (result.ok) {
    const updated = store.pendingList.value.find((p) => p.requestId === payload.requestId);
    if (updated) {
      activeApprovalSnapshot.value = updated;
    }
  } else {
    approvalErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}

function openRevokeDialog(device: ManagedDevice) {
  revokeErrorKey.value = null;
  revokeTarget.value = device;
}

function closeRevokeDialog() {
  if (revokeSubmitting.value) return;
  revokeTarget.value = null;
  revokeErrorKey.value = null;
}

async function handleRevokeConfirm(deviceId: string) {
  revokeSubmitting.value = true;
  revokeErrorKey.value = null;
  const result = await store.revokeDevice(deviceId);
  revokeSubmitting.value = false;
  if (
    result.ok ||
    store.phase.value !== 'authenticated' ||
    result.errorKey === 'actionErrorForbidden' ||
    revokeTarget.value?.deviceId !== deviceId
  ) {
    revokeTarget.value = null;
    revokeErrorKey.value = null;
  } else {
    revokeErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}

function openCreateGroupDialog() {
  groupFormErrorKey.value = null;
  editingGroup.value = null;
  groupFormOpen.value = true;
}

function openEditGroupDialog(group: DeviceGroup) {
  groupFormErrorKey.value = null;
  editingGroup.value = group;
  groupFormOpen.value = true;
}

function closeGroupFormDialog() {
  if (groupFormSubmitting.value) return;
  groupFormOpen.value = false;
  editingGroup.value = null;
  groupFormErrorKey.value = null;
}

async function handleGroupFormSubmit(payload: DeviceGroupInput) {
  groupFormSubmitting.value = true;
  groupFormErrorKey.value = null;
  const result = editingGroup.value
    ? await store.updateDeviceGroup(editingGroup.value.id, payload)
    : await store.createDeviceGroup(payload);
  groupFormSubmitting.value = false;
  if (
    result.ok ||
    store.phase.value !== 'authenticated' ||
    result.errorKey === 'actionErrorForbidden' ||
    !groupFormOpen.value
  ) {
    groupFormOpen.value = false;
    editingGroup.value = null;
    groupFormErrorKey.value = null;
  } else {
    groupFormErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}

function openDeleteGroupDialog(group: DeviceGroup) {
  deleteGroupErrorKey.value = null;
  deleteGroupTarget.value = group;
}

function closeDeleteGroupDialog() {
  if (deleteGroupSubmitting.value) return;
  deleteGroupTarget.value = null;
  deleteGroupErrorKey.value = null;
}

async function handleDeleteGroupConfirm(groupId: string) {
  deleteGroupSubmitting.value = true;
  deleteGroupErrorKey.value = null;
  const result = await store.deleteDeviceGroup(groupId);
  deleteGroupSubmitting.value = false;
  if (
    result.ok ||
    store.phase.value !== 'authenticated' ||
    result.errorKey === 'actionErrorForbidden' ||
    deleteGroupTarget.value?.id !== groupId
  ) {
    deleteGroupTarget.value = null;
    deleteGroupErrorKey.value = null;
  } else {
    deleteGroupErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}

function openCreateMcpDialog() {
  createMcpErrorKey.value = null;
  createMcpOpen.value = true;
}

function closeCreateMcpDialog() {
  if (createMcpSubmitting.value) return;
  createMcpOpen.value = false;
  createMcpErrorKey.value = null;
}

async function handleCreateMcpSubmit(payload: CreateMcpTokenRequest) {
  createMcpSubmitting.value = true;
  createMcpErrorKey.value = null;
  const result = await store.createMcpToken(payload);
  createMcpSubmitting.value = false;
  if (
    result.ok ||
    store.phase.value !== 'authenticated' ||
    result.errorKey === 'actionErrorForbidden' ||
    !createMcpOpen.value
  ) {
    createMcpOpen.value = false;
    createMcpErrorKey.value = null;
  } else {
    createMcpErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}

function openRevokeMcpDialog(payload: { token: McpTokenDto; isAdminAction: boolean }) {
  revokeMcpErrorKey.value = null;
  revokeMcpTarget.value = payload.token;
  revokeMcpIsAdmin.value = payload.isAdminAction;
}

function closeRevokeMcpDialog() {
  if (revokeMcpSubmitting.value) return;
  revokeMcpTarget.value = null;
  revokeMcpIsAdmin.value = false;
  revokeMcpErrorKey.value = null;
}

async function handleRevokeMcpConfirm(payload: { tokenId: string; isAdminAction: boolean }) {
  revokeMcpSubmitting.value = true;
  revokeMcpErrorKey.value = null;
  const result = payload.isAdminAction
    ? await store.revokeAdminMcpToken(payload.tokenId)
    : await store.revokeMcpToken(payload.tokenId);
  revokeMcpSubmitting.value = false;
  if (
    result.ok ||
    store.phase.value !== 'authenticated' ||
    result.errorKey === 'actionErrorForbidden' ||
    revokeMcpTarget.value?.id !== payload.tokenId
  ) {
    revokeMcpTarget.value = null;
    revokeMcpIsAdmin.value = false;
    revokeMcpErrorKey.value = null;
  } else {
    revokeMcpErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}

function openSaveSnapshotDialog() {
  saveSnapshotErrorKey.value = null;
  saveSnapshotOpen.value = true;
}

function closeSaveSnapshotDialog() {
  if (saveSnapshotSubmitting.value) return;
  saveSnapshotOpen.value = false;
  saveSnapshotErrorKey.value = null;
}

async function handleSaveSnapshotConfirm(payload: { sessionId: string; generation: number }) {
  saveSnapshotSubmitting.value = true;
  saveSnapshotErrorKey.value = null;
  const result = await store.saveSessionHistorySnapshot(payload.sessionId, payload.generation);
  saveSnapshotSubmitting.value = false;
  if (result.ok || store.phase.value !== 'authenticated' || !saveSnapshotOpen.value) {
    saveSnapshotOpen.value = false;
    saveSnapshotErrorKey.value = null;
  } else {
    saveSnapshotErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}

function openCleanupHistoryDialog() {
  cleanupHistoryErrorKey.value = null;
  cleanupHistoryOpen.value = true;
}

function closeCleanupHistoryDialog() {
  if (cleanupHistorySubmitting.value) return;
  cleanupHistoryOpen.value = false;
  cleanupHistoryErrorKey.value = null;
}

async function handleCleanupHistoryConfirm() {
  cleanupHistorySubmitting.value = true;
  cleanupHistoryErrorKey.value = null;
  const result = await store.runAdminHistoryCleanup();
  cleanupHistorySubmitting.value = false;
  if (
    result.ok ||
    store.phase.value !== 'authenticated' ||
    result.errorKey === 'actionErrorForbidden' ||
    !cleanupHistoryOpen.value
  ) {
    cleanupHistoryOpen.value = false;
    cleanupHistoryErrorKey.value = null;
  } else {
    cleanupHistoryErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}

function openResetSystemSettingsDialog() {
  if (!isAdmin.value || !store.adminSystemSettings.value?.canEditLdap) return;
  resetSystemSettingsErrorKey.value = null;
  resetSystemSettingsOpen.value = true;
}

function closeResetSystemSettingsDialog() {
  if (resetSystemSettingsSubmitting.value) return;
  resetSystemSettingsOpen.value = false;
  resetSystemSettingsErrorKey.value = null;
}

async function handleResetSystemSettingsConfirm() {
  const current = store.adminSystemSettings.value;
  if (!current || !current.canEditLdap) {
    resetSystemSettingsOpen.value = false;
    resetSystemSettingsErrorKey.value = null;
    return;
  }
  resetSystemSettingsSubmitting.value = true;
  resetSystemSettingsErrorKey.value = null;
  const result = await store.saveAdminSystemSettings({
    revision: current.revision,
    reset: true
  });
  resetSystemSettingsSubmitting.value = false;
  if (
    result.ok ||
    store.phase.value !== 'authenticated' ||
    result.errorKey === 'adminSettingsErrorForbidden' ||
    result.errorKey === 'adminSettingsErrorConflict' ||
    !resetSystemSettingsOpen.value
  ) {
    resetSystemSettingsOpen.value = false;
    resetSystemSettingsErrorKey.value = null;
  } else {
    resetSystemSettingsErrorKey.value = result.errorKey ?? 'actionErrorServer';
  }
}
</script>

<template>
  <ElConfigProvider :locale="elementLocale">
    <!-- Booting session check -->
    <main v-if="store.phase.value === 'booting'" class="boot-screen" data-testid="booting-view">
      <div class="box boot-card">
        <BrandMark :i18n="i18n" :subtitle="i18n.t('brandSubtitle')" />
        <p class="sub">{{ i18n.t('bootChecking') }}</p>
      </div>
    </main>

    <!-- Boot network/server error -->
    <main v-else-if="store.phase.value === 'boot_error'" class="boot-screen" data-testid="boot-error">
      <div class="box boot-card">
        <BrandMark :i18n="i18n" :subtitle="i18n.t('brandSubtitle')" />
        <h2>{{ i18n.t('bootErrorTitle') }}</h2>
        <p class="sub">
          {{ store.bootErrorKey.value ? i18n.t(store.bootErrorKey.value) : i18n.t('bootErrorDesc') }}
        </p>
        <ElButton type="primary" data-testid="boot-retry-btn" @click="store.restoreSession()">
          {{ i18n.t('retry') }}
        </ElButton>
      </div>
    </main>

    <!-- Login view -->
    <LoginView
      v-else-if="store.phase.value === 'unauthenticated'"
      :i18n="i18n"
      :is-dark="theme.isDark.value"
      :loading="store.loginPending.value"
      :error-key="store.loginErrorKey.value"
      @submit="handleLoginSubmit"
      @toggle-locale="i18n.toggleLocale()"
      @toggle-theme="theme.toggleTheme()"
    />

    <!-- Authenticated workspace: Layout A (table) or Layout B (board) -->
    <template v-else>
      <TableWorkspace
        v-if="store.layout.value === 'table'"
        :store="store"
        :i18n="i18n"
        :is-dark="theme.isDark.value"
        @switch-layout="handleLayoutSwitch"
        @review="openApprovalReview"
        @revoke-device="openRevokeDialog"
        @create-group="openCreateGroupDialog"
        @edit-group="openEditGroupDialog"
        @delete-group="openDeleteGroupDialog"
        @create-mcp-token="openCreateMcpDialog"
        @revoke-mcp-token="openRevokeMcpDialog"
        @save-snapshot="openSaveSnapshotDialog"
        @cleanup-history="openCleanupHistoryDialog"
        @reset-system-settings="openResetSystemSettingsDialog"
        @toggle-locale="i18n.toggleLocale()"
        @toggle-theme="theme.toggleTheme()"
      />
      <BoardWorkspace
        v-else
        :store="store"
        :i18n="i18n"
        :is-dark="theme.isDark.value"
        @switch-layout="handleLayoutSwitch"
        @review="openApprovalReview"
        @revoke-device="openRevokeDialog"
        @create-group="openCreateGroupDialog"
        @edit-group="openEditGroupDialog"
        @delete-group="openDeleteGroupDialog"
        @create-mcp-token="openCreateMcpDialog"
        @revoke-mcp-token="openRevokeMcpDialog"
        @save-snapshot="openSaveSnapshotDialog"
        @cleanup-history="openCleanupHistoryDialog"
        @reset-system-settings="openResetSystemSettingsDialog"
        @toggle-locale="i18n.toggleLocale()"
        @toggle-theme="theme.toggleTheme()"
      />

      <ApprovalDialog
        :request="activeApproval"
        :i18n="i18n"
        :submitting="approvalSubmitting"
        :routing-submitting="approvalRoutingSubmitting"
        :error-key="approvalErrorKey"
        :is-admin="isAdmin"
        :groups="store.deviceGroups.value"
        :resolve-group-name="store.resolveGroupName"
        @close="closeApprovalDialog"
        @approve="handleApprove"
        @reject="handleReject"
        @route="handleRouteApproval"
      />

      <RevokeDeviceDialog
        :device="revokeTarget"
        :i18n="i18n"
        :submitting="revokeSubmitting"
        :error-key="revokeErrorKey"
        @close="closeRevokeDialog"
        @confirm="handleRevokeConfirm"
      />

      <GroupFormDialog
        :open="groupFormOpen"
        :editing-group="editingGroup"
        :i18n="i18n"
        :submitting="groupFormSubmitting"
        :error-key="groupFormErrorKey"
        @close="closeGroupFormDialog"
        @submit="handleGroupFormSubmit"
      />

      <DeleteGroupDialog
        :group="deleteGroupTarget"
        :i18n="i18n"
        :submitting="deleteGroupSubmitting"
        :error-key="deleteGroupErrorKey"
        @close="closeDeleteGroupDialog"
        @confirm="handleDeleteGroupConfirm"
      />

      <CreateMcpTokenDialog
        :open="createMcpOpen"
        :role="store.user.value?.role ?? 'viewer'"
        :allow-history="store.mcpPersonal.value?.allowHistory ?? false"
        :i18n="i18n"
        :submitting="createMcpSubmitting"
        :error-key="createMcpErrorKey"
        @close="closeCreateMcpDialog"
        @submit="handleCreateMcpSubmit"
      />

      <RevokeMcpTokenDialog
        :token="revokeMcpTarget"
        :is-admin-action="revokeMcpIsAdmin"
        :i18n="i18n"
        :submitting="revokeMcpSubmitting"
        :error-key="revokeMcpErrorKey"
        @close="closeRevokeMcpDialog"
        @confirm="handleRevokeMcpConfirm"
      />

      <SaveSnapshotDialog
        :diagnostics="store.diagnostics.value"
        :open="saveSnapshotOpen"
        :i18n="i18n"
        :submitting="saveSnapshotSubmitting"
        :error-key="saveSnapshotErrorKey"
        @close="closeSaveSnapshotDialog"
        @confirm="handleSaveSnapshotConfirm"
      />

      <CleanupHistoryDialog
        :open="cleanupHistoryOpen"
        :i18n="i18n"
        :submitting="cleanupHistorySubmitting"
        :error-key="cleanupHistoryErrorKey"
        @close="closeCleanupHistoryDialog"
        @confirm="handleCleanupHistoryConfirm"
      />

      <ResetSystemSettingsDialog
        :open="resetSystemSettingsOpen"
        :i18n="i18n"
        :submitting="resetSystemSettingsSubmitting"
        :error-key="resetSystemSettingsErrorKey"
        @close="closeResetSystemSettingsDialog"
        @confirm="handleResetSystemSettingsConfirm"
      />
    </template>
  </ElConfigProvider>
</template>
