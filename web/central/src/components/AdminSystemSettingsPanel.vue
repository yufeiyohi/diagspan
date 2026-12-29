<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue';
import { ElAlert } from 'element-plus';
import IconSvg from './IconSvg.vue';
import type { I18nInstance } from '../i18n/messages';
import type { CentralStore } from '../state/useCentralStore';
import type {
  AdminSystemSettingsResponse,
  SystemDeviceSettingsDto,
  SystemLdapSettingsUpdateInput,
  SystemRuntimeSettingsDto,
  UpdateAdminSystemSettingsRequest
} from '../types/api';
import { parseMultilineEntries } from '../utils/format';

const props = defineProps<{
  store: CentralStore;
  i18n: I18nInstance;
}>();

const emit = defineEmits<{
  (e: 'reset-system-settings'): void;
}>();

// Runtime drafts
const sessionTimeoutDraft = ref('60');
const loginPermitLimitDraft = ref('10');
const loginWindowDraft = ref('60');
const actionTimeoutDraft = ref('15');
const actionCooldownDraft = ref('1000');

// Device drafts
const deviceEnabledDraft = ref(false);
const approvalTimeoutDraft = ref('60');
const sessionLifetimeDraft = ref('480');
const disconnectGraceDraft = ref('30');

// LDAP drafts (bindPasswordDraft is strictly write-only in component memory, never persisted or logged)
const ldapEnabledDraft = ref(false);
const ldapServerUrlDraft = ref('');
const ldapSearchBaseDnDraft = ref('');
const ldapBindDnDraft = ref('');
const ldapUpnDomainDraft = ref('');
const ldapUserFilterDraft = ref('');
const ldapTimeoutDraft = ref('10');
const ldapAdminGroupsDraft = ref('');
const ldapLeadGroupsDraft = ref('');
const ldapEngineerGroupsDraft = ref('');
const ldapViewerGroupsDraft = ref('');
const ldapBindPasswordDraft = ref('');
const ldapClearBindPasswordDraft = ref(false);

const settings = computed(() => props.store.adminSystemSettings.value);
const canEditLdap = computed(() => Boolean(settings.value?.canEditLdap));
const isSaving = computed(() => props.store.adminSystemSettingsSaving.value);
const isLoading = computed(() => props.store.adminSystemSettingsLoading.value);
const isDisabled = computed(() => isSaving.value || isLoading.value);

function syncDraftsFromServer(data: AdminSystemSettingsResponse | null) {
  ldapBindPasswordDraft.value = '';
  ldapClearBindPasswordDraft.value = false;
  if (!data) {
    return;
  }
  sessionTimeoutDraft.value = String(data.runtime.sessionTimeoutMinutes);
  loginPermitLimitDraft.value = String(data.runtime.loginPermitLimit);
  loginWindowDraft.value = String(data.runtime.loginWindowSeconds);
  actionTimeoutDraft.value = String(data.runtime.actionTimeoutSeconds);
  actionCooldownDraft.value = String(data.runtime.actionCooldownMs);

  deviceEnabledDraft.value = data.device.enabled;
  approvalTimeoutDraft.value = String(data.device.approvalTimeoutSeconds);
  sessionLifetimeDraft.value = String(data.device.sessionLifetimeMinutes);
  disconnectGraceDraft.value = String(data.device.disconnectGraceSeconds);

  ldapEnabledDraft.value = data.ldap.enabled;
  ldapServerUrlDraft.value = data.ldap.serverUrl;
  ldapSearchBaseDnDraft.value = data.ldap.searchBaseDn;
  ldapBindDnDraft.value = data.ldap.bindDn;
  ldapUpnDomainDraft.value = data.ldap.userPrincipalDomain;
  ldapUserFilterDraft.value = data.ldap.userFilterAttribute;
  ldapTimeoutDraft.value = String(data.ldap.timeoutSeconds);
  ldapAdminGroupsDraft.value = data.ldap.adminGroups.join('\n');
  ldapLeadGroupsDraft.value = data.ldap.leadGroups.join('\n');
  ldapEngineerGroupsDraft.value = data.ldap.engineerGroups.join('\n');
  ldapViewerGroupsDraft.value = data.ldap.viewerGroups.join('\n');
}

watch(
  [
    () => props.store.adminSystemSettingsRevisionVersion.value,
    () => props.store.sessionVersion.value,
    () => props.store.scopeInvalidatedVersion.value
  ],
  () => {
    syncDraftsFromServer(settings.value);
  },
  { immediate: true }
);

watch(ldapClearBindPasswordDraft, (checked) => {
  if (checked) {
    ldapBindPasswordDraft.value = '';
  }
});

watch(ldapBindPasswordDraft, (val) => {
  if (val.trim().length > 0 && ldapClearBindPasswordDraft.value) {
    ldapClearBindPasswordDraft.value = false;
  }
});

onBeforeUnmount(() => {
  ldapBindPasswordDraft.value = '';
  ldapClearBindPasswordDraft.value = false;
});

function parseIntInRange(raw: string | number, min: number, max: number): number | null {
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  const num = Number(trimmed);
  if (!Number.isInteger(num) || num < min || num > max) return null;
  return num;
}

function stringArraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

const parsedRuntime = computed<SystemRuntimeSettingsDto | null>(() => {
  const sessionTimeoutMinutes = parseIntInRange(sessionTimeoutDraft.value, 5, 1440);
  const loginPermitLimit = parseIntInRange(loginPermitLimitDraft.value, 1, 100);
  const loginWindowSeconds = parseIntInRange(loginWindowDraft.value, 1, 3600);
  const actionTimeoutSeconds = parseIntInRange(actionTimeoutDraft.value, 1, 60);
  const actionCooldownMs = parseIntInRange(actionCooldownDraft.value, 0, 60000);
  if (
    sessionTimeoutMinutes === null ||
    loginPermitLimit === null ||
    loginWindowSeconds === null ||
    actionTimeoutSeconds === null ||
    actionCooldownMs === null
  ) {
    return null;
  }
  return {
    sessionTimeoutMinutes,
    loginPermitLimit,
    loginWindowSeconds,
    actionTimeoutSeconds,
    actionCooldownMs
  };
});

const parsedDevice = computed<SystemDeviceSettingsDto | null>(() => {
  const approvalTimeoutSeconds = parseIntInRange(approvalTimeoutDraft.value, 5, 300);
  const sessionLifetimeMinutes = parseIntInRange(sessionLifetimeDraft.value, 5, 1440);
  const disconnectGraceSeconds = parseIntInRange(disconnectGraceDraft.value, 5, 300);
  if (
    approvalTimeoutSeconds === null ||
    sessionLifetimeMinutes === null ||
    disconnectGraceSeconds === null
  ) {
    return null;
  }
  return {
    enabled: deviceEnabledDraft.value,
    approvalTimeoutSeconds,
    sessionLifetimeMinutes,
    disconnectGraceSeconds
  };
});

const parsedLdapGroups = computed(() => ({
  adminGroups: parseMultilineEntries(ldapAdminGroupsDraft.value),
  leadGroups: parseMultilineEntries(ldapLeadGroupsDraft.value),
  engineerGroups: parseMultilineEntries(ldapEngineerGroupsDraft.value),
  viewerGroups: parseMultilineEntries(ldapViewerGroupsDraft.value)
}));

const parsedLdapTimeout = computed(() => parseIntInRange(ldapTimeoutDraft.value, 1, 60));

const runtimeDirty = computed(() => {
  const s = settings.value;
  if (!s) return false;
  const r = parsedRuntime.value;
  if (!r) return true;
  return (
    r.sessionTimeoutMinutes !== s.runtime.sessionTimeoutMinutes ||
    r.loginPermitLimit !== s.runtime.loginPermitLimit ||
    r.loginWindowSeconds !== s.runtime.loginWindowSeconds ||
    r.actionTimeoutSeconds !== s.runtime.actionTimeoutSeconds ||
    r.actionCooldownMs !== s.runtime.actionCooldownMs
  );
});

const deviceDirty = computed(() => {
  const s = settings.value;
  if (!s) return false;
  const d = parsedDevice.value;
  if (!d) return true;
  return (
    d.enabled !== s.device.enabled ||
    d.approvalTimeoutSeconds !== s.device.approvalTimeoutSeconds ||
    d.sessionLifetimeMinutes !== s.device.sessionLifetimeMinutes ||
    d.disconnectGraceSeconds !== s.device.disconnectGraceSeconds
  );
});

const ldapServerOrBindChanged = computed(() => {
  const s = settings.value;
  if (!s || !s.canEditLdap) return false;
  return (
    ldapServerUrlDraft.value.trim() !== s.ldap.serverUrl ||
    ldapBindDnDraft.value.trim() !== s.ldap.bindDn
  );
});

const ldapPasswordReplacementRequired = computed(() => {
  const s = settings.value;
  if (!s || !s.canEditLdap || !s.ldap.hasBindPassword) return false;
  if (!ldapServerOrBindChanged.value) return false;
  const hasReplacement = ldapBindPasswordDraft.value.trim().length > 0;
  return !hasReplacement && !ldapClearBindPasswordDraft.value;
});

const ldapDirty = computed(() => {
  const s = settings.value;
  if (!s || !s.canEditLdap) return false;
  if (parsedLdapTimeout.value === null) return true;
  const groups = parsedLdapGroups.value;
  const hasNewPassword = ldapBindPasswordDraft.value.trim().length > 0;
  const clearingPassword = ldapClearBindPasswordDraft.value && s.ldap.hasBindPassword;
  return (
    ldapEnabledDraft.value !== s.ldap.enabled ||
    ldapServerUrlDraft.value.trim() !== s.ldap.serverUrl ||
    ldapSearchBaseDnDraft.value.trim() !== s.ldap.searchBaseDn ||
    ldapBindDnDraft.value.trim() !== s.ldap.bindDn ||
    ldapUpnDomainDraft.value.trim() !== s.ldap.userPrincipalDomain ||
    ldapUserFilterDraft.value.trim() !== s.ldap.userFilterAttribute ||
    parsedLdapTimeout.value !== s.ldap.timeoutSeconds ||
    !stringArraysEqual(groups.adminGroups, s.ldap.adminGroups) ||
    !stringArraysEqual(groups.leadGroups, s.ldap.leadGroups) ||
    !stringArraysEqual(groups.engineerGroups, s.ldap.engineerGroups) ||
    !stringArraysEqual(groups.viewerGroups, s.ldap.viewerGroups) ||
    hasNewPassword ||
    clearingPassword
  );
});

const isDirty = computed(() => runtimeDirty.value || deviceDirty.value || ldapDirty.value);

const hasNumericValidationError = computed(() => {
  if (!settings.value) return false;
  if (parsedRuntime.value === null || parsedDevice.value === null) return true;
  if (canEditLdap.value && parsedLdapTimeout.value === null) return true;
  return false;
});

const isFormValid = computed(
  () => !hasNumericValidationError.value && !ldapPasswordReplacementRequired.value
);

function buildLdapUpdate(): SystemLdapSettingsUpdateInput {
  const groups = parsedLdapGroups.value;
  const input: SystemLdapSettingsUpdateInput = {
    enabled: ldapEnabledDraft.value,
    serverUrl: ldapServerUrlDraft.value.trim(),
    searchBaseDn: ldapSearchBaseDnDraft.value.trim(),
    bindDn: ldapBindDnDraft.value.trim(),
    userPrincipalDomain: ldapUpnDomainDraft.value.trim(),
    userFilterAttribute: ldapUserFilterDraft.value.trim(),
    timeoutSeconds: parsedLdapTimeout.value!,
    adminGroups: groups.adminGroups,
    leadGroups: groups.leadGroups,
    engineerGroups: groups.engineerGroups,
    viewerGroups: groups.viewerGroups
  };
  if (ldapClearBindPasswordDraft.value && settings.value?.ldap.hasBindPassword) {
    input.clearBindPassword = true;
  } else if (ldapBindPasswordDraft.value.trim().length > 0) {
    input.bindPassword = ldapBindPasswordDraft.value;
  }
  return input;
}

async function handleSave() {
  const s = settings.value;
  if (!s || !isDirty.value || !isFormValid.value || isDisabled.value) {
    return;
  }
  const payload: Extract<
    UpdateAdminSystemSettingsRequest,
    { runtime?: unknown; device?: unknown; ldap?: unknown }
  > = {
    revision: s.revision
  };
  if (runtimeDirty.value && parsedRuntime.value) {
    payload.runtime = parsedRuntime.value;
  }
  if (deviceDirty.value && parsedDevice.value) {
    payload.device = parsedDevice.value;
  }
  if (canEditLdap.value && ldapDirty.value && parsedLdapTimeout.value !== null) {
    payload.ldap = buildLdapUpdate();
  }
  await props.store.saveAdminSystemSettings(payload);
}

function handleDiscard() {
  if (isDisabled.value) return;
  syncDraftsFromServer(settings.value);
}

async function handleReloadLatest() {
  if (isSaving.value) return;
  await props.store.refreshAdminSystemSettings({ force: true });
}
</script>

<template>
  <section class="stack" data-testid="admin-settings-view">
    <!-- Conflict Banner (409) -->
    <ElAlert
      v-if="store.adminSystemSettingsConflict.value"
      type="warning"
      :title="i18n.t('adminSettingsErrorConflict')"
      show-icon
      :closable="false"
      role="alert"
      data-testid="admin-settings-conflict-banner"
    >
      <template #default>
        <button
          type="button"
          class="ds-btn sm"
          style="margin-top: 8px"
          :disabled="isLoading || isSaving"
          data-testid="admin-settings-reload-btn"
          @click="handleReloadLatest"
        >
          <IconSvg name="refresh" :size="14" />
          <span>{{ i18n.t('adminSettingsReloadBtn') }}</span>
        </button>
      </template>
    </ElAlert>

    <!-- Non-conflict Error Banner -->
    <ElAlert
      v-else-if="store.adminSystemSettingsErrorKey.value"
      type="error"
      :title="i18n.t(store.adminSystemSettingsErrorKey.value)"
      show-icon
      :closable="false"
      role="alert"
      data-testid="admin-settings-error"
    >
      <template #default>
        <button
          type="button"
          class="ds-btn sm"
          style="margin-top: 8px"
          :disabled="isLoading"
          @click="handleReloadLatest"
        >
          {{ i18n.t('retry') }}
        </button>
      </template>
    </ElAlert>

    <!-- Save / Reset Notice -->
    <ElAlert
      v-if="store.adminSystemSettingsNoticeKey.value"
      type="success"
      :title="i18n.t(store.adminSystemSettingsNoticeKey.value)"
      show-icon
      data-testid="admin-settings-notice"
      @close="store.dismissAdminSystemSettingsFeedback()"
    />

    <!-- Initial Loading State -->
    <div
      v-if="store.adminSystemSettingsLoading.value && !store.adminSystemSettingsLoaded.value"
      class="box empty-state"
    >
      <span>{{ i18n.t('loadingData') }}</span>
    </div>

    <template v-else-if="settings">
      <!-- Overview / Revision / Status Header -->
      <section class="box pad stack" style="gap: 12px">
        <div class="between wrap">
          <div>
            <h2>{{ i18n.t('adminSettingsHeading') }}</h2>
            <small>{{ i18n.t('adminSettingsSub') }}</small>
          </div>
          <div class="row wrap">
            <span class="chip mono" data-testid="admin-settings-revision">
              {{ i18n.t('adminSettingsRevisionLabel') }} #{{ settings.revision }}
            </span>
            <span
              class="chip"
              :class="settings.deviceRunning ? 'ok' : ''"
              data-testid="admin-settings-device-status"
            >
              <i class="dot" :class="settings.deviceRunning ? 'green' : ''" />
              {{
                settings.deviceRunning
                  ? i18n.t('adminSettingsDeviceStatusRunning')
                  : i18n.t('adminSettingsDeviceStatusStopped')
              }}
            </span>
            <span
              v-if="isDirty"
              class="chip warn"
              data-testid="admin-settings-dirty-badge"
            >
              {{ i18n.t('adminSettingsDirtyBadge') }}
            </span>
            <button
              type="button"
              class="ds-btn sm"
              :disabled="isDisabled"
              data-testid="admin-settings-refresh-btn"
              @click="handleReloadLatest"
            >
              <IconSvg name="refresh" :size="14" />
              <span>{{ isLoading ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
            </button>
          </div>
        </div>

        <ElAlert
          v-if="settings.deviceRestartRequired"
          type="warning"
          :title="i18n.t('adminSettingsRestartRequired')"
          show-icon
          :closable="false"
          data-testid="admin-settings-restart-required"
        />

        <div class="note">
          <IconSvg name="info" :size="16" style="flex: none; margin-top: 2px" />
          <span>{{ i18n.t('adminSettingsEffectNote') }}</span>
        </div>
      </section>

      <!-- Validation Errors -->
      <ElAlert
        v-if="hasNumericValidationError"
        type="warning"
        :title="i18n.t('adminSettingsValidationNumeric')"
        show-icon
        :closable="false"
        data-testid="admin-settings-validation-error"
      />

      <!-- Group 1: Runtime & Authentication -->
      <section class="box pad stack" style="gap: 14px" data-testid="admin-settings-runtime-section">
        <div>
          <h2>{{ i18n.t('adminSettingsRuntimeHeading') }}</h2>
          <small>{{ i18n.t('adminSettingsRuntimeSub') }}</small>
        </div>

        <div class="admin-settings-grid-3">
          <label class="label">
            <span>{{ i18n.t('adminSettingsSessionTimeoutLabel') }}</span>
            <input
              v-model="sessionTimeoutDraft"
              class="field-input"
              type="number"
              min="5"
              max="1440"
              step="1"
              :disabled="isDisabled"
              data-testid="admin-settings-runtime-session-timeout"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsLoginPermitLimitLabel') }}</span>
            <input
              v-model="loginPermitLimitDraft"
              class="field-input"
              type="number"
              min="1"
              max="100"
              step="1"
              :disabled="isDisabled"
              data-testid="admin-settings-runtime-login-limit"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsLoginWindowLabel') }}</span>
            <input
              v-model="loginWindowDraft"
              class="field-input"
              type="number"
              min="1"
              max="3600"
              step="1"
              :disabled="isDisabled"
              data-testid="admin-settings-runtime-login-window"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsActionTimeoutLabel') }}</span>
            <input
              v-model="actionTimeoutDraft"
              class="field-input"
              type="number"
              min="1"
              max="60"
              step="1"
              :disabled="isDisabled"
              data-testid="admin-settings-runtime-action-timeout"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsActionCooldownLabel') }}</span>
            <input
              v-model="actionCooldownDraft"
              class="field-input"
              type="number"
              min="0"
              max="60000"
              step="1"
              :disabled="isDisabled"
              data-testid="admin-settings-runtime-action-cooldown"
            />
          </label>
        </div>
      </section>

      <!-- Group 2: Device Endpoint (mTLS) -->
      <section class="box pad stack" style="gap: 14px" data-testid="admin-settings-device-section">
        <div>
          <h2>{{ i18n.t('adminSettingsDeviceHeading') }}</h2>
          <small>{{ i18n.t('adminSettingsDeviceSub') }}</small>
        </div>

        <label class="row" style="cursor: pointer">
          <input
            v-model="deviceEnabledDraft"
            type="checkbox"
            :disabled="isDisabled"
            data-testid="admin-settings-device-enabled"
          />
          <span>{{ i18n.t('adminSettingsDeviceEnabledLabel') }}</span>
        </label>

        <div class="note sand" data-testid="admin-settings-cert-prereq">
          <IconSvg name="shield" :size="16" style="flex: none; margin-top: 2px" />
          <span>{{ i18n.t('adminSettingsCertPrereq') }}</span>
        </div>

        <div class="admin-settings-grid-3">
          <label class="label">
            <span>{{ i18n.t('adminSettingsApprovalTimeoutLabel') }}</span>
            <input
              v-model="approvalTimeoutDraft"
              class="field-input"
              type="number"
              min="5"
              max="300"
              step="1"
              :disabled="isDisabled"
              data-testid="admin-settings-device-approval-timeout"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsSessionLifetimeLabel') }}</span>
            <input
              v-model="sessionLifetimeDraft"
              class="field-input"
              type="number"
              min="5"
              max="1440"
              step="1"
              :disabled="isDisabled"
              data-testid="admin-settings-device-session-lifetime"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsDisconnectGraceLabel') }}</span>
            <input
              v-model="disconnectGraceDraft"
              class="field-input"
              type="number"
              min="5"
              max="300"
              step="1"
              :disabled="isDisabled"
              data-testid="admin-settings-device-disconnect-grace"
            />
          </label>
        </div>
      </section>

      <!-- Group 3: Directory / LDAP -->
      <section class="box pad stack" style="gap: 14px" data-testid="admin-settings-ldap-section">
        <div class="between wrap">
          <div>
            <h2>{{ i18n.t('adminSettingsLdapHeading') }}</h2>
            <small>{{ i18n.t('adminSettingsLdapSub') }}</small>
          </div>
          <span
            class="chip"
            :class="settings.ldap.hasBindPassword ? 'ok' : ''"
            data-testid="admin-settings-ldap-password-status"
          >
            {{
              settings.ldap.hasBindPassword
                ? i18n.t('adminSettingsLdapPasswordConfigured')
                : i18n.t('adminSettingsLdapPasswordNotSet')
            }}
          </span>
        </div>

        <ElAlert
          v-if="!canEditLdap"
          type="info"
          :title="i18n.t('adminSettingsLdapReadOnlyNotice')"
          show-icon
          :closable="false"
          data-testid="admin-settings-ldap-readonly"
        />

        <label class="row" :style="{ cursor: canEditLdap ? 'pointer' : 'not-allowed' }">
          <input
            v-model="ldapEnabledDraft"
            type="checkbox"
            :disabled="!canEditLdap || isDisabled"
            data-testid="admin-settings-ldap-enabled"
          />
          <span>{{ i18n.t('adminSettingsLdapEnabledLabel') }}</span>
        </label>

        <div class="admin-settings-grid">
          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapServerUrlLabel') }}</span>
            <input
              v-model="ldapServerUrlDraft"
              class="field-input mono"
              type="text"
              autocomplete="off"
              :placeholder="i18n.t('adminSettingsLdapServerUrlPlaceholder')"
              :disabled="!canEditLdap || isDisabled"
              data-testid="admin-settings-ldap-server-url"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapSearchBaseLabel') }}</span>
            <input
              v-model="ldapSearchBaseDnDraft"
              class="field-input mono"
              type="text"
              autocomplete="off"
              :placeholder="i18n.t('adminSettingsLdapSearchBasePlaceholder')"
              :disabled="!canEditLdap || isDisabled"
              data-testid="admin-settings-ldap-search-base-dn"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapBindDnLabel') }}</span>
            <input
              v-model="ldapBindDnDraft"
              class="field-input mono"
              type="text"
              autocomplete="off"
              :placeholder="i18n.t('adminSettingsLdapBindDnPlaceholder')"
              :disabled="!canEditLdap || isDisabled"
              data-testid="admin-settings-ldap-bind-dn"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapUpnDomainLabel') }}</span>
            <input
              v-model="ldapUpnDomainDraft"
              class="field-input mono"
              type="text"
              autocomplete="off"
              :placeholder="i18n.t('adminSettingsLdapUpnDomainPlaceholder')"
              :disabled="!canEditLdap || isDisabled"
              data-testid="admin-settings-ldap-upn-domain"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapUserFilterLabel') }}</span>
            <input
              v-model="ldapUserFilterDraft"
              class="field-input mono"
              type="text"
              autocomplete="off"
              :placeholder="i18n.t('adminSettingsLdapUserFilterPlaceholder')"
              :disabled="!canEditLdap || isDisabled"
              data-testid="admin-settings-ldap-user-filter"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapTimeoutLabel') }}</span>
            <input
              v-model="ldapTimeoutDraft"
              class="field-input"
              type="number"
              min="1"
              max="60"
              step="1"
              :disabled="!canEditLdap || isDisabled"
              data-testid="admin-settings-ldap-timeout"
            />
          </label>
        </div>

        <!-- Write-only Bind Password -->
        <div class="route-box stack" style="gap: 10px">
          <strong style="font-size: 14px">{{ i18n.t('adminSettingsLdapPasswordHeading') }}</strong>

          <ElAlert
            v-if="ldapPasswordReplacementRequired"
            type="warning"
            :title="i18n.t('adminSettingsLdapPasswordChangeRequired')"
            show-icon
            :closable="false"
            data-testid="admin-settings-ldap-password-required-error"
          />

          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapPasswordLabel') }}</span>
            <input
              v-model="ldapBindPasswordDraft"
              class="field-input"
              type="password"
              autocomplete="new-password"
              :placeholder="i18n.t('adminSettingsLdapPasswordPlaceholder')"
              :disabled="!canEditLdap || isDisabled || ldapClearBindPasswordDraft"
              data-testid="admin-settings-ldap-bind-password"
            />
            <small>{{ i18n.t('adminSettingsLdapPasswordHint') }}</small>
          </label>

          <label
            class="row"
            :style="{
              cursor:
                canEditLdap && settings.ldap.hasBindPassword && !isDisabled
                  ? 'pointer'
                  : 'not-allowed'
            }"
          >
            <input
              v-model="ldapClearBindPasswordDraft"
              type="checkbox"
              :disabled="!canEditLdap || !settings.ldap.hasBindPassword || isDisabled"
              data-testid="admin-settings-ldap-clear-password"
            />
            <span>{{ i18n.t('adminSettingsLdapClearPasswordLabel') }}</span>
          </label>
        </div>

        <!-- Role Group DNs (one per line, commas preserved) -->
        <small>{{ i18n.t('adminSettingsLdapGroupsHint') }}</small>
        <div class="admin-settings-grid">
          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapAdminGroupsLabel') }}</span>
            <textarea
              v-model="ldapAdminGroupsDraft"
              class="field-input mono"
              rows="3"
              :disabled="!canEditLdap || isDisabled"
              data-testid="admin-settings-ldap-admin-groups"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapLeadGroupsLabel') }}</span>
            <textarea
              v-model="ldapLeadGroupsDraft"
              class="field-input mono"
              rows="3"
              :disabled="!canEditLdap || isDisabled"
              data-testid="admin-settings-ldap-lead-groups"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapEngineerGroupsLabel') }}</span>
            <textarea
              v-model="ldapEngineerGroupsDraft"
              class="field-input mono"
              rows="3"
              :disabled="!canEditLdap || isDisabled"
              data-testid="admin-settings-ldap-engineer-groups"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminSettingsLdapViewerGroupsLabel') }}</span>
            <textarea
              v-model="ldapViewerGroupsDraft"
              class="field-input mono"
              rows="3"
              :disabled="!canEditLdap || isDisabled"
              data-testid="admin-settings-ldap-viewer-groups"
            />
          </label>
        </div>
      </section>

      <!-- Save / Discard Action Bar -->
      <section class="box pad admin-settings-actions-bar">
        <div class="row wrap">
          <button
            type="button"
            class="ds-btn primary"
            :disabled="!isDirty || !isFormValid || isDisabled"
            data-testid="admin-settings-save-btn"
            @click="handleSave"
          >
            {{ isSaving ? i18n.t('adminSettingsSavingBtn') : i18n.t('adminSettingsSaveBtn') }}
          </button>

          <button
            type="button"
            class="ds-btn"
            :disabled="!isDirty || isDisabled"
            data-testid="admin-settings-discard-btn"
            @click="handleDiscard"
          >
            {{ i18n.t('adminSettingsDiscardBtn') }}
          </button>
        </div>

        <small class="mono">
          {{ i18n.t('adminSettingsRevisionLabel') }} #{{ settings.revision }}
        </small>
      </section>

      <!-- Full Reset (Local Emergency Admin ONLY) -->
      <section
        v-if="canEditLdap"
        class="box pad stack"
        style="gap: 12px"
        data-testid="admin-settings-reset-section"
      >
        <div class="between wrap">
          <div>
            <h2>{{ i18n.t('adminSettingsResetHeading') }}</h2>
            <small>{{ i18n.t('adminSettingsResetSub') }}</small>
          </div>
          <button
            type="button"
            class="ds-btn danger sm"
            :disabled="isDisabled"
            data-testid="admin-settings-reset-btn"
            @click="emit('reset-system-settings')"
          >
            {{ i18n.t('adminSettingsResetBtn') }}
          </button>
        </div>
      </section>

      <!-- Deployment-only Help -->
      <section class="box pad stack" style="gap: 8px" data-testid="admin-settings-deployment-help">
        <h2>{{ i18n.t('adminSettingsDeploymentHelpHeading') }}</h2>
        <div class="admin-history-help">
          <p>{{ i18n.t('adminSettingsDeploymentHelpDesc') }}</p>
          <ul class="admin-settings-deployment-list">
            <li>{{ i18n.t('adminSettingsDeploymentItemDb') }}</li>
            <li>{{ i18n.t('adminSettingsDeploymentItemPorts') }}</li>
            <li>{{ i18n.t('adminSettingsDeploymentItemCerts') }}</li>
            <li>{{ i18n.t('adminSettingsDeploymentItemEmergency') }}</li>
          </ul>
        </div>
      </section>
    </template>
  </section>
</template>
