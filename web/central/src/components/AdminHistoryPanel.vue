<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert } from 'element-plus';
import IconSvg from './IconSvg.vue';
import type { I18nInstance } from '../i18n/messages';
import type { CentralStore } from '../state/useCentralStore';
import type { HistoryRetentionMode, HistoryUserGrantDto } from '../types/api';
import { formatBytes, formatLocalTime } from '../utils/format';

const props = defineProps<{
  store: CentralStore;
  i18n: I18nInstance;
}>();

const emit = defineEmits<{
  (e: 'cleanup'): void;
}>();

const modeDraft = ref<HistoryRetentionMode>('off');
const overviewDaysDraft = ref('90');
const detailsDaysDraft = ref('30');
const auditDaysDraft = ref('180');
const mcpDaysDraft = ref('90');
const cleanupHourDraft = ref('19');
const validationError = ref(false);

const overview = computed(() => props.store.adminHistory.value);

watch(
  () => overview.value?.settings,
  (s) => {
    if (!s) return;
    modeDraft.value = s.mode;
    overviewDaysDraft.value = String(s.overviewDays);
    detailsDaysDraft.value = String(s.detailsDays);
    auditDaysDraft.value = String(s.auditDays);
    mcpDaysDraft.value = String(s.mcpDays);
    cleanupHourDraft.value = String(s.cleanupHourUtc);
    validationError.value = false;
  },
  { immediate: true, deep: true }
);

function parseIntInRange(raw: string | number, min: number, max: number): number | null {
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  const num = Number(trimmed);
  if (!Number.isInteger(num) || num < min || num > max) return null;
  return num;
}

const parsedSettings = computed(() => {
  const overviewDays = parseIntInRange(overviewDaysDraft.value, 1, 3650);
  const detailsDays = parseIntInRange(detailsDaysDraft.value, 1, 3650);
  const auditDays = parseIntInRange(auditDaysDraft.value, 1, 3650);
  const mcpDays = parseIntInRange(mcpDaysDraft.value, 1, 3650);
  const cleanupHourUtc = parseIntInRange(cleanupHourDraft.value, 0, 23);
  if (
    overviewDays === null ||
    detailsDays === null ||
    auditDays === null ||
    mcpDays === null ||
    cleanupHourUtc === null ||
    detailsDays > overviewDays
  ) {
    return null;
  }
  return {
    mode: modeDraft.value,
    overviewDays,
    detailsDays,
    auditDays,
    mcpDays,
    cleanupHourUtc
  };
});

const isSettingsValid = computed(() => parsedSettings.value !== null);
const isSettingsBusy = computed(() =>
  Boolean(props.store.inFlightActions.value['admin-history:settings'])
);
const isCleanupBusy = computed(() =>
  Boolean(props.store.inFlightActions.value['admin-history:cleanup'])
);

async function handleSaveSettings() {
  if (!parsedSettings.value || isSettingsBusy.value) {
    validationError.value = !isSettingsValid.value;
    return;
  }
  validationError.value = false;
  await props.store.updateAdminHistorySettings(parsedSettings.value);
}

function isUserBusy(userId: string): boolean {
  return Boolean(props.store.inFlightActions.value[`admin-history:user:${userId}`]);
}

async function toggleUserCanView(userRow: HistoryUserGrantDto, event: Event) {
  const input = event.target as HTMLInputElement;
  const nextChecked = input.checked;
  const result = await props.store.updateAdminHistoryUser(userRow.userId, {
    canView: nextChecked,
    canSave: userRow.canSave
  });
  if (!result.ok) {
    const current = props.store.adminHistory.value?.users.find((u) => u.userId === userRow.userId);
    input.checked = current ? current.canView : userRow.canView;
  }
}

async function toggleUserCanSave(userRow: HistoryUserGrantDto, event: Event) {
  const input = event.target as HTMLInputElement;
  const nextChecked = input.checked;
  const result = await props.store.updateAdminHistoryUser(userRow.userId, {
    canView: userRow.canView,
    canSave: nextChecked
  });
  if (!result.ok) {
    const current = props.store.adminHistory.value?.users.find((u) => u.userId === userRow.userId);
    input.checked = current ? current.canSave : userRow.canSave;
  }
}
</script>

<template>
  <section class="stack" data-testid="admin-history-view">
    <ElAlert
      v-if="store.adminHistoryErrorKey.value"
      type="error"
      :title="i18n.t(store.adminHistoryErrorKey.value)"
      show-icon
      :closable="false"
      role="alert"
      data-testid="admin-history-error"
    >
      <template #default>
        <button
          type="button"
          class="ds-btn sm"
          style="margin-top: 8px"
          @click="store.refreshAdminHistory()"
        >
          {{ i18n.t('retry') }}
        </button>
      </template>
    </ElAlert>

    <div
      v-if="store.adminHistoryLoading.value && !store.adminHistoryLoaded.value"
      class="box empty-state"
    >
      <span>{{ i18n.t('loadingData') }}</span>
    </div>

    <template v-else-if="overview">
      <!-- Storage & Usage Summary -->
      <section class="box pad stack" style="gap: 14px" data-testid="admin-history-usage">
        <div class="between wrap">
          <div>
            <h2>{{ i18n.t('adminHistoryUsageHeading') }}</h2>
            <small>{{ i18n.t('adminHistorySub') }}</small>
          </div>
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.adminHistoryLoading.value"
            data-testid="admin-history-refresh-btn"
            @click="store.refreshAdminHistory()"
          >
            <IconSvg name="refresh" :size="14" />
            <span>{{ store.adminHistoryLoading.value ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
          </button>
        </div>

        <div class="facts">
          <div class="fact">
            <small>{{ i18n.t('adminHistorySnapshotCount') }}</small>
            <strong class="mono">{{ overview.usage.snapshotCount }}</strong>
          </div>
          <div class="fact">
            <small>{{ i18n.t('adminHistorySnapshotBytes') }}</small>
            <strong class="mono">{{ formatBytes(overview.usage.snapshotBytes) }}</strong>
          </div>
          <div class="fact">
            <small>{{ i18n.t('adminHistoryAuditCount') }}</small>
            <strong class="mono">{{ overview.usage.auditCount }}</strong>
          </div>
          <div class="fact">
            <small>{{ i18n.t('adminHistoryLastCleanup') }}</small>
            <strong class="mono">
              {{
                overview.usage.lastCleanupAtUtc
                  ? formatLocalTime(overview.usage.lastCleanupAtUtc, i18n.locale.value)
                  : i18n.t('adminHistoryNeverCleaned')
              }}
            </strong>
          </div>
        </div>
      </section>

      <!-- Retention Settings -->
      <section class="box pad stack" style="gap: 14px">
        <div>
          <h2>{{ i18n.t('adminHistorySettingsHeading') }}</h2>
          <small>{{ i18n.t('adminHistoryModeNote') }}</small>
        </div>

        <ElAlert
          v-if="validationError || !isSettingsValid"
          type="warning"
          :title="i18n.t('adminHistoryValidationError')"
          show-icon
          :closable="false"
        />

        <div class="admin-history-settings-grid">
          <label class="label">
            <span>{{ i18n.t('adminHistoryModeLabel') }}</span>
            <select
              v-model="modeDraft"
              class="ds-select"
              :disabled="isSettingsBusy"
              data-testid="admin-history-mode-select"
            >
              <option value="off">{{ i18n.t('adminHistoryModeOff') }}</option>
              <option value="latest">{{ i18n.t('adminHistoryModeLatest') }}</option>
              <option value="timeline">{{ i18n.t('adminHistoryModeTimeline') }}</option>
            </select>
          </label>

          <label class="label">
            <span>{{ i18n.t('adminHistoryOverviewDaysLabel') }}</span>
            <input
              v-model="overviewDaysDraft"
              class="field-input"
              type="number"
              min="1"
              max="3650"
              step="1"
              :disabled="isSettingsBusy"
              data-testid="admin-history-overview-days"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminHistoryDetailsDaysLabel') }}</span>
            <input
              v-model="detailsDaysDraft"
              class="field-input"
              type="number"
              min="1"
              max="3650"
              step="1"
              :disabled="isSettingsBusy"
              data-testid="admin-history-details-days"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminHistoryAuditDaysLabel') }}</span>
            <input
              v-model="auditDaysDraft"
              class="field-input"
              type="number"
              min="1"
              max="3650"
              step="1"
              :disabled="isSettingsBusy"
              data-testid="admin-history-audit-days"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminHistoryMcpDaysLabel') }}</span>
            <input
              v-model="mcpDaysDraft"
              class="field-input"
              type="number"
              min="1"
              max="3650"
              step="1"
              :disabled="isSettingsBusy"
              data-testid="admin-history-mcp-days"
            />
          </label>

          <label class="label">
            <span>{{ i18n.t('adminHistoryCleanupHourLabel') }}</span>
            <input
              v-model="cleanupHourDraft"
              class="field-input"
              type="number"
              min="0"
              max="23"
              step="1"
              :disabled="isSettingsBusy"
              data-testid="admin-history-cleanup-hour"
            />
          </label>
        </div>

        <div class="admin-history-help" data-testid="admin-history-retention-help">
          <p>{{ i18n.t('adminHistoryModeHelp') }}</p>
          <p>{{ i18n.t('adminHistoryRangeHelp') }}</p>
        </div>

        <div>
          <button
            type="button"
            class="ds-btn primary sm"
            :disabled="isSettingsBusy || !isSettingsValid"
            data-testid="admin-history-save-settings-btn"
            @click="handleSaveSettings"
          >
            {{ i18n.t('adminHistorySaveSettingsBtn') }}
          </button>
        </div>
      </section>

      <!-- Per-user Web History Grants -->
      <section class="box" data-testid="admin-history-users-table">
        <div class="head">
          <div>
            <h2>{{ i18n.t('adminHistoryUsersHeading') }}</h2>
            <small>{{ i18n.t('adminHistoryUsersNote') }}</small>
          </div>
          <span class="chip info">{{ overview.users.length }}</span>
        </div>

        <div v-if="overview.users.length > 0" class="table-scroll no-mobile-scroll">
          <table class="ds-table responsive-cards">
            <thead>
              <tr>
                <th>{{ i18n.t('mcpColUser') }}</th>
                <th>{{ i18n.t('adminMcpColProvider') }}</th>
                <th>{{ i18n.t('adminHistoryColCanView') }}</th>
                <th>{{ i18n.t('adminHistoryColCanSave') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="u in overview.users"
                :key="u.userId"
                :data-testid="`admin-history-user-row-${u.userId}`"
              >
                <td class="cell-primary">
                  <strong>{{ u.username }}</strong>
                  <small class="mono">{{ u.userId }}</small>
                </td>
                <td class="mono" :data-label="i18n.t('adminMcpColProvider')">{{ u.provider }}</td>
                <td :data-label="i18n.t('adminHistoryColCanView')">
                  <input
                    type="checkbox"
                    :checked="u.canView"
                    :disabled="isUserBusy(u.userId)"
                    :aria-label="`${i18n.t('adminHistoryColCanView')} ${u.username}`"
                    :data-testid="`admin-history-user-view-${u.userId}`"
                    @change="toggleUserCanView(u, $event)"
                  />
                </td>
                <td :data-label="i18n.t('adminHistoryColCanSave')">
                  <input
                    type="checkbox"
                    :checked="u.canSave"
                    :disabled="isUserBusy(u.userId)"
                    :aria-label="`${i18n.t('adminHistoryColCanSave')} ${u.username}`"
                    :data-testid="`admin-history-user-save-${u.userId}`"
                    @change="toggleUserCanSave(u, $event)"
                  />
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty-state">
          <span>{{ i18n.t('adminHistoryNoUsers') }}</span>
        </div>
      </section>

      <!-- Manual Retention Cleanup -->
      <section class="box pad stack" style="gap: 12px">
        <div class="between wrap">
          <div>
            <h2>{{ i18n.t('adminHistoryCleanupHeading') }}</h2>
            <small>{{ i18n.t('adminHistoryCleanupSub') }}</small>
          </div>
          <button
            type="button"
            class="ds-btn danger sm"
            :disabled="isCleanupBusy"
            data-testid="admin-history-cleanup-btn"
            @click="emit('cleanup')"
          >
            {{ i18n.t('adminHistoryCleanupBtn') }}
          </button>
        </div>

        <div
          v-if="store.lastHistoryCleanupResult.value"
          class="route-box facts"
          data-testid="admin-history-cleanup-result"
        >
          <div class="fact">
            <small>{{ i18n.t('adminHistoryCleanupSnapshotsDeleted') }}</small>
            <strong class="mono">{{ store.lastHistoryCleanupResult.value.snapshotsDeleted }}</strong>
          </div>
          <div class="fact">
            <small>{{ i18n.t('adminHistoryCleanupDetailsCleared') }}</small>
            <strong class="mono">{{ store.lastHistoryCleanupResult.value.detailsCleared }}</strong>
          </div>
          <div class="fact">
            <small>{{ i18n.t('adminHistoryCleanupAuditsDeleted') }}</small>
            <strong class="mono">{{ store.lastHistoryCleanupResult.value.auditsDeleted }}</strong>
          </div>
          <div class="fact">
            <small>{{ i18n.t('adminHistoryCleanupWorkDeleted') }}</small>
            <strong class="mono">{{ store.lastHistoryCleanupResult.value.workDeleted }}</strong>
          </div>
        </div>
      </section>
    </template>
  </section>
</template>
