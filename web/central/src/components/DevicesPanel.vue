<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert } from 'element-plus';
import IconSvg from './IconSvg.vue';
import type { I18nInstance } from '../i18n/messages';
import type { CentralStore } from '../state/useCentralStore';
import type { ManagedDevice } from '../types/api';
import {
  formatUtcIso,
  isAdminRole,
  resolveDeviceSessionId,
  truncateFingerprint
} from '../utils/format';

type StatusFilter = 'all' | 'online' | 'offline';

const props = defineProps<{
  store: CentralStore;
  i18n: I18nInstance;
}>();

const emit = defineEmits<{
  (e: 'revoke', device: ManagedDevice): void;
}>();

const PAGE_SIZE = 50;

const searchQuery = ref('');
const groupFilter = ref<string>('all');
const statusFilter = ref<StatusFilter>('all');
const currentPage = ref(0);
const groupDrafts = ref<Record<string, string>>({});

const isAdmin = computed(() =>
  props.store.user.value ? isAdminRole(props.store.user.value.role) : false
);

watch(
  () => props.store.devices.value,
  (list) => {
    const next: Record<string, string> = {};
    for (const d of list) {
      next[d.deviceId] = d.groupId ?? '';
    }
    groupDrafts.value = next;
  },
  { immediate: true }
);

const normalizedQuery = computed(() => searchQuery.value.trim().toLowerCase());

const filteredDevices = computed(() =>
  props.store.devices.value.filter((device) => {
    if (statusFilter.value === 'online' && !device.online) return false;
    if (statusFilter.value === 'offline' && device.online) return false;
    if (groupFilter.value === '__unassigned__' && device.groupId !== null) return false;
    if (
      groupFilter.value !== 'all' &&
      groupFilter.value !== '__unassigned__' &&
      device.groupId !== groupFilter.value
    ) {
      return false;
    }
    if (!normalizedQuery.value) return true;
    const groupName = props.store.resolveGroupName(device.groupId) ?? '';
    const suggestedName = props.store.resolveGroupName(device.suggestedGroupId) ?? '';
    return [
      device.computerName,
      device.lastIp,
      device.deviceId,
      device.clientVersion,
      groupName,
      suggestedName
    ]
      .join(' ')
      .toLowerCase()
      .includes(normalizedQuery.value);
  })
);

const hasFilters = computed(
  () =>
    normalizedQuery.value.length > 0 ||
    groupFilter.value !== 'all' ||
    statusFilter.value !== 'all'
);

const totalPages = computed(() =>
  Math.max(1, Math.ceil(filteredDevices.value.length / PAGE_SIZE))
);

const clampedPage = computed(() => Math.min(currentPage.value, totalPages.value - 1));

const pageStartIndex = computed(() => clampedPage.value * PAGE_SIZE);

const pagedDevices = computed(() =>
  filteredDevices.value.slice(pageStartIndex.value, pageStartIndex.value + PAGE_SIZE)
);

const pageStart = computed(() =>
  filteredDevices.value.length === 0 ? 0 : pageStartIndex.value + 1
);

const pageEnd = computed(() =>
  Math.min(filteredDevices.value.length, pageStartIndex.value + pagedDevices.value.length)
);

const hasPrevPage = computed(() => clampedPage.value > 0);
const hasNextPage = computed(() => clampedPage.value < totalPages.value - 1);

watch([searchQuery, groupFilter, statusFilter], () => {
  currentPage.value = 0;
});

watch(
  () => filteredDevices.value.length,
  (len) => {
    const maxPage = Math.max(0, Math.ceil(len / PAGE_SIZE) - 1);
    if (currentPage.value > maxPage) {
      currentPage.value = maxPage;
    }
  }
);

function goPrevPage() {
  if (hasPrevPage.value) {
    currentPage.value = clampedPage.value - 1;
  }
}

function goNextPage() {
  if (hasNextPage.value) {
    currentPage.value = clampedPage.value + 1;
  }
}

function clearFilters() {
  searchQuery.value = '';
  groupFilter.value = 'all';
  statusFilter.value = 'all';
  currentPage.value = 0;
}

function isDeviceBusy(deviceId: string): boolean {
  return Boolean(
    props.store.inFlightActions.value[`device-group:${deviceId}`] ||
      props.store.inFlightActions.value[`device-revoke:${deviceId}`]
  );
}

async function saveDeviceGroup(device: ManagedDevice) {
  const draft = groupDrafts.value[device.deviceId] ?? '';
  await props.store.assignDeviceGroup(device.deviceId, draft || null);
}

function getMatchedSessionId(device: ManagedDevice): string | null {
  return resolveDeviceSessionId(
    device,
    props.store.sessionsList.value,
    props.store.devices.value
  );
}

async function applySuggestion(device: ManagedDevice) {
  if (!device.suggestedGroupId) return;
  await props.store.assignDeviceGroup(device.deviceId, device.suggestedGroupId);
}
</script>

<template>
  <section class="stack" data-testid="devices-view">
    <ElAlert
      v-if="store.devicesErrorKey.value"
      type="error"
      :title="i18n.t(store.devicesErrorKey.value)"
      show-icon
      :closable="false"
      data-testid="devices-error"
    >
      <template #default>
        <button
          type="button"
          class="ds-btn sm"
          style="margin-top: 8px"
          @click="store.refreshDevices()"
        >
          {{ i18n.t('retry') }}
        </button>
      </template>
    </ElAlert>

    <div class="box">
      <div class="head">
        <div>
          <h2>{{ i18n.t('devicesHeading') }}</h2>
          <small>{{ i18n.t('devicesSub') }}</small>
        </div>
        <div class="row">
          <span class="chip info">{{ filteredDevices.length }}</span>
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.devicesLoading.value"
            data-testid="devices-refresh-btn"
            @click="store.refreshDevices()"
          >
            <IconSvg name="refresh" :size="14" />
            <span>{{ store.devicesLoading.value ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
          </button>
        </div>
      </div>

      <div class="filter-bar">
        <label class="search-box">
          <IconSvg name="search" :size="16" />
          <input
            v-model="searchQuery"
            type="search"
            autocomplete="off"
            :aria-label="i18n.t('devicesSearchPlaceholder')"
            :placeholder="i18n.t('devicesSearchPlaceholder')"
            data-testid="devices-search"
          />
        </label>

        <select
          v-model="groupFilter"
          class="ds-select"
          :aria-label="i18n.t('devicesGroupFilterAria')"
          data-testid="devices-group-filter"
        >
          <option value="all">{{ i18n.t('groupAll') }}</option>
          <option v-if="isAdmin" value="__unassigned__">
            {{ i18n.t('unassignedLabel') }}
          </option>
          <option v-for="grp in store.deviceGroups.value" :key="grp.id" :value="grp.id">
            {{ grp.name }}
          </option>
        </select>

        <select
          v-model="statusFilter"
          class="ds-select"
          :aria-label="i18n.t('devicesStatusFilterAria')"
          data-testid="devices-status-filter"
        >
          <option value="all">{{ i18n.t('statusAll') }}</option>
          <option value="online">{{ i18n.t('statusOnline') }}</option>
          <option value="offline">{{ i18n.t('statusOffline') }}</option>
        </select>

        <button
          v-if="hasFilters"
          type="button"
          class="ds-btn sm"
          data-testid="devices-clear-filters"
          @click="clearFilters"
        >
          {{ i18n.t('clearFilters') }}
        </button>
      </div>

      <div
        v-if="!(store.devicesLoading.value && !store.devicesLoaded.value) && filteredDevices.length > 0"
        class="history-pagination between wrap"
        data-testid="devices-pagination"
      >
        <small class="mono" data-testid="devices-pagination-range">
          {{ i18n.t('historyPaginationShowing') }} {{ pageStart }}–{{ pageEnd }}
          {{ i18n.t('historyPaginationOf') }} {{ filteredDevices.length }}
        </small>
        <div class="row">
          <button
            type="button"
            class="ds-btn sm"
            :disabled="!hasPrevPage"
            data-testid="devices-prev-page"
            @click="goPrevPage"
          >
            {{ i18n.t('historyPrevPage') }}
          </button>
          <button
            type="button"
            class="ds-btn sm"
            :disabled="!hasNextPage"
            data-testid="devices-next-page"
            @click="goNextPage"
          >
            {{ i18n.t('historyNextPage') }}
          </button>
        </div>
      </div>

      <div v-if="store.devicesLoading.value && !store.devicesLoaded.value" class="empty-state">
        <span>{{ i18n.t('loadingData') }}</span>
      </div>

      <div v-else-if="filteredDevices.length > 0" class="table-scroll no-mobile-scroll">
        <table class="ds-table responsive-cards">
          <thead>
            <tr>
              <th>{{ i18n.t('colDevice') }}</th>
              <th>{{ i18n.t('colStatus') }}</th>
              <th>{{ i18n.t('colVersion') }}</th>
              <th>{{ i18n.t('colGroup') }}</th>
              <th>{{ i18n.t('colLastSeen') }}</th>
              <th>{{ i18n.t('colAction') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="device in pagedDevices"
              :key="device.deviceId"
              :data-testid="`device-row-${device.deviceId}`"
            >
              <td class="cell-primary">
                <div class="device">
                  <span class="tile">
                    <IconSvg name="pc" :size="17" />
                    <i v-if="device.online" aria-hidden="true" />
                  </span>
                  <span>
                    <b>{{ device.computerName }}</b>
                    <small class="mono">
                      {{ device.lastIp }} · {{ truncateFingerprint(device.deviceId) }}
                    </small>
                  </span>
                </div>
              </td>
              <td :data-label="i18n.t('colStatus')">
                <span
                  class="chip"
                  :class="device.online ? 'ok' : ''"
                  :data-testid="`device-status-${device.deviceId}`"
                >
                  <i class="dot" />
                  {{ device.online ? i18n.t('statusOnline') : i18n.t('statusOffline') }}
                </span>
              </td>
              <td class="mono" :data-label="i18n.t('colVersion')">{{ device.clientVersion }}</td>
              <td :data-label="i18n.t('colGroup')">
                <div class="device-group-cell">
                  <span
                    class="chip"
                    :class="device.groupId ? 'info' : 'warn'"
                    :data-testid="`device-group-${device.deviceId}`"
                  >
                    {{ store.resolveGroupName(device.groupId) ?? i18n.t('unassignedLabel') }}
                  </span>
                  <div
                    v-if="device.suggestedGroupId && device.suggestedGroupId !== device.groupId"
                    class="row wrap"
                    style="gap: 6px; margin-top: 4px"
                  >
                    <span
                      class="chip sand"
                      :data-testid="`device-suggestion-${device.deviceId}`"
                    >
                      {{ i18n.t('suggestionHintPrefix') }}:
                      {{ store.resolveGroupName(device.suggestedGroupId) }}
                    </span>
                    <button
                      v-if="isAdmin"
                      type="button"
                      class="ds-btn sm"
                      :disabled="isDeviceBusy(device.deviceId)"
                      :data-testid="`device-apply-suggestion-${device.deviceId}`"
                      @click="applySuggestion(device)"
                    >
                      {{ i18n.t('applySuggestionAction') }}
                    </button>
                  </div>
                </div>
              </td>
              <td class="mono" :data-label="i18n.t('colLastSeen')">
                {{ formatUtcIso(device.lastSeenAtUtc) }}
              </td>
              <td class="cell-actions" :data-label="i18n.t('colAction')">
                <div class="row wrap device-actions-row">
                  <button
                    v-if="getMatchedSessionId(device)"
                    type="button"
                    class="ds-btn primary sm"
                    :data-testid="`inspect-device-session-${device.deviceId}`"
                    @click="store.openDiagnostics(getMatchedSessionId(device)!)"
                  >
                    {{ i18n.t('inspectAction') }}
                  </button>
                  <button
                    type="button"
                    class="ds-btn sm"
                    :data-testid="`device-history-btn-${device.deviceId}`"
                    @click="store.openDeviceHistory(device.deviceId)"
                  >
                    {{ i18n.t('historyAction') }}
                  </button>
                  <template v-if="isAdmin">
                    <select
                      v-model="groupDrafts[device.deviceId]"
                      class="ds-select sm"
                      :disabled="isDeviceBusy(device.deviceId)"
                      :aria-label="`${i18n.t('colGroup')} ${device.computerName}`"
                      :data-testid="`device-group-select-${device.deviceId}`"
                    >
                      <option value="">{{ i18n.t('unassignedLabel') }}</option>
                      <option v-for="grp in store.deviceGroups.value" :key="grp.id" :value="grp.id">
                        {{ grp.name }}
                      </option>
                    </select>
                    <button
                      type="button"
                      class="ds-btn sm"
                      :disabled="isDeviceBusy(device.deviceId)"
                      :data-testid="`device-save-group-${device.deviceId}`"
                      @click="saveDeviceGroup(device)"
                    >
                      {{ i18n.t('saveGroupAction') }}
                    </button>
                    <button
                      type="button"
                      class="ds-btn danger sm"
                      :disabled="isDeviceBusy(device.deviceId)"
                      :data-testid="`device-revoke-btn-${device.deviceId}`"
                      @click="emit('revoke', device)"
                    >
                      {{ i18n.t('revokeAction') }}
                    </button>
                  </template>
                  <span v-else-if="!getMatchedSessionId(device)" class="chip">
                    {{ i18n.t('readOnly') }}
                  </span>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-else class="empty-state" data-testid="devices-empty">
        <IconSvg name="pc" :size="24" />
        <strong>
          {{
            store.devices.value.length === 0
              ? i18n.t('noDevicesTitle')
              : i18n.t('noMatchingDevicesTitle')
          }}
        </strong>
        <span class="sub">
          {{
            store.devices.value.length === 0
              ? i18n.t('noDevicesSub')
              : i18n.t('noMatchingDevicesSub')
          }}
        </span>
        <button
          v-if="hasFilters"
          type="button"
          class="ds-btn sm"
          @click="clearFilters"
        >
          {{ i18n.t('clearFilters') }}
        </button>
      </div>
    </div>
  </section>
</template>
