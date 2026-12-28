<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert } from 'element-plus';
import IconSvg from './IconSvg.vue';
import type { I18nInstance } from '../i18n/messages';
import type { CentralStore } from '../state/useCentralStore';
import type { HistorySnapshotDetailResponse, HistorySnapshotRow } from '../types/api';
import {
  calcUsedPercent,
  formatBytes,
  formatBytesPerSec,
  formatLocalTime,
  formatPercent,
  formatUptime,
  truncateFingerprint
} from '../utils/format';

type DetailTab = 'overview' | 'system' | 'network' | 'events';

const props = defineProps<{
  store: CentralStore;
  i18n: I18nInstance;
}>();

const deviceIdInput = ref('');
const sessionIdInput = ref('');
const ticketInput = ref('');
const selectedCompareIds = ref<string[]>([]);
const detailTab = ref<DetailTab>('overview');
const eventQuery = ref('');
const eventLevelFilter = ref('all');

watch(
  () => props.store.historyFilters.value,
  (f) => {
    deviceIdInput.value = f.deviceId;
    sessionIdInput.value = f.sessionId;
    ticketInput.value = f.ticket;
  },
  { immediate: true, deep: true }
);

watch(
  () => props.store.historyItems.value,
  (items) => {
    const validIds = new Set(items.map((r) => r.id));
    selectedCompareIds.value = selectedCompareIds.value.filter((id) => validIds.has(id));
  }
);

watch(
  () => props.store.activeHistoryDetail.value?.snapshot.id ?? null,
  () => {
    detailTab.value = 'overview';
    eventQuery.value = '';
    eventLevelFilter.value = 'all';
  }
);

const selectedDeviceIdForCompare = computed<string | null>(() => {
  if (selectedCompareIds.value.length === 0) return null;
  const first = props.store.historyItems.value.find((r) => r.id === selectedCompareIds.value[0]);
  return first?.deviceId ?? null;
});

function isCompareDisabled(row: HistorySnapshotRow): boolean {
  if (selectedCompareIds.value.includes(row.id)) return false;
  if (selectedCompareIds.value.length >= 2) return true;
  if (selectedDeviceIdForCompare.value && row.deviceId !== selectedDeviceIdForCompare.value) {
    return true;
  }
  return false;
}

function toggleCompareSelection(row: HistorySnapshotRow, checked: boolean) {
  if (checked) {
    if (isCompareDisabled(row) || selectedCompareIds.value.includes(row.id)) return;
    selectedCompareIds.value = [...selectedCompareIds.value, row.id];
  } else {
    selectedCompareIds.value = selectedCompareIds.value.filter((id) => id !== row.id);
  }
}

function clearCompareSelection() {
  selectedCompareIds.value = [];
  props.store.closeHistoryCompare();
}

async function runCompare() {
  if (selectedCompareIds.value.length !== 2) return;
  await props.store.compareHistorySnapshots(
    selectedCompareIds.value[0],
    selectedCompareIds.value[1]
  );
}

const hasActiveFilters = computed(
  () =>
    deviceIdInput.value.trim().length > 0 ||
    sessionIdInput.value.trim().length > 0 ||
    ticketInput.value.trim().length > 0
);

async function applyFilters() {
  props.store.closeHistorySnapshotDetail();
  props.store.closeHistoryCompare();
  selectedCompareIds.value = [];
  await props.store.refreshHistory({
    deviceId: deviceIdInput.value.trim(),
    sessionId: sessionIdInput.value.trim(),
    ticket: ticketInput.value.trim(),
    offset: 0
  });
}

async function clearFilters() {
  deviceIdInput.value = '';
  sessionIdInput.value = '';
  ticketInput.value = '';
  selectedCompareIds.value = [];
  props.store.closeHistorySnapshotDetail();
  props.store.closeHistoryCompare();
  await props.store.refreshHistory({
    deviceId: '',
    sessionId: '',
    ticket: '',
    offset: 0
  });
}

async function goPrevPage() {
  const prevOffset = Math.max(0, props.store.historyOffset.value - props.store.historyLimit.value);
  await props.store.refreshHistory({ offset: prevOffset });
}

async function goNextPage() {
  if (props.store.historyNextOffset.value === null) return;
  await props.store.refreshHistory({ offset: props.store.historyNextOffset.value });
}

const pageStart = computed(() =>
  props.store.historyTotalCount.value === 0 ? 0 : props.store.historyOffset.value + 1
);
const pageEnd = computed(() =>
  Math.min(
    props.store.historyTotalCount.value,
    props.store.historyOffset.value + props.store.historyItems.value.length
  )
);

const detail = computed(() => props.store.activeHistoryDetail.value);

const detailCpuPercent = computed(
  () =>
    detail.value?.overview.summary.cpuPercent ??
    detail.value?.details?.systemInfo?.cpu?.usagePercent ??
    null
);
const detailMemTotal = computed(
  () =>
    detail.value?.overview.summary.memoryTotalBytes ??
    detail.value?.details?.systemInfo?.memory?.totalBytes ??
    null
);
const detailMemAvail = computed(
  () =>
    detail.value?.overview.summary.memoryAvailableBytes ??
    detail.value?.details?.systemInfo?.memory?.availableBytes ??
    null
);
const detailMemUsedPercent = computed(() =>
  calcUsedPercent(detailMemTotal.value, detailMemAvail.value)
);
const detailDiskTotal = computed(
  () => detail.value?.overview.summary.systemDriveTotalBytes ?? null
);
const detailDiskFree = computed(
  () => detail.value?.overview.summary.systemDriveFreeBytes ?? null
);
const detailDiskUsedPercent = computed(() =>
  calcUsedPercent(detailDiskTotal.value, detailDiskFree.value)
);

const availableEventLevels = computed(() => {
  const events = detail.value?.details?.events ?? [];
  const set = new Set<string>();
  for (const e of events) {
    if (e.level) set.add(e.level);
  }
  return Array.from(set);
});

const filteredDetailEvents = computed(() => {
  const events = detail.value?.details?.events ?? [];
  const q = eventQuery.value.trim().toLowerCase();
  return events.filter((evt) => {
    if (eventLevelFilter.value !== 'all' && evt.level !== eventLevelFilter.value) {
      return false;
    }
    if (!q) return true;
    return [
      evt.logName,
      evt.providerName,
      evt.level,
      String(evt.eventId),
      evt.taskCategory ?? '',
      evt.message ?? ''
    ]
      .join(' ')
      .toLowerCase()
      .includes(q);
  });
});

function eventLevelChipClass(level: string): string {
  const l = level.toLowerCase();
  if (l === 'error' || l === 'critical') return 'fail';
  if (l === 'warning') return 'warn';
  return 'info';
}

function formatNumberDelta(
  a: number | null,
  b: number | null,
  suffix = '',
  decimals = 0
): string {
  if (a === null || b === null) return '—';
  const diff = a - b;
  const sign = diff > 0 ? '+' : '';
  return `${sign}${decimals > 0 ? diff.toFixed(decimals) : Math.round(diff)}${suffix}`;
}

interface CompareMetricRow {
  label: string;
  valA: string;
  valB: string;
  delta: string;
}

const compareRows = computed<CompareMetricRow[]>(() => {
  const pair = props.store.historyComparePair.value;
  if (!pair) return [];
  const [a, b]: [HistorySnapshotDetailResponse, HistorySnapshotDetailResponse] = pair;
  const sumA = a.overview.summary;
  const sumB = b.overview.summary;
  const memPctA = calcUsedPercent(sumA.memoryTotalBytes, sumA.memoryAvailableBytes);
  const memPctB = calcUsedPercent(sumB.memoryTotalBytes, sumB.memoryAvailableBytes);
  const diskPctA = calcUsedPercent(sumA.systemDriveTotalBytes, sumA.systemDriveFreeBytes);
  const diskPctB = calcUsedPercent(sumB.systemDriveTotalBytes, sumB.systemDriveFreeBytes);

  return [
    {
      label: props.i18n.t('diagMetricCpu'),
      valA: formatPercent(sumA.cpuPercent),
      valB: formatPercent(sumB.cpuPercent),
      delta: formatNumberDelta(sumA.cpuPercent, sumB.cpuPercent, '%', 1)
    },
    {
      label: props.i18n.t('diagMetricMemory'),
      valA: `${formatPercent(memPctA)} (${formatBytes(sumA.memoryAvailableBytes)} ${props.i18n.t('diagFree')})`,
      valB: `${formatPercent(memPctB)} (${formatBytes(sumB.memoryAvailableBytes)} ${props.i18n.t('diagFree')})`,
      delta: formatNumberDelta(memPctA, memPctB, '%', 1)
    },
    {
      label: props.i18n.t('diagMetricSystemDrive'),
      valA: `${formatPercent(diskPctA)} (${formatBytes(sumA.systemDriveFreeBytes)} ${props.i18n.t('diagFree')})`,
      valB: `${formatPercent(diskPctB)} (${formatBytes(sumB.systemDriveFreeBytes)} ${props.i18n.t('diagFree')})`,
      delta: formatNumberDelta(diskPctA, diskPctB, '%', 1)
    },
    {
      label: props.i18n.t('diagUptimeLabel'),
      valA: formatUptime(a.overview.uptimeSeconds),
      valB: formatUptime(b.overview.uptimeSeconds),
      delta: '—'
    },
    {
      label: props.i18n.t('diagProcessesLabel'),
      valA: sumA.processCount !== null ? String(sumA.processCount) : '—',
      valB: sumB.processCount !== null ? String(sumB.processCount) : '—',
      delta: formatNumberDelta(sumA.processCount, sumB.processCount)
    },
    {
      label: props.i18n.t('diagServicesLabel'),
      valA:
        sumA.serviceCount !== null
          ? `${sumA.serviceCount} (${sumA.runningServiceCount ?? '—'})`
          : '—',
      valB:
        sumB.serviceCount !== null
          ? `${sumB.serviceCount} (${sumB.runningServiceCount ?? '—'})`
          : '—',
      delta: formatNumberDelta(sumA.runningServiceCount, sumB.runningServiceCount)
    },
    {
      label: props.i18n.t('diagAdaptersLabel'),
      valA:
        sumA.adapterCount !== null
          ? `${sumA.adapterCount} (${sumA.upAdapterCount ?? '—'})`
          : '—',
      valB:
        sumB.adapterCount !== null
          ? `${sumB.adapterCount} (${sumB.upAdapterCount ?? '—'})`
          : '—',
      delta: formatNumberDelta(sumA.upAdapterCount, sumB.upAdapterCount)
    },
    {
      label: props.i18n.t('diagErrorsLabel'),
      valA: `${sumA.systemErrorCount ?? '—'} / ${sumA.applicationErrorCount ?? '—'}`,
      valB: `${sumB.systemErrorCount ?? '—'} / ${sumB.applicationErrorCount ?? '—'}`,
      delta: `${formatNumberDelta(sumA.systemErrorCount, sumB.systemErrorCount)} / ${formatNumberDelta(sumA.applicationErrorCount, sumB.applicationErrorCount)}`
    },
    {
      label: props.i18n.t('diagOsLabel'),
      valA: `${a.overview.windowsVersion ?? '—'} (${a.overview.windowsBuild ?? '—'})`,
      valB: `${b.overview.windowsVersion ?? '—'} (${b.overview.windowsBuild ?? '—'})`,
      delta: '—'
    },
    {
      label: props.i18n.t('historyColTicket'),
      valA: a.work.ticket || '—',
      valB: b.work.ticket || '—',
      delta: '—'
    }
  ];
});
</script>

<template>
  <section class="stack" data-testid="history-view">
    <ElAlert
      v-if="store.historyErrorKey.value"
      type="error"
      :title="i18n.t(store.historyErrorKey.value)"
      show-icon
      :closable="false"
      role="alert"
      data-testid="history-error"
    >
      <template #default>
        <button
          type="button"
          class="ds-btn sm"
          style="margin-top: 8px"
          @click="store.refreshHistory()"
        >
          {{ i18n.t('retry') }}
        </button>
      </template>
    </ElAlert>

    <!-- Snapshot List & Filters -->
    <section class="box">
      <div class="head">
        <div>
          <h2>{{ i18n.t('historyHeading') }}</h2>
          <small>{{ i18n.t('historySub') }}</small>
        </div>
        <div class="row wrap">
          <span class="chip info">{{ store.historyTotalCount.value }}</span>
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.historyLoading.value"
            data-testid="history-refresh-btn"
            @click="store.refreshHistory()"
          >
            <IconSvg name="refresh" :size="14" />
            <span>{{ store.historyLoading.value ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
          </button>
        </div>
      </div>

      <form class="filter-bar history-filter-bar" @submit.prevent="applyFilters">
        <label class="search-box">
          <IconSvg name="pc" :size="15" />
          <input
            v-model="deviceIdInput"
            type="search"
            list="history-devices-datalist"
            autocomplete="off"
            :aria-label="i18n.t('historyFilterDeviceLabel')"
            :placeholder="i18n.t('historyFilterDevicePlaceholder')"
            data-testid="history-filter-device"
          />
          <datalist id="history-devices-datalist">
            <option
              v-for="dev in store.devices.value"
              :key="dev.deviceId"
              :value="dev.deviceId"
            >
              {{ dev.computerName }} ({{ dev.online ? i18n.t('statusOnline') : i18n.t('statusOffline') }})
            </option>
          </datalist>
        </label>

        <label class="search-box">
          <IconSvg name="pulse" :size="15" />
          <input
            v-model="sessionIdInput"
            type="search"
            autocomplete="off"
            :aria-label="i18n.t('historyFilterSessionLabel')"
            :placeholder="i18n.t('historyFilterSessionPlaceholder')"
            data-testid="history-filter-session"
          />
        </label>

        <label class="search-box">
          <IconSvg name="search" :size="15" />
          <input
            v-model="ticketInput"
            type="search"
            autocomplete="off"
            :aria-label="i18n.t('historyFilterTicketLabel')"
            :placeholder="i18n.t('historyFilterTicketPlaceholder')"
            data-testid="history-filter-ticket"
          />
        </label>

        <button
          type="submit"
          class="ds-btn primary sm"
          :disabled="store.historyLoading.value"
          data-testid="history-search-btn"
        >
          {{ i18n.t('historySearchAction') }}
        </button>

        <button
          v-if="hasActiveFilters"
          type="button"
          class="ds-btn sm"
          :disabled="store.historyLoading.value"
          data-testid="history-clear-filters"
          @click="clearFilters"
        >
          {{ i18n.t('clearFilters') }}
        </button>
      </form>

      <!-- Compare Action Toolbar -->
      <div class="history-compare-bar between wrap">
        <small>{{ i18n.t('historyCompareHint') }}</small>
        <div class="row wrap">
          <button
            type="button"
            class="ds-btn primary sm"
            :disabled="selectedCompareIds.length !== 2 || store.historyCompareLoading.value"
            data-testid="history-compare-btn"
            @click="runCompare"
          >
            <IconSvg name="compare" :size="14" />
            <span>{{ i18n.t('historyCompareBtn') }}</span>
          </button>
          <button
            v-if="selectedCompareIds.length > 0 || store.historyComparePair.value"
            type="button"
            class="ds-btn sm"
            data-testid="history-compare-clear-btn"
            @click="clearCompareSelection"
          >
            {{ i18n.t('historyCompareClearBtn') }}
          </button>
        </div>
      </div>

      <div v-if="store.historyLoading.value && !store.historyLoaded.value" class="empty-state">
        <span>{{ i18n.t('loadingData') }}</span>
      </div>

      <div
        v-else-if="store.historyItems.value.length > 0"
        class="table-scroll no-mobile-scroll"
        data-testid="history-list"
      >
        <table class="ds-table responsive-cards">
          <thead>
            <tr>
              <th>{{ i18n.t('historyColCompare') }}</th>
              <th>{{ i18n.t('colDevice') }}</th>
              <th>{{ i18n.t('historyColCaptured') }}</th>
              <th>{{ i18n.t('colGroup') }}</th>
              <th>{{ i18n.t('historyColTicket') }}</th>
              <th>{{ i18n.t('historyColDetails') }}</th>
              <th>{{ i18n.t('colAction') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="row in store.historyItems.value"
              :key="row.id"
              :data-testid="`history-row-${row.id}`"
            >
              <td :data-label="i18n.t('historyColCompare')">
                <input
                  type="checkbox"
                  :checked="selectedCompareIds.includes(row.id)"
                  :disabled="isCompareDisabled(row)"
                  :aria-label="`${i18n.t('historyColCompare')} ${row.computerName} ${row.id}`"
                  :data-testid="`history-compare-select-${row.id}`"
                  @change="
                    toggleCompareSelection(row, ($event.target as HTMLInputElement).checked)
                  "
                />
              </td>
              <td class="cell-primary">
                <strong>{{ row.computerName }}</strong>
                <small class="mono">
                  {{ truncateFingerprint(row.deviceId) }} · {{ i18n.t('diagGeneration') }}
                  {{ row.generation }}
                </small>
              </td>
              <td class="mono" :data-label="i18n.t('historyColCaptured')">
                {{ formatLocalTime(row.capturedAtUtc, i18n.locale.value) }}
                <small>{{ row.reason }}</small>
              </td>
              <td :data-label="i18n.t('colGroup')">
                <span class="chip" :class="row.groupId ? 'info' : 'warn'">
                  {{ store.resolveGroupName(row.groupId) ?? i18n.t('unassignedLabel') }}
                </span>
              </td>
              <td class="mono" :data-label="i18n.t('historyColTicket')">
                {{ row.ticket || '—' }}
              </td>
              <td :data-label="i18n.t('historyColDetails')">
                <span class="chip" :class="row.hasDetails ? 'ok' : ''">
                  {{
                    row.hasDetails
                      ? i18n.t('historyDetailsIncluded')
                      : i18n.t('historyDetailsOverviewOnly')
                  }}
                </span>
              </td>
              <td class="cell-actions" :data-label="i18n.t('colAction')">
                <button
                  type="button"
                  class="ds-btn sm"
                  :disabled="store.historyDetailLoading.value"
                  :data-testid="`history-view-btn-${row.id}`"
                  @click="store.openHistorySnapshot(row.id)"
                >
                  {{ i18n.t('historyViewBtn') }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-else class="empty-state" data-testid="history-empty">
        <IconSvg name="history" :size="24" />
        <strong>{{ i18n.t('historyNoSnapshotsTitle') }}</strong>
        <span class="sub">{{ i18n.t('historyNoSnapshotsSub') }}</span>
      </div>

      <!-- Pagination -->
      <div v-if="store.historyTotalCount.value > 0" class="history-pagination between wrap">
        <small class="mono">
          {{ i18n.t('historyPaginationShowing') }} {{ pageStart }}–{{ pageEnd }}
          {{ i18n.t('historyPaginationOf') }} {{ store.historyTotalCount.value }}
        </small>
        <div class="row">
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.historyOffset.value <= 0 || store.historyLoading.value"
            data-testid="history-prev-page"
            @click="goPrevPage"
          >
            {{ i18n.t('historyPrevPage') }}
          </button>
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.historyNextOffset.value === null || store.historyLoading.value"
            data-testid="history-next-page"
            @click="goNextPage"
          >
            {{ i18n.t('historyNextPage') }}
          </button>
        </div>
      </div>
    </section>

    <!-- Comparison Error -->
    <ElAlert
      v-if="store.historyCompareErrorKey.value"
      type="error"
      :title="i18n.t(store.historyCompareErrorKey.value)"
      show-icon
      :closable="false"
      role="alert"
      data-testid="history-compare-error"
    />

    <!-- Side-by-Side Same-Device Comparison -->
    <section
      v-if="store.historyComparePair.value"
      class="box"
      data-testid="history-compare-panel"
    >
      <div class="head">
        <div>
          <h2>{{ i18n.t('historyCompareTitle') }}</h2>
          <small class="mono">
            {{ store.historyComparePair.value[0].snapshot.computerName }} ·
            {{ truncateFingerprint(store.historyComparePair.value[0].snapshot.deviceId) }}
          </small>
        </div>
        <button
          type="button"
          class="ds-btn sm"
          data-testid="history-compare-close-btn"
          @click="store.closeHistoryCompare()"
        >
          {{ i18n.t('historyCompareClose') }}
        </button>
      </div>

      <div class="table-scroll no-mobile-scroll">
        <table class="ds-table responsive-cards">
          <thead>
            <tr>
              <th>{{ i18n.t('historyCompareMetricCol') }}</th>
              <th>
                {{ i18n.t('historyCompareSnapA') }}
                ({{
                  formatLocalTime(
                    store.historyComparePair.value[0].snapshot.capturedAtUtc,
                    i18n.locale.value
                  )
                }})
              </th>
              <th>
                {{ i18n.t('historyCompareSnapB') }}
                ({{
                  formatLocalTime(
                    store.historyComparePair.value[1].snapshot.capturedAtUtc,
                    i18n.locale.value
                  )
                }})
              </th>
              <th>{{ i18n.t('historyCompareDeltaCol') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="m in compareRows" :key="m.label">
              <td class="cell-primary"><strong>{{ m.label }}</strong></td>
              <td class="mono" :data-label="i18n.t('historyCompareSnapA')">{{ m.valA }}</td>
              <td class="mono" :data-label="i18n.t('historyCompareSnapB')">{{ m.valB }}</td>
              <td class="mono" :data-label="i18n.t('historyCompareDeltaCol')">{{ m.delta }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Detail Error -->
    <ElAlert
      v-if="store.historyDetailErrorKey.value"
      type="error"
      :title="i18n.t(store.historyDetailErrorKey.value)"
      show-icon
      :closable="false"
      role="alert"
      data-testid="history-detail-error"
    />

    <!-- Immutable Snapshot Detail -->
    <section
      v-if="detail"
      class="box"
      data-testid="history-detail-panel"
    >
      <div class="head">
        <div>
          <div class="row wrap" style="gap: 8px">
            <h2>{{ detail.snapshot.computerName }}</h2>
            <span class="chip info">{{ i18n.t('historyDetailTitle') }}</span>
            <span class="chip mono">{{ i18n.t('diagGeneration') }} {{ detail.snapshot.generation }}</span>
          </div>
          <small class="mono">
            {{ formatLocalTime(detail.snapshot.capturedAtUtc, i18n.locale.value) }} ·
            {{ detail.snapshot.reason }} · {{ detail.snapshot.sessionId }}
          </small>
        </div>
        <button
          type="button"
          class="ds-btn sm"
          data-testid="history-detail-close-btn"
          @click="store.closeHistorySnapshotDetail()"
        >
          {{ i18n.t('historyDetailClose') }}
        </button>
      </div>

      <div class="pad stack" style="gap: 16px">
        <div class="note">
          <IconSvg name="info" :size="16" />
          <span>{{ i18n.t('historyDetailSub') }}</span>
        </div>

        <!-- Read-only Ticket & Notes -->
        <div class="route-box stack" style="gap: 8px" data-testid="history-detail-work">
          <div class="between wrap">
            <strong>{{ i18n.t('diagWorkHeading') }}</strong>
            <small class="mono">
              {{ i18n.t('diagWorkRevisionLabel') }} {{ detail.work.revision }}
              <template v-if="detail.work.updatedBy"> · {{ detail.work.updatedBy }}</template>
              <template v-if="detail.work.updatedAtUtc">
                · {{ formatLocalTime(detail.work.updatedAtUtc, i18n.locale.value) }}
              </template>
            </small>
          </div>
          <div class="facts">
            <div class="fact">
              <small>{{ i18n.t('diagWorkTicketLabel') }}</small>
              <strong class="mono">{{ detail.work.ticket || '—' }}</strong>
            </div>
            <div class="fact">
              <small>{{ i18n.t('colGroup') }}</small>
              <span>{{ store.resolveGroupName(detail.snapshot.groupId) ?? i18n.t('unassignedLabel') }}</span>
            </div>
          </div>
          <div>
            <small>{{ i18n.t('diagWorkNotesLabel') }}</small>
            <div class="event-message readout">{{ detail.work.notes || '—' }}</div>
          </div>
        </div>

        <!-- Detail Tabs -->
        <div class="tabs" role="tablist" :aria-label="i18n.t('historyDetailTitle')">
          <button
            type="button"
            role="tab"
            :aria-selected="detailTab === 'overview'"
            :class="{ on: detailTab === 'overview' }"
            data-testid="history-tab-overview"
            @click="detailTab = 'overview'"
          >
            {{ i18n.t('diagTabOverview') }}
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="detailTab === 'system'"
            :class="{ on: detailTab === 'system' }"
            data-testid="history-tab-system"
            @click="detailTab = 'system'"
          >
            {{ i18n.t('diagTabHardware') }}
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="detailTab === 'network'"
            :class="{ on: detailTab === 'network' }"
            data-testid="history-tab-network"
            @click="detailTab = 'network'"
          >
            {{ i18n.t('diagTabNetwork') }}
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="detailTab === 'events'"
            :class="{ on: detailTab === 'events' }"
            data-testid="history-tab-events"
            @click="detailTab = 'events'"
          >
            {{ i18n.t('diagTabEvents') }}
          </button>
        </div>

        <!-- Overview Tab -->
        <div v-if="detailTab === 'overview'" class="stack" style="gap: 16px">
          <div class="gauges">
            <div class="gauge">
              <small>{{ i18n.t('diagMetricCpu') }}</small>
              <b>
                {{
                  detailCpuPercent !== null
                    ? formatPercent(detailCpuPercent)
                    : i18n.t('diagUnavailable')
                }}
              </b>
              <div class="bar">
                <i
                  :class="{ hot: (detailCpuPercent ?? 0) >= 85 }"
                  :style="{ width: `${Math.min(100, Math.max(0, detailCpuPercent ?? 0))}%` }"
                />
              </div>
            </div>
            <div class="gauge">
              <small>{{ i18n.t('diagMetricMemory') }}</small>
              <b>
                {{
                  detailMemUsedPercent !== null
                    ? formatPercent(detailMemUsedPercent)
                    : i18n.t('diagUnavailable')
                }}
              </b>
              <div class="bar">
                <i
                  :class="{ hot: (detailMemUsedPercent ?? 0) >= 85 }"
                  :style="{ width: `${Math.min(100, Math.max(0, detailMemUsedPercent ?? 0))}%` }"
                />
              </div>
              <small v-if="detailMemTotal !== null && detailMemAvail !== null" class="tiny">
                {{ formatBytes(detailMemTotal - detailMemAvail) }} {{ i18n.t('diagUsedOf') }}
                {{ formatBytes(detailMemTotal) }}
              </small>
            </div>
            <div class="gauge">
              <small>{{ i18n.t('diagMetricSystemDrive') }}</small>
              <b>
                {{
                  detailDiskUsedPercent !== null
                    ? formatPercent(detailDiskUsedPercent)
                    : i18n.t('diagUnavailable')
                }}
              </b>
              <div class="bar">
                <i
                  :class="{ hot: (detailDiskUsedPercent ?? 0) >= 85 }"
                  :style="{ width: `${Math.min(100, Math.max(0, detailDiskUsedPercent ?? 0))}%` }"
                />
              </div>
              <small v-if="detailDiskTotal !== null && detailDiskFree !== null" class="tiny">
                {{ formatBytes(detailDiskFree) }} {{ i18n.t('diagFree') }} /
                {{ formatBytes(detailDiskTotal) }}
              </small>
            </div>
          </div>

          <div class="facts">
            <div class="fact">
              <small>{{ i18n.t('diagOsLabel') }}</small>
              <span>{{ detail.overview.windowsVersion ?? i18n.t('diagUnavailable') }}</span>
            </div>
            <div class="fact">
              <small>{{ i18n.t('diagBuildLabel') }}</small>
              <span class="mono">{{ detail.overview.windowsBuild ?? '—' }}</span>
            </div>
            <div class="fact">
              <small>{{ i18n.t('diagArchLabel') }}</small>
              <span class="mono">{{ detail.overview.osArchitecture ?? '—' }}</span>
            </div>
            <div class="fact">
              <small>{{ i18n.t('diagUptimeLabel') }}</small>
              <span class="mono">{{ formatUptime(detail.overview.uptimeSeconds) }}</span>
            </div>
            <div class="fact">
              <small>{{ i18n.t('diagCollectedAtLabel') }}</small>
              <span class="mono">
                {{ formatLocalTime(detail.overview.collectedAtUtc, i18n.locale.value) }}
              </span>
            </div>
            <div class="fact">
              <small>{{ i18n.t('diagDomainLabel') }}</small>
              <span class="mono">{{ detail.details?.domainName ?? '—' }}</span>
            </div>
          </div>

          <ElAlert
            v-if="!detail.details"
            type="info"
            :title="i18n.t('historyDetailsUnavailableTitle')"
            :description="i18n.t('historyDetailsUnavailableSub')"
            show-icon
            :closable="false"
            data-testid="history-details-unavailable"
          />

          <div v-if="detail.details?.events && detail.details.events.length > 0" class="stack" style="gap: 8px">
            <h3>{{ i18n.t('diagEventsHeading') }}</h3>
            <div
              v-for="evt in detail.details.events.slice(0, 5)"
              :key="`${evt.logName}-${evt.eventRecordId}`"
              class="event-item"
            >
              <div class="between wrap">
                <div class="row wrap" style="gap: 6px">
                  <span class="chip" :class="eventLevelChipClass(evt.level)">{{ evt.level }}</span>
                  <strong>{{ evt.providerName }}</strong>
                  <span class="chip mono">{{ evt.logName }} #{{ evt.eventId }}</span>
                </div>
                <small class="mono">{{ formatLocalTime(evt.timeCreated, i18n.locale.value) }}</small>
              </div>
              <div v-if="evt.message" class="event-message">{{ evt.message }}</div>
            </div>
          </div>
        </div>

        <!-- System Tab -->
        <div v-else-if="detailTab === 'system'" class="stack" style="gap: 14px">
          <div
            v-if="!detail.details || !detail.details.systemInfo"
            class="empty-state"
            data-testid="history-details-unavailable"
          >
            <IconSvg name="info" :size="24" />
            <strong>{{ i18n.t('historyDetailsUnavailableTitle') }}</strong>
            <span class="sub">{{ i18n.t('historyDetailsUnavailableSub') }}</span>
          </div>
          <template v-else>
            <ElAlert
              v-if="detail.details.systemInfo.truncated"
              type="warning"
              :title="i18n.t('diagTruncatedNotice')"
              show-icon
              :closable="false"
            />
            <div v-if="detail.details.systemInfo.disks.length > 0" class="table-scroll no-mobile-scroll">
              <table class="ds-table responsive-cards">
                <thead>
                  <tr>
                    <th>{{ i18n.t('diagColDrive') }}</th>
                    <th>{{ i18n.t('diagColCapacity') }}</th>
                    <th>{{ i18n.t('diagColDiskIo') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(disk, idx) in detail.details.systemInfo.disks" :key="disk.driveLetter ?? idx">
                    <td class="cell-primary mono"><strong>{{ disk.driveLetter ?? '—' }}</strong></td>
                    <td class="mono" :data-label="i18n.t('diagColCapacity')">
                      {{ formatBytes(disk.freeBytes) }} {{ i18n.t('diagFree') }} /
                      {{ formatBytes(disk.totalBytes) }}
                    </td>
                    <td class="mono" :data-label="i18n.t('diagColDiskIo')">
                      {{ formatBytesPerSec(disk.readBytesPerSec) }} /
                      {{ formatBytesPerSec(disk.writeBytesPerSec) }}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div v-if="detail.details.systemInfo.processes.length > 0">
              <h3 style="margin-bottom: 8px">{{ i18n.t('diagProcessesHeading') }}</h3>
              <div class="table-scroll no-mobile-scroll">
                <table class="ds-table responsive-cards">
                  <thead>
                    <tr>
                      <th>{{ i18n.t('diagColPid') }}</th>
                      <th>{{ i18n.t('diagColName') }}</th>
                      <th>{{ i18n.t('diagColCpu') }}</th>
                      <th>{{ i18n.t('diagColWorkingSet') }}</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="(p, idx) in detail.details.systemInfo.processes" :key="`${p.pid}-${idx}`">
                      <td class="mono" :data-label="i18n.t('diagColPid')">{{ p.pid ?? '—' }}</td>
                      <td class="cell-primary mono"><strong>{{ p.name ?? '—' }}</strong></td>
                      <td class="mono" :data-label="i18n.t('diagColCpu')">{{ formatPercent(p.cpuPercent) }}</td>
                      <td class="mono" :data-label="i18n.t('diagColWorkingSet')">{{ formatBytes(p.workingSetBytes) }}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div v-if="detail.details.systemInfo.services.length > 0">
              <h3 style="margin-bottom: 8px">{{ i18n.t('diagServicesHeading') }}</h3>
              <div class="table-scroll no-mobile-scroll">
                <table class="ds-table responsive-cards">
                  <thead>
                    <tr>
                      <th>{{ i18n.t('diagColName') }}</th>
                      <th>{{ i18n.t('diagColDisplayName') }}</th>
                      <th>{{ i18n.t('colStatus') }}</th>
                      <th>{{ i18n.t('diagColStartType') }}</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="(svc, idx) in detail.details.systemInfo.services" :key="svc.name ?? idx">
                      <td class="cell-primary mono"><strong>{{ svc.name ?? '—' }}</strong></td>
                      <td :data-label="i18n.t('diagColDisplayName')">{{ svc.displayName ?? '—' }}</td>
                      <td :data-label="i18n.t('colStatus')">{{ svc.status ?? '—' }}</td>
                      <td :data-label="i18n.t('diagColStartType')">{{ svc.startType ?? '—' }}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </template>
        </div>

        <!-- Network Tab -->
        <div v-else-if="detailTab === 'network'" class="stack" style="gap: 14px">
          <div
            v-if="!detail.details || !detail.details.network"
            class="empty-state"
            data-testid="history-details-unavailable"
          >
            <IconSvg name="info" :size="24" />
            <strong>{{ i18n.t('historyDetailsUnavailableTitle') }}</strong>
            <span class="sub">{{ i18n.t('historyDetailsUnavailableSub') }}</span>
          </div>
          <template v-else>
            <ElAlert
              v-if="detail.details.network.truncated"
              type="warning"
              :title="i18n.t('diagTruncatedNotice')"
              show-icon
              :closable="false"
            />
            <div v-if="detail.details.network.adapters.length > 0" class="table-scroll no-mobile-scroll">
              <table class="ds-table responsive-cards">
                <thead>
                  <tr>
                    <th>{{ i18n.t('diagColAdapter') }}</th>
                    <th>{{ i18n.t('colStatus') }}</th>
                    <th>{{ i18n.t('diagColIpv4') }}</th>
                    <th>{{ i18n.t('diagColDns') }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(ad, idx) in detail.details.network.adapters" :key="ad.name ?? idx">
                    <td class="cell-primary">
                      <strong>{{ ad.name ?? '—' }}</strong>
                      <small class="mono">{{ ad.macAddress ?? '—' }}</small>
                    </td>
                    <td :data-label="i18n.t('colStatus')">{{ ad.status ?? '—' }}</td>
                    <td class="mono" :data-label="i18n.t('diagColIpv4')">
                      {{ ad.ipv4Address ?? '—' }}
                      <small v-if="ad.defaultGateway">GW: {{ ad.defaultGateway }}</small>
                    </td>
                    <td class="mono" :data-label="i18n.t('diagColDns')">
                      {{ ad.dnsServers.join(', ') || '—' }}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <small v-else>{{ i18n.t('diagNoDataSection') }}</small>
          </template>
        </div>

        <!-- Events Tab -->
        <div v-else class="stack" style="gap: 12px">
          <div
            v-if="!detail.details || !detail.details.events"
            class="empty-state"
            data-testid="history-details-unavailable"
          >
            <IconSvg name="info" :size="24" />
            <strong>{{ i18n.t('historyDetailsUnavailableTitle') }}</strong>
            <span class="sub">{{ i18n.t('historyDetailsUnavailableSub') }}</span>
          </div>
          <template v-else>
            <ElAlert
              v-if="detail.details.eventsTruncated"
              type="warning"
              :title="i18n.t('diagEventsTruncated')"
              show-icon
              :closable="false"
            />
            <div class="row wrap">
              <label class="search-box">
                <IconSvg name="search" :size="15" />
                <input
                  v-model="eventQuery"
                  type="search"
                  autocomplete="off"
                  :placeholder="i18n.t('diagEventsSearchPlaceholder')"
                />
              </label>
              <select v-model="eventLevelFilter" class="ds-select">
                <option value="all">{{ i18n.t('diagEventsLevelAll') }}</option>
                <option v-for="lvl in availableEventLevels" :key="lvl" :value="lvl">
                  {{ lvl }}
                </option>
              </select>
            </div>
            <div v-if="filteredDetailEvents.length > 0" class="stack" style="gap: 8px">
              <div
                v-for="evt in filteredDetailEvents"
                :key="`${evt.logName}-${evt.eventRecordId}`"
                class="event-item"
              >
                <div class="between wrap">
                  <div class="row wrap" style="gap: 6px">
                    <span class="chip" :class="eventLevelChipClass(evt.level)">{{ evt.level }}</span>
                    <strong>{{ evt.providerName }}</strong>
                    <span class="chip mono">{{ evt.logName }} #{{ evt.eventId }}</span>
                  </div>
                  <small class="mono">{{ formatLocalTime(evt.timeCreated, i18n.locale.value) }}</small>
                </div>
                <div v-if="evt.message" class="event-message">{{ evt.message }}</div>
              </div>
            </div>
            <div v-else class="empty-state">
              <span>{{ i18n.t('diagNoEventsTitle') }}</span>
            </div>
          </template>
        </div>
      </div>
    </section>
  </section>
</template>
