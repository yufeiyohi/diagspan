<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert } from 'element-plus';
import IconSvg from './IconSvg.vue';
import type { I18nInstance } from '../i18n/messages';
import type { CentralStore } from '../state/useCentralStore';
import type { ConnectivityMethod, DiagnosticScope } from '../types/api';
import {
  calcUsedPercent,
  canMutateRole,
  canReleaseSession,
  formatBytes,
  formatBytesPerSec,
  formatPercent,
  formatUptime,
  formatUtcIso,
  getUserInitials
} from '../utils/format';

type DiagTab = 'overview' | 'hardware' | 'network' | 'processes' | 'events';

const props = defineProps<{
  store: CentralStore;
  i18n: I18nInstance;
}>();

const emit = defineEmits<{
  (e: 'save-snapshot'): void;
}>();

const activeTab = ref<DiagTab>('overview');
const selectedAlias = ref('');
const selectedMethod = ref<ConnectivityMethod>('tcp');
const procQuery = ref('');
const eventQuery = ref('');
const eventLevelFilter = ref('all');

const draftTicket = ref('');
const draftNotes = ref('');
const draftBaseRevision = ref<number | null>(null);
const workDirty = ref(false);
const workValidationError = ref(false);

const diag = computed(() => props.store.diagnostics.value);
const currentUser = computed(() => props.store.user.value);
const canMutate = computed(() =>
  currentUser.value ? canMutateRole(currentUser.value.role) : false
);
const isDiagnosticsBusy = computed(
  () => props.store.diagnosticsLoading.value || props.store.diagnosticsRefreshing.value
);

function syncWorkFromServer(force = false) {
  const d = diag.value;
  if (!d) {
    draftTicket.value = '';
    draftNotes.value = '';
    draftBaseRevision.value = null;
    workDirty.value = false;
    workValidationError.value = false;
    return;
  }
  if (force || !workDirty.value) {
    draftTicket.value = d.work.ticket;
    draftNotes.value = d.work.notes;
    draftBaseRevision.value = d.work.revision;
    workDirty.value = false;
    workValidationError.value = false;
  }
}

watch(
  () => props.store.diagnosticsResetVersion.value,
  () => {
    activeTab.value = 'overview';
    selectedAlias.value = '';
    selectedMethod.value = 'tcp';
    procQuery.value = '';
    eventQuery.value = '';
    eventLevelFilter.value = 'all';
    syncWorkFromServer(true);
  }
);

watch(
  () => diag.value,
  (next) => {
    if (!next) {
      syncWorkFromServer(true);
      return;
    }
    if (next.probeAliases.length > 0) {
      if (!next.probeAliases.includes(selectedAlias.value)) {
        selectedAlias.value = next.probeAliases[0];
      }
    } else {
      selectedAlias.value = '';
    }
    syncWorkFromServer(false);
  },
  { immediate: true }
);

function hasScope(scope: DiagnosticScope): boolean {
  return diag.value?.scopes.includes(scope) ?? false;
}

const canRelease = computed(() => {
  if (!currentUser.value || !diag.value) return false;
  return canReleaseSession(currentUser.value.role, currentUser.value.username, diag.value.owner);
});

const isSessionClaimBusy = computed(() => {
  const sid = diag.value?.sessionId;
  return sid ? Boolean(props.store.inFlightActions.value[`session:${sid}`]) : false;
});

const cpuPercent = computed(
  () =>
    diag.value?.overview?.summary.cpuPercent ??
    diag.value?.details?.systemInfo?.cpu?.usagePercent ??
    null
);

const memTotal = computed(
  () =>
    diag.value?.overview?.summary.memoryTotalBytes ??
    diag.value?.details?.systemInfo?.memory?.totalBytes ??
    null
);

const memAvailable = computed(
  () =>
    diag.value?.overview?.summary.memoryAvailableBytes ??
    diag.value?.details?.systemInfo?.memory?.availableBytes ??
    null
);

const memUsedPercent = computed(() => calcUsedPercent(memTotal.value, memAvailable.value));

const diskTotal = computed(() => diag.value?.overview?.summary.systemDriveTotalBytes ?? null);
const diskFree = computed(() => diag.value?.overview?.summary.systemDriveFreeBytes ?? null);
const diskUsedPercent = computed(() => calcUsedPercent(diskTotal.value, diskFree.value));

const filteredProcesses = computed(() => {
  const list = diag.value?.details?.systemInfo?.processes ?? [];
  const q = procQuery.value.trim().toLowerCase();
  if (!q) return list;
  return list.filter((p) =>
    [p.name ?? '', p.pid !== null ? String(p.pid) : ''].join(' ').toLowerCase().includes(q)
  );
});

const filteredServices = computed(() => {
  const list = diag.value?.details?.systemInfo?.services ?? [];
  const q = procQuery.value.trim().toLowerCase();
  if (!q) return list;
  return list.filter((s) =>
    [s.name ?? '', s.displayName ?? '', s.status ?? ''].join(' ').toLowerCase().includes(q)
  );
});

const availableEventLevels = computed(() => {
  const events = diag.value?.details?.events ?? [];
  const set = new Set<string>();
  for (const e of events) {
    if (e.level) set.add(e.level);
  }
  return Array.from(set);
});

const filteredEvents = computed(() => {
  const events = diag.value?.details?.events ?? [];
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

const isWorkValid = computed(() => {
  if (/[\r\n]/.test(draftTicket.value)) return false;
  if (draftTicket.value.length > 80) return false;
  if (draftNotes.value.length > 2000) return false;
  return true;
});

function onTicketInput() {
  if (!workDirty.value && diag.value) {
    draftBaseRevision.value = diag.value.work.revision;
  }
  workDirty.value = true;
  workValidationError.value = !isWorkValid.value;
  props.store.clearWorkNotice();
}

function onNotesInput() {
  if (!workDirty.value && diag.value) {
    draftBaseRevision.value = diag.value.work.revision;
  }
  workDirty.value = true;
  workValidationError.value = !isWorkValid.value;
  props.store.clearWorkNotice();
}

async function handleSaveWork() {
  if (!diag.value?.canEdit) return;
  if (!isWorkValid.value) {
    workValidationError.value = true;
    return;
  }
  workValidationError.value = false;
  const expectedRevision = draftBaseRevision.value ?? diag.value.work.revision;
  const result = await props.store.saveSessionWork(
    draftTicket.value,
    draftNotes.value,
    expectedRevision
  );
  if (result.ok) {
    syncWorkFromServer(true);
  }
}

async function handleReloadAfterConflict() {
  const ok = await props.store.reloadDiagnosticsCache();
  if (ok) {
    props.store.workConflict.value = false;
    props.store.workErrorKey.value = null;
    syncWorkFromServer(true);
  }
}

async function handleRunCheck() {
  if (!selectedAlias.value || !diag.value?.canCheck) return;
  await props.store.runConnectivityCheck(selectedAlias.value, selectedMethod.value);
}

function eventLevelChipClass(level: string): string {
  const l = level.toLowerCase();
  if (l === 'error' || l === 'critical') return 'fail';
  if (l === 'warning') return 'warn';
  return 'info';
}
</script>

<template>
  <section class="stack" data-testid="diagnostics-view">
    <div class="row wrap between">
      <button
        type="button"
        class="ds-btn sm"
        data-testid="diagnostics-back-btn"
        @click="store.closeDiagnostics()"
      >
        <IconSvg name="back" :size="15" />
        <span>{{ i18n.t('diagBack') }}</span>
      </button>

      <div class="row wrap">
        <button
          type="button"
          class="ds-btn sm"
          :disabled="isDiagnosticsBusy"
          data-testid="diag-reload-cache-btn"
          @click="store.reloadDiagnosticsCache()"
        >
          <IconSvg name="refresh" :size="14" />
          <span>{{ i18n.t('diagReloadCache') }}</span>
        </button>

        <button
          v-if="diag && diag.isOwner && canMutate && diag.overview"
          type="button"
          class="ds-btn sm"
          :disabled="isDiagnosticsBusy"
          data-testid="diag-save-snapshot-btn"
          @click="emit('save-snapshot')"
        >
          <IconSvg name="save" :size="14" />
          <span>{{ i18n.t('diagSaveSnapshotBtn') }}</span>
        </button>

        <button
          v-if="diag"
          type="button"
          class="ds-btn sm"
          data-testid="diag-session-history-btn"
          @click="store.openSessionHistory(diag.sessionId)"
        >
          <IconSvg name="history" :size="14" />
          <span>{{ i18n.t('diagViewSessionHistoryBtn') }}</span>
        </button>

        <button
          type="button"
          class="ds-btn primary sm"
          :disabled="!diag?.canRefresh || isDiagnosticsBusy"
          data-testid="diag-refresh-live-btn"
          @click="store.refreshLiveDiagnostics()"
        >
          <IconSvg name="pulse" :size="14" />
          <span>
            {{
              store.diagnosticsRefreshing.value
                ? i18n.t('diagRefreshingLive')
                : i18n.t('diagRefreshLive')
            }}
          </span>
        </button>
      </div>
    </div>

    <ElAlert
      v-if="store.diagnosticsErrorKey.value"
      type="error"
      :title="i18n.t(store.diagnosticsErrorKey.value)"
      show-icon
      :closable="false"
      role="alert"
      data-testid="diag-error"
    >
      <template #default>
        <button
          type="button"
          class="ds-btn sm"
          style="margin-top: 8px"
          @click="store.reloadDiagnosticsCache()"
        >
          {{ i18n.t('retry') }}
        </button>
      </template>
    </ElAlert>

    <div v-if="store.diagnosticsLoading.value && !diag" class="box empty-state">
      <span>{{ i18n.t('loadingData') }}</span>
    </div>

    <template v-else-if="diag">
      <!-- Session Header Card -->
      <section class="box pad stack" style="gap: 14px">
        <div class="between wrap" style="gap: 14px">
          <div class="device">
            <span class="tile pale" style="width: 44px; height: 44px">
              <IconSvg name="pc" :size="22" />
              <i aria-hidden="true" />
            </span>
            <span>
              <div class="row wrap" style="gap: 8px">
                <h2 style="font-size: 20px">{{ diag.computerName }}</h2>
                <span class="chip ok"><i class="dot" />{{ i18n.t('statusOnline') }}</span>
                <span class="chip info">
                  {{ store.resolveGroupName(diag.groupId) ?? i18n.t('unassignedLabel') }}
                </span>
                <span class="chip mono">{{ i18n.t('diagGeneration') }} {{ diag.generation }}</span>
              </div>
              <small class="mono">
                {{ diag.remoteAddress }} · {{ diag.clientVersion }} ·
                {{ formatUtcIso(diag.connectedAtUtc) }}
              </small>
            </span>
          </div>

          <div class="row wrap" style="gap: 8px">
            <span v-if="diag.owner" class="person">
              <span class="avatar sm" aria-hidden="true">{{ getUserInitials(diag.owner) }}</span>
              <span>{{ diag.owner }}</span>
            </span>
            <span v-else class="chip warn">{{ i18n.t('unclaimedLabel') }}</span>

            <button
              v-if="diag.owner === null && canMutate"
              type="button"
              class="ds-btn primary sm"
              :disabled="isSessionClaimBusy"
              data-testid="diag-claim-btn"
              @click="store.claimSession(diag.sessionId)"
            >
              {{ i18n.t('claim') }}
            </button>
            <button
              v-else-if="canRelease"
              type="button"
              class="ds-btn sm"
              :disabled="isSessionClaimBusy"
              data-testid="diag-release-btn"
              @click="store.releaseSession(diag.sessionId)"
            >
              {{ i18n.t('release') }}
            </button>
          </div>
        </div>

        <div class="row wrap" style="gap: 6px" data-testid="diag-scopes-list">
          <span v-for="scope in diag.scopes" :key="scope" class="chip mono">
            {{ scope }}
          </span>
        </div>

        <ElAlert
          v-if="!diag.isOwner"
          type="info"
          :title="
            canMutate && diag.owner === null
              ? i18n.t('diagAdminMustClaimNotice')
              : i18n.t('diagCoViewNotice')
          "
          show-icon
          :closable="false"
        />
        <ElAlert
          v-else-if="!diag.canRefresh"
          type="info"
          :title="i18n.t('diagNoLiveGrantNotice')"
          show-icon
          :closable="false"
        />
      </section>

      <!-- Main Diagnostics Grid: Tabs (left) + Ticket & Notes Work Card (right) -->
      <div class="diag-grid">
        <div class="box">
          <div class="tabs" role="tablist" :aria-label="i18n.t('diagHeading')">
            <button
              type="button"
              role="tab"
              :aria-selected="activeTab === 'overview'"
              :class="{ on: activeTab === 'overview' }"
              data-testid="diag-tab-overview"
              @click="activeTab = 'overview'"
            >
              {{ i18n.t('diagTabOverview') }}
            </button>
            <button
              type="button"
              role="tab"
              :aria-selected="activeTab === 'hardware'"
              :class="{ on: activeTab === 'hardware' }"
              data-testid="diag-tab-hardware"
              @click="activeTab = 'hardware'"
            >
              {{ i18n.t('diagTabHardware') }}
            </button>
            <button
              type="button"
              role="tab"
              :aria-selected="activeTab === 'network'"
              :class="{ on: activeTab === 'network' }"
              data-testid="diag-tab-network"
              @click="activeTab = 'network'"
            >
              {{ i18n.t('diagTabNetwork') }}
            </button>
            <button
              type="button"
              role="tab"
              :aria-selected="activeTab === 'processes'"
              :class="{ on: activeTab === 'processes' }"
              data-testid="diag-tab-processes"
              @click="activeTab = 'processes'"
            >
              {{ i18n.t('diagTabProcesses') }}
            </button>
            <button
              type="button"
              role="tab"
              :aria-selected="activeTab === 'events'"
              :class="{ on: activeTab === 'events' }"
              data-testid="diag-tab-events"
              @click="activeTab = 'events'"
            >
              {{ i18n.t('diagTabEvents') }}
            </button>
          </div>

          <!-- TAB 1: Overview -->
          <div v-if="activeTab === 'overview'" class="pad stack" data-testid="diag-panel-overview">
            <template v-if="diag.overview">
              <div class="gauges">
                <div class="gauge">
                  <small>{{ i18n.t('diagMetricCpu') }}</small>
                  <b>{{ cpuPercent !== null ? formatPercent(cpuPercent) : i18n.t('diagUnavailable') }}</b>
                  <div class="bar">
                    <i
                      :class="{ hot: (cpuPercent ?? 0) >= 85 }"
                      :style="{ width: `${Math.min(100, Math.max(0, cpuPercent ?? 0))}%` }"
                    />
                  </div>
                </div>

                <div class="gauge">
                  <small>{{ i18n.t('diagMetricMemory') }}</small>
                  <b>
                    {{ memUsedPercent !== null ? formatPercent(memUsedPercent) : i18n.t('diagUnavailable') }}
                  </b>
                  <div class="bar">
                    <i
                      :class="{ hot: (memUsedPercent ?? 0) >= 85 }"
                      :style="{ width: `${Math.min(100, Math.max(0, memUsedPercent ?? 0))}%` }"
                    />
                  </div>
                  <small v-if="memTotal !== null && memAvailable !== null" class="tiny">
                    {{ formatBytes(memTotal - memAvailable) }} {{ i18n.t('diagUsedOf') }}
                    {{ formatBytes(memTotal) }}
                  </small>
                </div>

                <div class="gauge">
                  <small>{{ i18n.t('diagMetricSystemDrive') }}</small>
                  <b>
                    {{ diskUsedPercent !== null ? formatPercent(diskUsedPercent) : i18n.t('diagUnavailable') }}
                  </b>
                  <div class="bar">
                    <i
                      :class="{ hot: (diskUsedPercent ?? 0) >= 85 }"
                      :style="{ width: `${Math.min(100, Math.max(0, diskUsedPercent ?? 0))}%` }"
                    />
                  </div>
                  <small v-if="diskTotal !== null && diskFree !== null" class="tiny">
                    {{ formatBytes(diskFree) }} {{ i18n.t('diagFree') }} / {{ formatBytes(diskTotal) }}
                  </small>
                </div>
              </div>

              <div class="facts">
                <div class="fact">
                  <small>{{ i18n.t('diagOsLabel') }}</small>
                  <span>{{ diag.overview.windowsVersion ?? i18n.t('diagUnavailable') }}</span>
                </div>
                <div class="fact">
                  <small>{{ i18n.t('diagBuildLabel') }}</small>
                  <span class="mono">{{ diag.overview.windowsBuild ?? '—' }}</span>
                </div>
                <div class="fact">
                  <small>{{ i18n.t('diagArchLabel') }}</small>
                  <span class="mono">{{ diag.overview.osArchitecture ?? '—' }}</span>
                </div>
                <div class="fact">
                  <small>{{ i18n.t('diagUptimeLabel') }}</small>
                  <span class="mono">{{ formatUptime(diag.overview.uptimeSeconds) }}</span>
                </div>
                <div class="fact">
                  <small>{{ i18n.t('diagCollectedAtLabel') }}</small>
                  <span class="mono">{{ formatUtcIso(diag.overview.collectedAtUtc) }}</span>
                </div>
                <div class="fact">
                  <small>{{ i18n.t('diagDomainLabel') }}</small>
                  <span class="mono">{{ diag.details?.domainName ?? '—' }}</span>
                </div>
                <div class="fact">
                  <small>{{ i18n.t('diagLastBootLabel') }}</small>
                  <span class="mono">{{ formatUtcIso(diag.details?.lastBootTime) }}</span>
                </div>
              </div>

              <div class="line" style="padding-top: 14px">
                <h3 style="margin-bottom: 12px">{{ i18n.t('diagCountsHeading') }}</h3>
                <div class="facts">
                  <div class="fact">
                    <small>{{ i18n.t('diagProcessesLabel') }}</small>
                    <strong class="mono">{{ diag.overview.summary.processCount ?? '—' }}</strong>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagServicesLabel') }}</small>
                    <strong class="mono">
                      {{ diag.overview.summary.serviceCount ?? '—' }}
                      <span v-if="diag.overview.summary.runningServiceCount !== null">
                        ({{ diag.overview.summary.runningServiceCount }})
                      </span>
                    </strong>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagAdaptersLabel') }}</small>
                    <strong class="mono">
                      {{ diag.overview.summary.adapterCount ?? '—' }}
                      <span v-if="diag.overview.summary.upAdapterCount !== null">
                        ({{ diag.overview.summary.upAdapterCount }})
                      </span>
                    </strong>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagErrorsLabel') }}</small>
                    <strong class="mono">
                      {{ diag.overview.summary.systemErrorCount ?? '—' }} /
                      {{ diag.overview.summary.applicationErrorCount ?? '—' }}
                    </strong>
                  </div>
                </div>
              </div>
            </template>

            <div v-else class="empty-state">
              <IconSvg name="info" :size="24" />
              <strong>{{ i18n.t('diagNoOverviewTitle') }}</strong>
              <span class="sub">{{ i18n.t('diagNoOverviewSub') }}</span>
            </div>
          </div>

          <!-- TAB 2: Hardware & OS -->
          <div v-else-if="activeTab === 'hardware'" class="pad stack" data-testid="diag-panel-hardware">
            <div
              v-if="!hasScope('systemInfo')"
              class="empty-state"
              data-testid="diag-scope-denied-systemInfo"
            >
              <IconSvg name="shield" :size="24" />
              <strong>{{ i18n.t('diagScopeDeniedTitle') }}</strong>
              <span class="sub">{{ i18n.t('diagScopeDeniedSub') }}</span>
            </div>

            <template v-else-if="diag.details?.systemInfo">
              <ElAlert
                v-if="diag.details.systemInfo.truncated"
                type="warning"
                :title="i18n.t('diagTruncatedNotice')"
                show-icon
                :closable="false"
              />

              <div v-if="diag.details.systemInfo.cpu" class="stack" style="gap: 10px">
                <h3>{{ i18n.t('diagCpuHeading') }}</h3>
                <div class="facts">
                  <div class="fact">
                    <small>{{ i18n.t('diagMetricCpu') }}</small>
                    <strong class="mono">
                      {{ formatPercent(diag.details.systemInfo.cpu.usagePercent) }}
                    </strong>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagLogicalCores') }}</small>
                    <strong class="mono">
                      {{ diag.details.systemInfo.cpu.logicalProcessorCount ?? '—' }}
                    </strong>
                  </div>
                </div>
                <div
                  v-if="diag.details.systemInfo.cpu.perCoreUsagePercent.length > 0"
                  class="core-grid"
                >
                  <span
                    v-for="(pct, idx) in diag.details.systemInfo.cpu.perCoreUsagePercent"
                    :key="idx"
                    class="chip mono"
                  >
                    C{{ idx }}: {{ formatPercent(pct) }}
                  </span>
                </div>
              </div>

              <div v-if="diag.details.systemInfo.memory" class="line" style="padding-top: 14px">
                <h3 style="margin-bottom: 10px">{{ i18n.t('diagMemoryHeading') }}</h3>
                <div class="facts">
                  <div class="fact">
                    <small>{{ i18n.t('diagTotalLabel') }}</small>
                    <span class="mono">{{ formatBytes(diag.details.systemInfo.memory.totalBytes) }}</span>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagAvailableLabel') }}</small>
                    <span class="mono">
                      {{ formatBytes(diag.details.systemInfo.memory.availableBytes) }}
                    </span>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagCommittedLabel') }}</small>
                    <span class="mono">
                      {{ formatBytes(diag.details.systemInfo.memory.committedBytes) }}
                    </span>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagPagesPerSec') }}</small>
                    <span class="mono">
                      {{
                        diag.details.systemInfo.memory.pagesPerSec !== null
                          ? diag.details.systemInfo.memory.pagesPerSec.toFixed(1)
                          : '—'
                      }}
                    </span>
                  </div>
                </div>
              </div>

              <div class="line" style="padding-top: 14px">
                <h3 style="margin-bottom: 10px">{{ i18n.t('diagDisksHeading') }}</h3>
                <div
                  v-if="diag.details.systemInfo.disks.length > 0"
                  class="table-scroll no-mobile-scroll"
                >
                  <table class="ds-table responsive-cards">
                    <thead>
                      <tr>
                        <th>{{ i18n.t('diagColDrive') }}</th>
                        <th>{{ i18n.t('diagColCapacity') }}</th>
                        <th>{{ i18n.t('diagColDiskIo') }}</th>
                        <th>{{ i18n.t('diagColDiskLatency') }}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr
                        v-for="(disk, idx) in diag.details.systemInfo.disks"
                        :key="disk.driveLetter ?? idx"
                      >
                        <td class="cell-primary mono">
                          <strong>{{ disk.driveLetter ?? '—' }}</strong>
                        </td>
                        <td class="mono" :data-label="i18n.t('diagColCapacity')">
                          {{ formatPercent(calcUsedPercent(disk.totalBytes, disk.freeBytes)) }}
                          ({{ formatBytes(disk.freeBytes) }} {{ i18n.t('diagFree') }} /
                          {{ formatBytes(disk.totalBytes) }})
                        </td>
                        <td class="mono" :data-label="i18n.t('diagColDiskIo')">
                          {{ formatBytesPerSec(disk.readBytesPerSec) }} /
                          {{ formatBytesPerSec(disk.writeBytesPerSec) }}
                        </td>
                        <td class="mono" :data-label="i18n.t('diagColDiskLatency')">
                          {{
                            disk.avgDiskSecPerTransfer !== null
                              ? `${(disk.avgDiskSecPerTransfer * 1000).toFixed(1)} ms`
                              : '—'
                          }}
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <small v-else>{{ i18n.t('diagNoDataSection') }}</small>
              </div>

              <div v-if="diag.details.systemInfo.os" class="line" style="padding-top: 14px">
                <h3 style="margin-bottom: 10px">{{ i18n.t('diagOsHeading') }}</h3>
                <div class="facts">
                  <div class="fact">
                    <small>{{ i18n.t('diagInstallDate') }}</small>
                    <span class="mono">{{ formatUtcIso(diag.details.systemInfo.os.installDate) }}</span>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagLastBootLabel') }}</small>
                    <span class="mono">{{ formatUtcIso(diag.details.systemInfo.os.lastBootTime) }}</span>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagPendingReboot') }}</small>
                    <span
                      class="chip"
                      :class="diag.details.systemInfo.os.pendingReboot ? 'warn' : 'ok'"
                    >
                      {{
                        diag.details.systemInfo.os.pendingReboot === null
                          ? '—'
                          : diag.details.systemInfo.os.pendingReboot
                            ? i18n.t('diagYes')
                            : i18n.t('diagNo')
                      }}
                    </span>
                  </div>
                </div>
                <div
                  v-if="diag.details.systemInfo.os.recentHotfixes.length > 0"
                  style="margin-top: 10px"
                >
                  <small>{{ i18n.t('diagHotfixesLabel') }}</small>
                  <div class="tag-list">
                    <span
                      v-for="(hf, idx) in diag.details.systemInfo.os.recentHotfixes"
                      :key="hf.kbId ?? idx"
                      class="chip mono"
                    >
                      {{ hf.kbId ?? '—' }} · {{ formatUtcIso(hf.installedOn) }}
                    </span>
                  </div>
                </div>
              </div>

              <div v-if="diag.details.systemInfo.bugCheck" class="line" style="padding-top: 14px">
                <h3 style="margin-bottom: 10px">{{ i18n.t('diagBugCheckHeading') }}</h3>
                <div class="facts">
                  <div class="fact">
                    <small>{{ i18n.t('diagBugCheckCode') }}</small>
                    <span class="mono">{{ diag.details.systemInfo.bugCheck.lastBugCheckCode ?? '—' }}</span>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagBugCheckTime') }}</small>
                    <span class="mono">
                      {{ formatUtcIso(diag.details.systemInfo.bugCheck.lastBugCheckTime) }}
                    </span>
                  </div>
                  <div class="fact">
                    <small>{{ i18n.t('diagDumpPresent') }}</small>
                    <span>
                      {{
                        diag.details.systemInfo.bugCheck.dumpFilePresent === null
                          ? '—'
                          : diag.details.systemInfo.bugCheck.dumpFilePresent
                            ? i18n.t('diagYes')
                            : i18n.t('diagNo')
                      }}
                    </span>
                  </div>
                </div>
              </div>
            </template>

            <div v-else class="empty-state">
              <IconSvg name="info" :size="24" />
              <strong>{{ i18n.t('diagNoDataSection') }}</strong>
            </div>
          </div>

          <!-- TAB 3: Network & Approved Connectivity Check -->
          <div v-else-if="activeTab === 'network'" class="pad stack" data-testid="diag-panel-network">
            <!-- Approved Alias Connectivity Check Card -->
            <section class="route-box stack" style="gap: 10px" data-testid="diag-connectivity-card">
              <div>
                <h3>{{ i18n.t('diagConnectivityHeading') }}</h3>
                <small>{{ i18n.t('diagConnectivitySub') }}</small>
              </div>

              <ElAlert
                v-if="store.connectivityErrorKey.value"
                type="error"
                :title="i18n.t(store.connectivityErrorKey.value)"
                show-icon
                :closable="false"
                data-testid="diag-connectivity-error"
              />

              <template v-if="diag.probeAliases.length > 0">
                <div class="filter-bar" style="padding: 0">
                  <select
                    v-model="selectedAlias"
                    class="ds-select"
                    :disabled="!diag.canCheck || store.connectivityChecking.value"
                    :aria-label="i18n.t('diagProbeAliasLabel')"
                    data-testid="diag-probe-alias-select"
                  >
                    <option v-for="alias in diag.probeAliases" :key="alias" :value="alias">
                      {{ alias }}
                    </option>
                  </select>

                  <select
                    v-model="selectedMethod"
                    class="ds-select"
                    :disabled="!diag.canCheck || store.connectivityChecking.value"
                    :aria-label="i18n.t('diagProbeMethodLabel')"
                    data-testid="diag-probe-method-select"
                  >
                    <option value="dns">dns</option>
                    <option value="tcp">tcp</option>
                    <option value="icmp">icmp</option>
                  </select>

                  <button
                    type="button"
                    class="ds-btn primary sm"
                    :disabled="!diag.canCheck || !selectedAlias || store.connectivityChecking.value"
                    data-testid="diag-run-check-btn"
                    @click="handleRunCheck"
                  >
                    {{
                      store.connectivityChecking.value
                        ? i18n.t('diagRunningCheck')
                        : i18n.t('diagRunCheckAction')
                    }}
                  </button>
                </div>

                <small v-if="!diag.canCheck">{{ i18n.t('diagCheckOwnerRequired') }}</small>

                <div
                  v-if="store.connectivityResults.value.length > 0"
                  class="stack"
                  style="gap: 8px"
                  data-testid="diag-connectivity-results"
                >
                  <div
                    v-for="(res, idx) in store.connectivityResults.value"
                    :key="`${res.alias}-${res.method}-${res.checkedAtUtc}-${idx}`"
                    class="box pad between wrap"
                    style="padding: 10px 12px"
                  >
                    <div class="row wrap" style="gap: 8px">
                      <span class="chip" :class="res.success ? 'ok' : 'fail'">
                        {{ res.success ? i18n.t('diagCheckSuccess') : i18n.t('diagCheckFailed') }}
                      </span>
                      <strong class="mono">{{ res.alias }}</strong>
                      <span class="chip mono">{{ res.method }}</span>
                      <span v-if="res.latencyMs !== null" class="mono">
                        {{ res.latencyMs }} ms
                      </span>
                      <span v-if="res.errorCode" class="chip fail mono">{{ res.errorCode }}</span>
                    </div>
                    <small class="mono">{{ formatUtcIso(res.checkedAtUtc) }}</small>
                  </div>
                </div>
              </template>
              <small v-else>{{ i18n.t('diagNoAliasesNotice') }}</small>
            </section>

            <!-- Network Details -->
            <div
              v-if="!hasScope('network')"
              class="empty-state"
              data-testid="diag-scope-denied-network"
            >
              <IconSvg name="shield" :size="24" />
              <strong>{{ i18n.t('diagScopeDeniedTitle') }}</strong>
              <span class="sub">{{ i18n.t('diagScopeDeniedSub') }}</span>
            </div>

            <template v-else-if="diag.details?.network">
              <ElAlert
                v-if="diag.details.network.truncated"
                type="warning"
                :title="i18n.t('diagTruncatedNotice')"
                show-icon
                :closable="false"
              />

              <div>
                <h3 style="margin-bottom: 10px">{{ i18n.t('diagAdaptersHeading') }}</h3>
                <div
                  v-if="diag.details.network.adapters.length > 0"
                  class="table-scroll no-mobile-scroll"
                >
                  <table class="ds-table responsive-cards">
                    <thead>
                      <tr>
                        <th>{{ i18n.t('diagColAdapter') }}</th>
                        <th>{{ i18n.t('colStatus') }}</th>
                        <th>{{ i18n.t('diagColIpv4') }}</th>
                        <th>{{ i18n.t('diagColDns') }}</th>
                        <th>{{ i18n.t('diagColLink') }}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr
                        v-for="(adapter, idx) in diag.details.network.adapters"
                        :key="adapter.interfaceIndex ?? idx"
                      >
                        <td class="cell-primary">
                          <strong>{{ adapter.name ?? '—' }}</strong>
                          <small class="mono">{{ adapter.macAddress ?? '—' }}</small>
                        </td>
                        <td :data-label="i18n.t('colStatus')">
                          <span
                            class="chip"
                            :class="adapter.status?.toLowerCase() === 'up' ? 'ok' : ''"
                          >
                            {{ adapter.status ?? '—' }}
                          </span>
                        </td>
                        <td class="mono" :data-label="i18n.t('diagColIpv4')">
                          {{ adapter.ipv4Address ?? '—' }}
                          <small v-if="adapter.defaultGateway" class="mono">
                            GW {{ adapter.defaultGateway }}
                          </small>
                        </td>
                        <td class="mono" :data-label="i18n.t('diagColDns')">
                          {{ adapter.dnsServers.join(', ') || '—' }}
                        </td>
                        <td class="mono" :data-label="i18n.t('diagColLink')">
                          {{ adapter.linkSpeedMbps !== null ? `${adapter.linkSpeedMbps} Mbps` : '—' }}
                          <span v-if="adapter.mtu !== null"> · MTU {{ adapter.mtu }}</span>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <small v-else>{{ i18n.t('diagNoDataSection') }}</small>
              </div>

              <div v-if="diag.details.network.wifi" class="line" style="padding-top: 14px">
                <h3 style="margin-bottom: 10px">{{ i18n.t('diagWifiHeading') }}</h3>
                <div class="facts">
                  <div class="fact">
                    <small>SSID</small>
                    <span class="mono">{{ diag.details.network.wifi.ssid ?? '—' }}</span>
                  </div>
                  <div class="fact">
                    <small>Signal</small>
                    <span class="mono">
                      {{ formatPercent(diag.details.network.wifi.signalQualityPercent) }}
                    </span>
                  </div>
                  <div class="fact">
                    <small>Band / Channel</small>
                    <span class="mono">
                      {{ diag.details.network.wifi.band ?? '—' }} /
                      {{ diag.details.network.wifi.channel ?? '—' }}
                    </span>
                  </div>
                </div>
              </div>

              <div
                v-if="diag.details.network.firewallProfiles.length > 0"
                class="line"
                style="padding-top: 14px"
              >
                <h3 style="margin-bottom: 10px">{{ i18n.t('diagFirewallHeading') }}</h3>
                <div class="tag-list">
                  <span
                    v-for="(fw, idx) in diag.details.network.firewallProfiles"
                    :key="fw.name ?? idx"
                    class="chip"
                    :class="fw.enabled ? 'ok' : 'warn'"
                  >
                    {{ fw.name ?? '—' }} · {{ fw.enabled ? 'ON' : 'OFF' }}
                    <span v-if="fw.defaultInboundAction">({{ fw.defaultInboundAction }})</span>
                  </span>
                </div>
              </div>

              <div
                v-if="diag.details.network.listeners.length > 0"
                class="line"
                style="padding-top: 14px"
              >
                <h3 style="margin-bottom: 10px">{{ i18n.t('diagListenersHeading') }}</h3>
                <div class="tag-list">
                  <span
                    v-for="(l, idx) in diag.details.network.listeners"
                    :key="`${l.localAddress}-${l.localPort}-${idx}`"
                    class="chip mono"
                  >
                    {{ l.localAddress ?? '*' }}:{{ l.localPort ?? '—' }} (PID {{ l.owningPid ?? '—' }})
                  </span>
                </div>
              </div>

              <div
                v-if="diag.details.network.routes.length > 0"
                class="line"
                style="padding-top: 14px"
              >
                <h3 style="margin-bottom: 10px">{{ i18n.t('diagRoutesHeading') }}</h3>
                <div class="tag-list">
                  <span
                    v-for="(r, idx) in diag.details.network.routes"
                    :key="`${r.destinationPrefix}-${idx}`"
                    class="chip mono"
                  >
                    {{ r.destinationPrefix ?? '—' }} → {{ r.nextHop ?? '—' }}
                  </span>
                </div>
              </div>
            </template>

            <div v-else class="empty-state">
              <IconSvg name="info" :size="24" />
              <strong>{{ i18n.t('diagNoDataSection') }}</strong>
            </div>
          </div>

          <!-- TAB 4: Processes & Services -->
          <div
            v-else-if="activeTab === 'processes'"
            class="pad stack"
            data-testid="diag-panel-processes"
          >
            <div
              v-if="!hasScope('systemInfo')"
              class="empty-state"
              data-testid="diag-scope-denied-systemInfo"
            >
              <IconSvg name="shield" :size="24" />
              <strong>{{ i18n.t('diagScopeDeniedTitle') }}</strong>
              <span class="sub">{{ i18n.t('diagScopeDeniedSub') }}</span>
            </div>

            <template v-else-if="diag.details?.systemInfo">
              <ElAlert
                v-if="diag.details.systemInfo.truncated"
                type="warning"
                :title="i18n.t('diagTruncatedNotice')"
                show-icon
                :closable="false"
              />

              <label class="search-box" style="max-width: 100%">
                <IconSvg name="search" :size="15" />
                <input
                  v-model="procQuery"
                  type="search"
                  autocomplete="off"
                  :aria-label="i18n.t('diagProcSearchPlaceholder')"
                  :placeholder="i18n.t('diagProcSearchPlaceholder')"
                  data-testid="diag-proc-search"
                />
              </label>

              <div>
                <h3 style="margin-bottom: 10px">
                  {{ i18n.t('diagProcessesHeading') }} ({{ filteredProcesses.length }})
                </h3>
                <div v-if="filteredProcesses.length > 0" class="table-scroll no-mobile-scroll">
                  <table class="ds-table responsive-cards">
                    <thead>
                      <tr>
                        <th>{{ i18n.t('diagColName') }}</th>
                        <th>{{ i18n.t('diagColPid') }}</th>
                        <th>{{ i18n.t('diagColCpu') }}</th>
                        <th>{{ i18n.t('diagColWorkingSet') }}</th>
                        <th>{{ i18n.t('diagColStartTime') }}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="(proc, idx) in filteredProcesses" :key="`${proc.pid}-${idx}`">
                        <td class="cell-primary mono">
                          <strong>{{ proc.name ?? '—' }}</strong>
                        </td>
                        <td class="mono" :data-label="i18n.t('diagColPid')">{{ proc.pid ?? '—' }}</td>
                        <td class="mono" :data-label="i18n.t('diagColCpu')">
                          {{ formatPercent(proc.cpuPercent) }}
                        </td>
                        <td class="mono" :data-label="i18n.t('diagColWorkingSet')">
                          {{ formatBytes(proc.workingSetBytes) }}
                        </td>
                        <td class="mono" :data-label="i18n.t('diagColStartTime')">
                          {{ formatUtcIso(proc.startTime) }}
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <small v-else>{{ i18n.t('diagNoDataSection') }}</small>
              </div>

              <div class="line" style="padding-top: 14px">
                <h3 style="margin-bottom: 10px">
                  {{ i18n.t('diagServicesHeading') }} ({{ filteredServices.length }})
                </h3>
                <div v-if="filteredServices.length > 0" class="table-scroll no-mobile-scroll">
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
                      <tr v-for="(svc, idx) in filteredServices" :key="`${svc.name}-${idx}`">
                        <td class="cell-primary mono">
                          <strong>{{ svc.name ?? '—' }}</strong>
                        </td>
                        <td :data-label="i18n.t('diagColDisplayName')">
                          {{ svc.displayName ?? '—' }}
                        </td>
                        <td :data-label="i18n.t('colStatus')">
                          <span
                            class="chip"
                            :class="svc.status?.toLowerCase() === 'running' ? 'ok' : ''"
                          >
                            {{ svc.status ?? '—' }}
                          </span>
                        </td>
                        <td class="mono" :data-label="i18n.t('diagColStartType')">
                          {{ svc.startType ?? '—' }}
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <small v-else>{{ i18n.t('diagNoDataSection') }}</small>
              </div>
            </template>

            <div v-else class="empty-state">
              <IconSvg name="info" :size="24" />
              <strong>{{ i18n.t('diagNoDataSection') }}</strong>
            </div>
          </div>

          <!-- TAB 5: Sanitized Events -->
          <div v-else class="pad stack" data-testid="diag-panel-events">
            <div
              v-if="!hasScope('events')"
              class="empty-state"
              data-testid="diag-scope-denied-events"
            >
              <IconSvg name="shield" :size="24" />
              <strong>{{ i18n.t('diagScopeDeniedTitle') }}</strong>
              <span class="sub">{{ i18n.t('diagScopeDeniedSub') }}</span>
            </div>

            <template v-else>
              <ElAlert
                v-if="diag.details?.eventsTruncated"
                type="warning"
                :title="i18n.t('diagEventsTruncated')"
                show-icon
                :closable="false"
                data-testid="diag-events-truncated"
              />

              <div class="filter-bar" style="padding: 0">
                <label class="search-box">
                  <IconSvg name="search" :size="15" />
                  <input
                    v-model="eventQuery"
                    type="search"
                    autocomplete="off"
                    :aria-label="i18n.t('diagEventsSearchPlaceholder')"
                    :placeholder="i18n.t('diagEventsSearchPlaceholder')"
                    data-testid="diag-events-search"
                  />
                </label>

                <select
                  v-model="eventLevelFilter"
                  class="ds-select"
                  :aria-label="i18n.t('diagEventsLevelAll')"
                  data-testid="diag-events-level-filter"
                >
                  <option value="all">{{ i18n.t('diagEventsLevelAll') }}</option>
                  <option v-for="lvl in availableEventLevels" :key="lvl" :value="lvl">
                    {{ lvl }}
                  </option>
                </select>
              </div>

              <div v-if="filteredEvents.length > 0" class="stack" style="gap: 10px">
                <article
                  v-for="evt in filteredEvents"
                  :key="`${evt.logName}-${evt.eventRecordId}`"
                  class="event-item"
                >
                  <div class="between wrap" style="gap: 8px">
                    <div class="row wrap" style="gap: 6px">
                      <span class="chip" :class="eventLevelChipClass(evt.level)">
                        {{ evt.level }}
                      </span>
                      <strong>{{ evt.providerName }}</strong>
                      <span class="chip mono">{{ evt.logName }} · ID {{ evt.eventId }}</span>
                      <span v-if="evt.taskCategory" class="chip">{{ evt.taskCategory }}</span>
                    </div>
                    <small class="mono">{{ formatUtcIso(evt.timeCreated) }}</small>
                  </div>
                  <p v-if="evt.message" class="event-message">{{ evt.message }}</p>
                </article>
              </div>

              <div v-else class="empty-state">
                <IconSvg name="info" :size="22" />
                <strong>{{ i18n.t('diagNoEventsTitle') }}</strong>
              </div>
            </template>
          </div>
        </div>

        <!-- Ticket & Notes Work Panel -->
        <aside class="box pad formgrid" data-testid="diag-work-card">
          <div class="between wrap">
            <h2>{{ i18n.t('diagWorkHeading') }}</h2>
            <span class="chip mono">
              {{ i18n.t('diagWorkRevisionLabel') }} {{ diag.work.revision }}
            </span>
          </div>

          <ElAlert
            v-if="workValidationError"
            type="warning"
            :title="i18n.t('diagWorkValidationError')"
            show-icon
            :closable="false"
          />

          <ElAlert
            v-if="store.workErrorKey.value"
            type="error"
            :title="i18n.t(store.workErrorKey.value)"
            show-icon
            :closable="false"
            role="alert"
            data-testid="diag-work-error"
          >
            <template v-if="store.workConflict.value" #default>
              <button
                type="button"
                class="ds-btn sm"
                style="margin-top: 8px"
                data-testid="diag-work-reload-btn"
                @click="handleReloadAfterConflict"
              >
                {{ i18n.t('diagWorkReloadAction') }}
              </button>
            </template>
          </ElAlert>

          <ElAlert
            v-if="store.workNoticeKey.value"
            type="success"
            :title="i18n.t(store.workNoticeKey.value)"
            show-icon
            :closable="false"
            data-testid="diag-work-notice"
          />

          <label class="label">
            <span class="between">
              <span>{{ i18n.t('diagWorkTicketLabel') }}</span>
              <small class="tiny mono">{{ draftTicket.length }}/80</small>
            </span>
            <input
              v-model="draftTicket"
              class="field-input"
              type="text"
              maxlength="80"
              :disabled="!diag.canEdit || store.workSaving.value"
              :placeholder="i18n.t('diagWorkTicketPlaceholder')"
              data-testid="diag-work-ticket-input"
              @input="onTicketInput"
            />
          </label>

          <label class="label">
            <span class="between">
              <span>{{ i18n.t('diagWorkNotesLabel') }}</span>
              <small class="tiny mono">{{ draftNotes.length }}/2000</small>
            </span>
            <textarea
              v-model="draftNotes"
              class="field-input"
              rows="5"
              maxlength="2000"
              :disabled="!diag.canEdit || store.workSaving.value"
              :placeholder="i18n.t('diagWorkNotesPlaceholder')"
              data-testid="diag-work-notes-input"
              @input="onNotesInput"
            />
          </label>

          <div v-if="diag.work.updatedAtUtc || diag.work.updatedBy" class="tiny mono">
            {{ i18n.t('diagWorkUpdatedLabel') }}:
            {{ diag.work.updatedBy ?? '—' }} · {{ formatUtcIso(diag.work.updatedAtUtc) }}
          </div>

          <button
            type="button"
            class="ds-btn primary"
            :disabled="!diag.canEdit || store.workSaving.value || !isWorkValid"
            data-testid="diag-work-save-btn"
            @click="handleSaveWork"
          >
            {{ store.workSaving.value ? i18n.t('diagWorkSaving') : i18n.t('diagWorkSaveAction') }}
          </button>
        </aside>
      </div>
    </template>
  </section>
</template>
