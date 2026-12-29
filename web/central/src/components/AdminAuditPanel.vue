<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert } from 'element-plus';
import IconSvg from './IconSvg.vue';
import type { I18nInstance } from '../i18n/messages';
import type { CentralStore } from '../state/useCentralStore';
import type { AuditSource } from '../types/api';
import { formatLocalTime } from '../utils/format';

const props = defineProps<{
  store: CentralStore;
  i18n: I18nInstance;
}>();

const sourceDraft = ref<AuditSource | ''>('');
const actionDraft = ref('');

watch(
  () => props.store.adminAuditFilters.value,
  (f) => {
    sourceDraft.value = f.source;
    actionDraft.value = f.action;
  },
  { immediate: true, deep: true }
);

const hasFilters = computed(
  () => sourceDraft.value !== '' || actionDraft.value.trim().length > 0
);

async function applyFilters() {
  await props.store.refreshAdminAudit({
    source: sourceDraft.value,
    action: actionDraft.value.trim(),
    offset: 0
  });
}

async function clearFilters() {
  sourceDraft.value = '';
  actionDraft.value = '';
  await props.store.refreshAdminAudit({
    source: '',
    action: '',
    offset: 0
  });
}

async function goPrevPage() {
  const prevOffset = Math.max(
    0,
    props.store.adminAuditOffset.value - props.store.adminAuditLimit.value
  );
  await props.store.refreshAdminAudit({ offset: prevOffset });
}

async function goNextPage() {
  if (props.store.adminAuditNextOffset.value === null) return;
  await props.store.refreshAdminAudit({ offset: props.store.adminAuditNextOffset.value });
}

const pageStart = computed(() =>
  props.store.adminAuditTotalCount.value === 0 ? 0 : props.store.adminAuditOffset.value + 1
);
const pageEnd = computed(() =>
  Math.min(
    props.store.adminAuditTotalCount.value,
    props.store.adminAuditOffset.value + props.store.adminAuditItems.value.length
  )
);

function sourceChipClass(source: AuditSource): string {
  if (source === 'mcp') return 'info';
  if (source === 'system') return 'warn';
  return '';
}

function outcomeChipClass(outcome: string): string {
  const o = outcome.toLowerCase();
  if (o === 'ok' || o === 'success' || o === 'allowed') return 'ok';
  if (o === 'denied' || o === 'forbidden' || o === 'error' || o === 'failed') return 'fail';
  return 'warn';
}
</script>

<template>
  <section class="stack" data-testid="admin-audit-view">
    <ElAlert
      v-if="store.adminAuditErrorKey.value"
      type="error"
      :title="i18n.t(store.adminAuditErrorKey.value)"
      show-icon
      :closable="false"
      role="alert"
      data-testid="admin-audit-error"
    >
      <template #default>
        <button
          type="button"
          class="ds-btn sm"
          style="margin-top: 8px"
          @click="store.refreshAdminAudit()"
        >
          {{ i18n.t('retry') }}
        </button>
      </template>
    </ElAlert>

    <section class="box">
      <div class="head">
        <div>
          <h2>{{ i18n.t('adminAuditHeading') }}</h2>
          <small>{{ i18n.t('adminAuditSub') }}</small>
        </div>
        <div class="row wrap">
          <span class="chip info">{{ store.adminAuditTotalCount.value }}</span>
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.adminAuditLoading.value"
            data-testid="admin-audit-refresh-btn"
            @click="store.refreshAdminAudit()"
          >
            <IconSvg name="refresh" :size="14" />
            <span>{{ store.adminAuditLoading.value ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
          </button>
        </div>
      </div>

      <form class="filter-bar" @submit.prevent="applyFilters">
        <select
          v-model="sourceDraft"
          class="ds-select"
          :aria-label="i18n.t('adminAuditSourceLabel')"
          data-testid="admin-audit-source-filter"
        >
          <option value="">{{ i18n.t('adminAuditSourceAll') }}</option>
          <option value="web">{{ i18n.t('adminAuditSourceWeb') }}</option>
          <option value="mcp">{{ i18n.t('adminAuditSourceMcp') }}</option>
          <option value="system">{{ i18n.t('adminAuditSourceSystem') }}</option>
        </select>

        <label class="search-box">
          <IconSvg name="search" :size="15" />
          <input
            v-model="actionDraft"
            type="search"
            autocomplete="off"
            :aria-label="i18n.t('adminAuditActionLabel')"
            :placeholder="i18n.t('adminAuditActionPlaceholder')"
            data-testid="admin-audit-action-filter"
          />
        </label>

        <button
          type="submit"
          class="ds-btn primary sm"
          :disabled="store.adminAuditLoading.value"
          data-testid="admin-audit-search-btn"
        >
          {{ i18n.t('adminAuditSearchBtn') }}
        </button>

        <button
          v-if="hasFilters"
          type="button"
          class="ds-btn sm"
          :disabled="store.adminAuditLoading.value"
          data-testid="admin-audit-clear-btn"
          @click="clearFilters"
        >
          {{ i18n.t('clearFilters') }}
        </button>
      </form>

      <div v-if="store.adminAuditLoading.value && !store.adminAuditLoaded.value" class="empty-state">
        <span>{{ i18n.t('loadingData') }}</span>
      </div>

      <div
        v-else-if="store.adminAuditItems.value.length > 0"
        class="table-scroll no-mobile-scroll"
        data-testid="admin-audit-table"
      >
        <table class="ds-table responsive-cards">
          <thead>
            <tr>
              <th>{{ i18n.t('adminAuditColTime') }}</th>
              <th>{{ i18n.t('adminAuditColSource') }}</th>
              <th>{{ i18n.t('adminAuditColActor') }}</th>
              <th>{{ i18n.t('adminAuditColAction') }}</th>
              <th>{{ i18n.t('adminAuditColTarget') }}</th>
              <th>{{ i18n.t('adminAuditColOutcome') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="row in store.adminAuditItems.value"
              :key="row.id"
              :data-testid="`admin-audit-row-${row.id}`"
            >
              <td class="cell-primary mono">
                {{ formatLocalTime(row.atUtc, i18n.locale.value) }}
              </td>
              <td :data-label="i18n.t('adminAuditColSource')">
                <span class="chip mono" :class="sourceChipClass(row.source)">
                  {{ row.source }}
                </span>
              </td>
              <td :data-label="i18n.t('adminAuditColActor')">{{ row.actor }}</td>
              <td class="mono" :data-label="i18n.t('adminAuditColAction')">{{ row.action }}</td>
              <td class="mono" :data-label="i18n.t('adminAuditColTarget')">
                {{ row.target ?? '—' }}
              </td>
              <td :data-label="i18n.t('adminAuditColOutcome')">
                <span class="chip mono" :class="outcomeChipClass(row.outcome)">
                  {{ row.outcome }}
                </span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-else class="empty-state" data-testid="admin-audit-empty">
        <IconSvg name="audit" :size="24" />
        <span>{{ i18n.t('adminAuditNoItems') }}</span>
      </div>

      <div v-if="store.adminAuditTotalCount.value > 0" class="history-pagination between wrap">
        <small class="mono">
          {{ i18n.t('historyPaginationShowing') }} {{ pageStart }}–{{ pageEnd }}
          {{ i18n.t('historyPaginationOf') }} {{ store.adminAuditTotalCount.value }}
        </small>
        <div class="row">
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.adminAuditOffset.value <= 0 || store.adminAuditLoading.value"
            data-testid="admin-audit-prev-page"
            @click="goPrevPage"
          >
            {{ i18n.t('historyPrevPage') }}
          </button>
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.adminAuditNextOffset.value === null || store.adminAuditLoading.value"
            data-testid="admin-audit-next-page"
            @click="goNextPage"
          >
            {{ i18n.t('historyNextPage') }}
          </button>
        </div>
      </div>
    </section>
  </section>
</template>
